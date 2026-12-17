//! Literal groups. As in Rose's always-on and triggered groups,
//! an expression can stay inactive until a required literal is present.
//! A false positive here only enables more LimEx states. Every reported
//! match is still verified on the original, unmodified input.

mod block;
mod reduce;
mod snapshot;
mod stream;
use super::{
    hwlm::Triggers,
    limex::{runs, selection::Roots},
    shufti::Shufti,
};
pub(super) use block::BlockScratch;
pub(super) use reduce::reduce_start;
use regex_syntax::hir::{Class, Hir, HirKind, Look};
use std::{collections::BTreeMap, mem::size_of_val};
pub(super) use stream::REWIND;

const WIDTH: usize = 16;
const MAX_ALTERNATIVES: usize = 64;
const MAX_PAIR_EXPANSION: usize = 8;

#[derive(Debug)]
pub(super) struct Groups {
    pub(in crate::rust) roots: Option<Box<Roots>>,
    spans: Box<[Shufti]>,
    matcher: Triggers,
    triggers: Box<[Trigger]>,
    pair_batches: Box<[PairBatch]>,
    consumers: Box<[Consumer]>,
    always: Box<[bool]>,
    inactive: usize,
    requirements: Box<[u64]>,
    req_indices: Box<[(u16, u64)]>,
    gates: Box<[Option<runs::Gate>]>,
    anchors: Box<[(usize, ByteSet)]>,
    anchor_table: Option<Box<[u64; 256]>>,
    anchor_indices: Box<[u16]>,
    anchor_always_mask: u64,
    always_non_anchor: bool,
    classes: Box<[ByteSet]>,
    checks: Box<[Check<u16>]>,
}

// Compact Rose-style lookaround programs. Each check consumes a range
// of bytes from a single class, moving outwards from a literal trigger.
const LOOKS: usize = 8;
const RANGE: usize = 128;
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ByteSet([u64; 4]);

impl ByteSet {
    const NONE: Self = Self([0; 4]);
    const ANY: Self = Self([u64::MAX; 4]);

    fn insert(&mut self, b: u8) {
        self.0[b as usize / 64] |= 1 << (b % 64);
    }

    fn byte(b: u8) -> Self {
        let mut s = Self::NONE;
        s.insert(b);
        s
    }

    fn folded_literal(&self) -> Option<u8> {
        let mut first = None;
        for (i, &val) in self.0.iter().enumerate() {
            let mut bits = val;
            while bits != 0 {
                let byte = ((64 * i + bits.trailing_zeros() as usize) as u8).to_ascii_lowercase();
                if first.replace(byte).is_some_and(|b| b != byte) {
                    return None;
                }
                bits &= bits - 1;
            }
        }
        first
    }

    fn contains(&self, b: u8) -> bool {
        self.0[b as usize / 64] & (1 << (b % 64)) != 0
    }

    #[inline]
    fn is_subset_of(self, other: Self) -> bool {
        ((self.0[0] & !other.0[0])
            | (self.0[1] & !other.0[1])
            | (self.0[2] & !other.0[2])
            | (self.0[3] & !other.0[3]))
            == 0
    }

    fn include(&mut self, h: &Hir) {
        if *self == Self::ANY {
            return;
        }
        match h.kind() {
            HirKind::Literal(l) => {
                for &b in l.0.iter() {
                    self.insert(b);
                }
            }
            HirKind::Class(Class::Bytes(c)) => {
                for r in c.iter() {
                    for b in r.start()..=r.end() {
                        self.insert(b);
                    }
                }
            }
            HirKind::Class(Class::Unicode(c)) if c.iter().all(|r| r.end().is_ascii()) => {
                for r in c.iter() {
                    for b in r.start() as u8..=r.end() as u8 {
                        self.insert(b);
                    }
                }
            }
            HirKind::Class(_) => *self = Self::ANY,
            _ => {
                for p in h.kind().subs() {
                    self.include(p);
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Check<T = ByteSet> {
    bytes: T,
    min: u8,
    max: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Context {
    near: [Check; LOOKS],
    // These include the entire prefix, even beyond the LOOKS checks.
    max_len: usize,
    prefix_bytes: ByteSet,
    // One-based distance to a trailing delimiter-or-end check, if any.
    terminal: usize,
}

impl Context {
    const ANY: Self = Self {
        near: [Check {
            bytes: ByteSet::ANY,
            min: 0,
            max: 0,
        }; LOOKS],
        max_len: 0,
        prefix_bytes: ByteSet::NONE,
        terminal: 0,
    };

    fn prepend(mut self, bytes: ByteSet, min: usize, max: usize) -> Self {
        if max != 0 {
            self.max_len = self.max_len.saturating_add(max);
            self.terminal = match self.terminal {
                0 | LOOKS => 0,
                n => n + 1,
            };
            self.near.copy_within(..LOOKS - 1, 1);
            self.near[0] = Check {
                bytes,
                min: min.min(RANGE) as u8,
                max: max.min(RANGE) as u8,
            };
        }
        self
    }

    fn byte(b: u8) -> Self {
        Self::ANY.prepend(ByteSet::byte(b), 1, 1)
    }

    // A variable subexpression contributes its width range and the
    // union of all its bytes, a necessary condition for every branch.
    fn span(h: &Hir, other: Self, optional: bool) -> Self {
        let mut bytes = ByteSet::NONE;
        bytes.include(h);
        let min = if optional {
            0
        } else {
            h.properties().minimum_len().unwrap_or(0)
        };
        other.prepend(bytes, min, h.properties().maximum_len().unwrap_or(RANGE))
    }

    fn adjacent(h: &Hir, other: Self, first: bool) -> Self {
        let mut ctx = Self::adjacent_checks(h, other, first);
        if !first {
            ctx.prefix_bytes = other.prefix_bytes;
            ctx.prefix_bytes.include(h);
        }
        ctx.max_len = other
            .max_len
            .saturating_add(h.properties().maximum_len().unwrap_or(usize::MAX));
        ctx
    }
    fn adjacent_checks(h: &Hir, other: Self, first: bool) -> Self {
        match h.kind() {
            HirKind::Empty | HirKind::Look(_) => other,
            HirKind::Literal(l) => {
                if first {
                    l.0.iter()
                        .take(LOOKS)
                        .rev()
                        .fold(other, |ctx, &b| ctx.prepend(ByteSet::byte(b), 1, 1))
                } else {
                    l.0.iter()
                        .skip(l.0.len().saturating_sub(LOOKS))
                        .fold(other, |ctx, &b| ctx.prepend(ByteSet::byte(b), 1, 1))
                }
            }
            HirKind::Capture(c) => Self::adjacent(&c.sub, other, first),
            HirKind::Concat(parts) => {
                let step = |x, p: &Hir| Self::adjacent(p, x, first);
                if first {
                    parts.iter().rfold(other, step)
                } else {
                    parts.iter().fold(other, step)
                }
            }
            HirKind::Alternation(parts)
                if first
                    && parts.len() <= 8
                    && h.properties().minimum_len().is_some_and(|n| n >= 3) =>
            {
                // An alternation after a trigger can still require a common
                // suffix, as in host(?:[a-z]{1,6}-api|[a-z]{1,9}\.api).
                // Merge the classes and length bounds at each check. A
                // shorter arm contributes zero-width checks at its end.
                let mut union = Self::adjacent_checks(&parts[0], other, true);
                for part in &parts[1..] {
                    let branch = Self::adjacent_checks(part, other, true);
                    if union.terminal != branch.terminal {
                        union.terminal = 0;
                    }
                    for (dst, src) in union.near.iter_mut().zip(branch.near) {
                        dst.min = dst.min.min(src.min);
                        dst.max = dst.max.max(src.max);
                        for (a, b) in dst.bytes.0.iter_mut().zip(src.bytes.0) {
                            *a |= b;
                        }
                    }
                }
                if union
                    .near
                    .iter()
                    .any(|c| c.min == 1 && c.max == 1 && c.bytes.folded_literal().is_some())
                {
                    union
                } else {
                    Self::span(h, other, false)
                }
            }
            HirKind::Alternation(parts)
                if first
                    && other.max_len == 0
                    && h.properties().minimum_len() == Some(0)
                    && h.properties().maximum_len() != Some(0)
                    && parts.iter().all(|p| {
                        let prop = p.properties();
                        prop.minimum_len().is_some_and(|n| n > 0)
                            || [Look::End, Look::EndLF, Look::EndCRLF]
                                .iter()
                                .any(|&end| prop.look_set_prefix().contains(end))
                    }) =>
            {
                // A nullable delimiter such as (?:[; ]|$) still rules out
                // an adjacent letter. End anchors also permit newlines.
                let mut ctx = Self::span(h, other, false);
                ctx.near[0].bytes.insert(b'\n');
                ctx.near[0].bytes.insert(b'\r');
                ctx.terminal = 1;
                ctx
            }
            _ => Self::span(h, other, false),
        }
    }

    // A purely optional tail has no effect on this necessary condition.
    fn checks(&self) -> &[Check] {
        let end = self
            .near
            .iter()
            .rposition(|c| c.min != 0)
            .map_or(0, |i| i + 1);
        &self.near[..end.max(self.terminal)]
    }
}

// Keep an interval containing all possible distances from the trigger.
// After a variable-width part it may include impossible offsets. Those
// extra offsets can only enable more NFA starts. Jumping beyond the
// lookaround budget likewise hands verification over to the NFA.
#[inline]
fn permits<const REVERSE: bool>(
    checks: &[Check<u16>],
    classes: &[ByteSet],
    data: &[u8],
    edge: usize,
) -> bool {
    check_context::<REVERSE, false>(checks, classes, data, edge, &[])
}

// When the right context is incomplete, the next stream write could
// supply the remaining bytes. Reject only if no continuation can work.
#[inline]
fn check_context<const REVERSE: bool, const PARTIAL: bool>(
    checks: &[Check<u16>],
    classes: &[ByteSet],
    data: &[u8],
    edge: usize,
    spans: &[Shufti],
) -> bool {
    run_context::<REVERSE, PARTIAL, false>(checks, classes, data, edge, spans, &mut (0, 0))
}

// A shared prefix returns the interval of possible continuations.
// Only the final subscriber-specific part interprets terminal checks.
#[inline]
fn run_context<const REVERSE: bool, const PARTIAL: bool, const PREFIX: bool>(
    checks: &[Check<u16>],
    classes: &[ByteSet],
    data: &[u8],
    edge: usize,
    spans: &[Shufti],
    interval: &mut (usize, usize),
) -> bool {
    let slice = if REVERSE {
        &data[..edge]
    } else {
        &data[edge..]
    };
    let len = slice.len();
    let byte = |idx| {
        if REVERSE {
            slice[len - idx - 1]
        } else {
            slice[idx]
        }
    };
    let (mut lo, mut hi) = *interval;
    if PREFIX && PARTIAL {
        // An accepted early exit means the next write may complete
        // this prefix. Do not apply its suffix to the current write.
        *interval = (RANGE, RANGE);
    }
    for (idx, c) in checks.iter().enumerate() {
        if hi >= RANGE {
            *interval = (lo, hi);
            return true;
        }
        let bytes = &classes[c.bytes as usize];
        let min = c.min as usize;
        let max = c.max as usize;
        // If the next write must finish this run, all starts in
        // lo..=hi have to consume the bytes already present from hi
        // onwards. A future byte cannot repair a mismatch in that tail.
        let can_continue = || {
            PARTIAL
                && (hi >= len
                    || if !REVERSE && !spans.is_empty() {
                        spans[c.bytes as usize].all(&slice[hi..])
                    } else if REVERSE {
                        slice[..len - hi].iter().rev().all(|&b| bytes.contains(b))
                    } else {
                        slice[hi..].iter().all(|&b| bytes.contains(b))
                    })
        };
        if lo + min > len {
            return can_continue();
        }
        // Every possible run starts no later than hi. When it extends
        // beyond hi even at the earliest start, they all cover this byte.
        if min > 1 && hi < lo + min && !bytes.contains(byte(lo + min - 1)) {
            return false;
        }
        if lo == hi && min == 1 && max == 1 {
            if !bytes.contains(byte(lo)) {
                return false;
            }
            lo += 1;
            hi += 1;
            continue;
        }
        // Streaming lookahead runs on the unconsumed suffix. A full
        // mandatory run can start anywhere in lo..=hi. If the slice
        // ends sooner, the next write may still complete that run.
        if !spans.is_empty() && (min >= 8 || (min == 1 && hi - lo >= 15)) {
            debug_assert!(!REVERSE);
            let limit = (hi + min).min(len);
            let input = &slice[lo..limit];
            let Some(first) = spans[c.bytes as usize].first_run(input, min) else {
                return hi + min > len && can_continue();
            };
            lo += first + min;
        } else if min > 0 {
            // Find the first possible end of the mandatory part.
            let mut count = 0;
            let mut i = lo;
            let limit = (hi + min).min(len);
            if REVERSE {
                for &b in slice[len - limit..len - lo].iter().rev() {
                    if bytes.contains(b) {
                        count += 1;
                        i += 1;
                        if count == min {
                            break;
                        }
                    } else {
                        if i >= hi {
                            return false;
                        }
                        count = 0;
                        i += 1;
                    }
                }
            } else {
                for &b in &slice[lo..limit] {
                    if bytes.contains(b) {
                        count += 1;
                        i += 1;
                        if count == min {
                            break;
                        }
                    } else {
                        if i >= hi {
                            return false;
                        }
                        count = 0;
                        i += 1;
                    }
                }
            }
            if count < min {
                if PARTIAL && i == len && i < hi + min {
                    return i - count <= hi;
                }
                return false;
            }
            lo = i;
        }
        if !PREFIX && idx + 1 == checks.len() {
            // Ordinary optional tails are omitted at compile time.
            // A retained zero-minimum tail is a delimiter-or-end test.
            return min != 0
                || hi >= len
                || if REVERSE {
                    slice[len - hi - 1..len - lo]
                        .iter()
                        .rev()
                        .any(|&b| bytes.contains(b))
                } else {
                    slice[lo..=hi].iter().any(|&b| bytes.contains(b))
                };
        }
        // Reaching past the old upper bound requires crossing a
        // contiguous run of this class. Its first rejection is a safe cap.
        let stop = (hi + max).min(len).min(RANGE);
        hi = hi.max(lo);
        if !spans.is_empty() && hi + 16 <= stop {
            let scan = &slice[hi..stop];
            hi += spans[c.bytes as usize]
                .find_nonmember(scan)
                .unwrap_or(scan.len());
            continue;
        }
        if hi < stop {
            if REVERSE {
                for &b in slice[len - stop..len - hi].iter().rev() {
                    if !bytes.contains(b) {
                        break;
                    }
                    hi += 1;
                }
            } else {
                for &b in &slice[hi..stop] {
                    if !bytes.contains(b) {
                        break;
                    }
                    hi += 1;
                }
            }
        }
    }
    *interval = (lo, hi);
    true
}

// Store the short literal beside its subscriber range. All triggers share
// a flat consumer array in literal order, both at compile time and on reload.
// The archive still carries each unpadded literal followed by its consumers.
#[derive(Debug)]
struct Trigger {
    word: [u8; WIDTH],
    width: u8,
    // Low nibble is a shared prefix length (at most LOOKS).
    // High nibble is a one-based pair batch number.
    filters: u8,
    shared_mask: u16,
    start: u32,
    stop: u32,
}

impl Trigger {
    fn new(literal: &[u8], start: usize, stop: usize) -> Option<Self> {
        let mut word = [u8::MAX; WIDTH];
        word.get_mut(..literal.len())?.copy_from_slice(literal);
        if literal.len() <= 8 {
            // Keys are lowercase. Store the ASCII mask in the unused half of a short
            // trigger. Padding sets all bits in both the mask and key,
            // so following input bytes cannot affect the comparison.
            for (mask, byte) in word[8..].iter_mut().zip(literal) {
                *mask = if byte.is_ascii_lowercase() { 0x20 } else { 0 };
            }
        }
        Some(Self {
            word,
            width: literal.len() as u8,
            filters: 0,
            shared_mask: 0,
            start: u32::try_from(start).ok()?,
            stop: u32::try_from(stop).ok()?,
        })
    }

    #[inline]
    fn shared_len(&self) -> usize {
        (self.filters & 15) as usize
    }

    #[inline]
    fn literal(&self) -> &[u8] {
        &self.word[..self.width as usize]
    }

    #[inline]
    fn confirms(&self, from_start: &[u8]) -> bool {
        if self.width <= 8 && from_start.len() >= 8 {
            let input = u64::from_ne_bytes(from_start[..8].try_into().unwrap());
            let key = u64::from_ne_bytes(self.word[..8].try_into().unwrap());
            let mask = u64::from_ne_bytes(self.word[8..].try_into().unwrap());
            input | mask == key
        } else {
            from_start[..self.width as usize].eq_ignore_ascii_case(self.literal())
        }
    }

    #[inline]
    fn range(&self) -> std::ops::Range<usize> {
        self.start as usize..self.stop as usize
    }
}

#[derive(Debug)]
struct Consumer {
    entry: Option<Box<super::limex::selection::Entry>>,
    // Replay at most depth bytes including the trigger. Zero in a
    // triggered block uses a backwards walk over the rewind class.
    depth: u16,
    rewind: u16,
    index: u32,
    start: u32,
    before: u8,
    after: u8,
    probe: Probe,
}

impl Consumer {
    fn index(&self) -> usize {
        self.index as usize
    }
}

// After a variable-width span the next literal may have no fixed
// offset. Its first two bytes must still occur inside the union of
// all possible windows. Keep the same compact bound as run_context.
#[derive(Clone, Copy, Debug, Default)]
struct PairProbe {
    bytes: [u8; 2],
    start: u8,
    // Exclusive end. Zero means that no pair was selected.
    end: u8,
}

impl PairProbe {
    fn new(right: &[Check<u16>], classes: &[ByteSet]) -> Self {
        let (mut lo, mut hi) = (0, 0);
        for pair in right.windows(2) {
            // A saturated length has no finite upper bound. Stop before
            // trusting any offsets that depend on that length.
            if hi >= RANGE {
                break;
            }
            if hi > lo && pair.iter().all(|c| c.min == 1 && c.max == 1) {
                let literal = |c: &Check<u16>| classes[c.bytes as usize].folded_literal();
                if let (Some(a), Some(b)) = (literal(&pair[0]), literal(&pair[1])) {
                    return Self {
                        bytes: [a, b],
                        start: lo as u8,
                        end: (hi + 2) as u8,
                    };
                }
            }
            lo += pair[0].min as usize;
            hi += pair[0].max as usize;
        }
        Self::default()
    }

    #[inline]
    fn permits(&self, tail: &[u8]) -> bool {
        if self.end == 0 {
            return true;
        }
        self.permits_window(tail)
    }

    // Keep the no-pair fast path separate from the SIMD search.
    fn permits_window(&self, tail: &[u8]) -> bool {
        // An incomplete write can supply the rest of the literal.
        let Some(window) = tail.get(self.start as usize..self.end as usize) else {
            return true;
        };
        // With one optional byte there are just two candidate starts.
        // Both halves use the same case mask as double Vermicelli.
        if let &[a, b, c] = window {
            let fold = |pair| u16::from_ne_bytes(pair) & 0xdfdf;
            let key = fold(self.bytes);
            return (fold([a, b]) == key) | (fold([b, c]) == key);
        }
        super::shufti::Vermicelli::pair(self.bytes, true).contains_complete(window)
    }
}

// Several subscribers can require different pairs inside overlapping
// windows. Each bit tests one subscriber, including its own bounds.
// The tables are rebuilt after snapshot load and never contain scan data.
#[derive(Debug)]
struct PairBatch {
    // First byte in the low half and second byte in the high half.
    bytes: [u32; 256],
    // Per pair start: enabled in the low half, complete in the high
    // half. An incomplete window must pass even in a complete block.
    positions: [u32; RANGE],
    end: u8,
}

impl PairBatch {
    fn compile(probes: impl Iterator<Item = PairProbe>) -> Self {
        let mut table = Self {
            bytes: [0; 256],
            positions: [0; RANGE],
            end: 0,
        };
        for (i, probe) in probes.take(16).enumerate() {
            if probe.end == 0 {
                continue;
            }
            let bit = 1u32 << i;
            let [a, b] = probe.bytes;
            // Double Vermicelli folds bit 5, including for nonletters.
            for mask in [0, 0x20] {
                table.bytes[(a ^ mask) as usize] |= bit;
                table.bytes[(b ^ mask) as usize] |= bit << 16;
            }
            let last = probe.end as usize - 2;
            for pos in &mut table.positions[probe.start as usize..=last] {
                *pos |= bit;
            }
            for pos in &mut table.positions[last..] {
                *pos |= bit << 16;
            }
            table.end = table.end.max(probe.end);
        }
        table
    }

    fn rejects(&self, tail: &[u8]) -> u16 {
        let len = tail.len().min(self.end as usize);
        if len < 2 {
            return 0;
        }
        let mut previous = self.bytes[tail[0] as usize];
        let mut found = 0;
        for (&b, &valid) in tail[1..len].iter().zip(&self.positions) {
            let current = self.bytes[b as usize];
            found |= previous & (current >> 16) & valid;
            previous = current;
        }
        ((self.positions[len - 2] >> 16) & !found) as u16
    }
}

// A small class often rules out a literal immediately. A variable prefix
// can still leave a guaranteed overlap between all starts of the next run.
#[derive(Clone, Debug)]
struct Probe {
    // Minimum space required on either side of the exclusive trigger
    // end. Truncating or saturating a length only weakens the filter.
    left: u8,
    right: u8,
    bytes: u16,
    offset: i16,
    pair: PairProbe,
}

impl Probe {
    fn new(checks: &[Check<u16>], before: usize, width: u8, classes: &[ByteSet]) -> Self {
        let (left, right) = checks.split_at(before);
        let mut best = Self {
            left: left.iter().fold(width, |n, x| n.saturating_add(x.min)),
            right: right.iter().fold(0u8, |n, x| n.saturating_add(x.min)),
            bytes: 0,
            offset: i16::MAX,
            pair: PairProbe::new(right, classes),
        };
        let mut limit = 128;
        for (reverse, list) in [(true, left), (false, right)] {
            let mut distance = 0;
            let mut earliest = 0;
            for c in list {
                let count: u32 = classes[c.bytes as usize]
                    .0
                    .iter()
                    .map(|b| b.count_ones())
                    .sum();
                if earliest + i16::from(c.min) > distance && count < limit {
                    limit = count;
                    best.bytes = c.bytes;
                    best.offset = if reverse {
                        -i16::from(width) - distance - 1
                    } else {
                        distance
                    };
                }
                earliest += i16::from(c.min);
                distance += i16::from(c.max);
                // A saturated maximum is no longer an upper bound.
                if distance >= RANGE as i16 {
                    break;
                }
            }
        }
        best
    }

    #[inline]
    fn permits(&self, classes: &[ByteSet], data: &[u8], end: usize) -> bool {
        if self.offset == i16::MAX {
            return true;
        }
        let at = end.wrapping_add_signed(self.offset as isize);
        at < data.len() && classes[self.bytes as usize].contains(data[at])
    }
}

// A mandatory one-byte check reducible to a single folded byte can be
// absorbed into the trigger. This also applies at alternation boundaries.
fn extend_trigger<'a>(
    trigger: &mut Vec<u8>,
    mut checks: &'a [Check],
    prepend: bool,
) -> &'a [Check] {
    while let Some((c, tail)) = checks.split_first() {
        if trigger.len() == WIDTH || c.min != 1 || c.max != 1 {
            break;
        }
        let Some(byte) = c.bytes.folded_literal() else {
            break;
        };
        if prepend {
            trigger.insert(0, byte);
        } else {
            trigger.push(byte);
        }
        checks = tail;
    }
    checks
}

// Follow mandatory concatenations. Look assertions consume no bytes.
// A positive repetition must contain *one* copy, but joining its last byte
// to what follows would be incorrect if the body can change between copies.
struct Required {
    max_start: usize,
    best: Vec<(Vec<u8>, Context, Context)>,
    width: usize,
    run: Vec<u8>,
    start: Context,
}

impl Required {
    fn new() -> Self {
        Self {
            max_start: usize::MAX,
            best: Vec::new(),
            width: 0,
            run: Vec::new(),
            start: Context::ANY,
        }
    }

    // An optional byte followed by a fixed delimiter still yields two
    // mandatory literal alternatives. Include that delimiter in both
    // triggers so common stems do not start every suffix verifier.
    fn expand_optional(&mut self) {
        if self.best.len() > MAX_ALTERNATIVES / 2 {
            return;
        }
        for i in 0..self.best.len() {
            let (word, before, after) = &mut self.best[i];
            let [optional, next, ..] = after.checks() else {
                continue;
            };
            if word.len() + 2 > WIDTH
                || optional.min != 0
                || optional.max != 1
                || next.min != 1
                || next.max != 1
                || next.bytes.folded_literal().is_none()
            {
                continue;
            }
            let Some(byte) = optional.bytes.folded_literal() else {
                continue;
            };
            let mut longer = word.clone();
            longer.push(byte);
            after.max_len = after.max_len.saturating_sub(1);
            after.terminal = after.terminal.saturating_sub(1);
            after.near.copy_within(1.., 0);
            after.near[LOOKS - 1] = Context::ANY.near[0];
            let arm = (longer, *before, *after);
            self.best.push(arm);
        }
    }

    fn visit(&mut self, hir: &Hir, before: Context, mut after: Context) {
        if self.width == WIDTH {
            return;
        }
        if self.run.is_empty() {
            if before.max_len > self.max_start {
                return;
            }
            self.start = before;
        }
        match hir.kind() {
            HirKind::Literal(lit) => {
                let take = WIDTH - self.run.len();
                self.run
                    .extend(lit.0.iter().take(take).map(u8::to_ascii_lowercase));
                if let Some(&b) = lit.0.get(take) {
                    after = Context::byte(b);
                }
            }
            HirKind::Class(Class::Unicode(c)) if c.iter().all(|r| r.end().is_ascii()) => {
                let mut bytes = regex_syntax::hir::ClassBytes::empty();
                for r in c.iter() {
                    bytes.push(regex_syntax::hir::ClassBytesRange::new(
                        r.start() as u8,
                        r.end() as u8,
                    ));
                }
                return self.visit(&Hir::class(Class::Bytes(bytes)), before, after);
            }
            HirKind::Class(Class::Bytes(c)) => {
                // ASCII caseless literals are represented as [Aa] by the parser.
                let fold = matches!(c.ranges(), [a,b] if a.start()==a.end() && b.start()==b.end() && a.start().eq_ignore_ascii_case(&b.start()));
                if fold {
                    self.run.push(c.ranges()[0].start().to_ascii_lowercase());
                } else {
                    if self.width == 0
                        && self.run.is_empty()
                        && c.iter()
                            .map(|r| 1 + r.end() as usize - r.start() as usize)
                            .sum::<usize>()
                            <= 3
                    {
                        self.best = c
                            .iter()
                            .flat_map(|r| r.start()..=r.end())
                            .map(|b| (vec![b.to_ascii_lowercase()], self.start, after))
                            .collect();
                        if !self.best.is_empty() {
                            self.width = 1;
                        }
                    }
                    // A literal adjacent to a small class can also form a
                    // bounded set of two-byte triggers.
                    if self.run.len() == 1
                        && self.width < 2
                        && c.iter()
                            .map(|r| 1 + r.end() as usize - r.start() as usize)
                            .sum::<usize>()
                            <= MAX_PAIR_EXPANSION
                    {
                        let mut list = vec![];
                        for r in c.iter() {
                            for b in r.start()..=r.end() {
                                list.push((
                                    vec![self.run[0], b.to_ascii_lowercase()],
                                    self.start,
                                    after,
                                ));
                            }
                        }
                        if !list.is_empty() {
                            self.best = list;
                            self.width = 2;
                        }
                    }
                    self.run.clear();
                }
            }
            HirKind::Empty | HirKind::Look(_) => {}
            HirKind::Concat(parts) => {
                let mut right = after;
                let mut contexts = Vec::with_capacity(parts.len());
                for part in parts.iter().rev() {
                    contexts.push(right);
                    right = Context::adjacent(part, right, true);
                }
                let mut left = before;
                for (part, right) in parts.iter().zip(contexts.into_iter().rev()) {
                    self.visit(part, left, right);
                    if self.width == WIDTH {
                        break;
                    }
                    left = Context::adjacent(part, left, false);
                }
                return;
            }
            HirKind::Capture(c) => return self.visit(&c.sub, before, after),
            HirKind::Repetition(r) if r.min > 0 => {
                if r.max != Some(1) {
                    after = Context::span(hir, after, true);
                }
                self.visit(&r.sub, before, after);
                self.run.clear();
            }
            HirKind::Alternation(branches) => {
                // Include an alternation only when every branch has a
                // usable trigger. Keep a shorter common trigger otherwise.
                let mut needles = Vec::new();
                let mut width = WIDTH;
                for branch in branches {
                    let mut path = Self {
                        max_start: self.max_start,
                        run: self.run.clone(),
                        start: self.start,
                        ..Self::new()
                    };
                    path.visit(branch, before, after);
                    width = width.min(path.width);
                    if width < 1
                        || width <= self.width
                        || needles.len() + path.best.len() > MAX_ALTERNATIVES
                    {
                        self.run.clear();
                        return;
                    }
                    needles.extend(path.best);
                }
                if !needles.is_empty() {
                    needles.sort_unstable();
                    needles.dedup();
                    self.width = width;
                    self.best = needles;
                }
                self.run.clear();
            }
            _ => self.run.clear(),
        }
        if self.run.len() > self.width {
            self.width = self.run.len();
            self.best = vec![(self.run.clone(), self.start, after)];
        }
    }
}

// A few mandatory triggers need no group table or mutable selection. The
// same adjacent byte checks reject false candidates before running LimEx.
#[derive(Clone, Debug)]
pub(super) struct Mandatory {
    alternatives: Box<[Alternative]>,
    common: Option<Box<super::Noodle>>,
}

#[derive(Clone, Debug)]
struct Alternative {
    matcher: super::Noodle,
    len: usize,
    before: usize,
    probe: Probe,
    checks: Box<[Check<u16>]>,
    classes: Box<[ByteSet]>,
}

impl Mandatory {
    pub(super) fn build(hir: &Hir, has_accel: bool) -> Option<Box<Self>> {
        let mut required = Required::new();
        required.visit(hir, Context::ANY, Context::ANY);
        if !(1..=4).contains(&required.best.len()) {
            return None;
        }
        // A pair found in every branch permits one quick rejection on
        // misses. Its distance from the end need not agree across arms.
        let common = match required.best.as_slice() {
            [(first, _, _), rest @ ..] if !rest.is_empty() => first
                .windows(2)
                .find(|key| {
                    key[0] != key[1]
                        && rest.iter().all(|(word, _, _)| {
                            word.windows(2).any(|p| p.eq_ignore_ascii_case(key))
                        })
                })
                .and_then(|pair| super::Noodle::new(&super::Literal::new(pair, true)))
                .map(Box::new),
            _ => None,
        };
        let mut alternatives = Vec::new();
        for (trigger, before, after) in required.best {
            let arm = Alternative::build(&trigger, before, after)?;
            if has_accel && arm.checks.is_empty() {
                return None;
            }
            alternatives.push(arm);
        }
        Some(Box::new(Self {
            alternatives: alternatives.into_boxed_slice(),
            common,
        }))
    }

    pub(super) fn heap_bytes(&self) -> usize {
        size_of_val(self)
            + self
                .alternatives
                .iter()
                .map(Alternative::heap_bytes)
                .sum::<usize>()
            + self.common.as_deref().map_or(0, size_of_val)
    }

    pub(super) fn possible(&self, data: &[u8]) -> bool {
        if data.len() >= 64
            && self
                .common
                .as_ref()
                .is_some_and(|key| !key.scan(data, 0, |_| true))
        {
            return false;
        }
        self.alternatives.iter().any(|arm| arm.possible(data))
    }
}

impl Alternative {
    fn build(trigger: &[u8], before: Context, after: Context) -> Option<Self> {
        if trigger.len() < 3 {
            return None;
        }
        let matcher = super::Noodle::new(&super::Literal::new(trigger, true))?;
        let before = before.checks();
        let after = after.checks();
        let mut classes = Vec::new();
        let mut checks = Vec::new();
        for c in before.iter().chain(after) {
            checks.push(Check {
                bytes: classes.len() as u16,
                min: c.min,
                max: c.max,
            });
            classes.push(c.bytes);
        }
        let probe = Probe::new(&checks, before.len(), trigger.len() as u8, &classes);
        Some(Self {
            matcher,
            len: trigger.len(),
            before: before.len(),
            probe,
            checks: checks.into_boxed_slice(),
            classes: classes.into_boxed_slice(),
        })
    }

    fn heap_bytes(&self) -> usize {
        size_of_val(self) + size_of_val(&*self.checks) + size_of_val(&*self.classes)
    }

    pub(super) fn possible(&self, data: &[u8]) -> bool {
        let (left, right) = self.checks.split_at(self.before);
        self.matcher.scan(data, 0, |end| {
            self.probe.permits(&self.classes, data, end)
                && permits::<true>(left, &self.classes, data, end - self.len)
                && permits::<false>(right, &self.classes, data, end)
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Plan {
    Select,
    Block,
    Stream,
}

impl Groups {
    // Rose's assembleProgramBlocks deduplicates equivalent programs.
    // Share a common prefix even when the final tests differ. Keep at
    // least one private check because a terminal delimiter has special
    // semantics. Score by the number of checks saved. The mask bounds
    // compile work and leaves later subscribers unchanged.
    fn share_lookarounds(&mut self) {
        let right = |c: &Consumer| {
            let start = c.start as usize + c.before as usize;
            &self.checks[start..start + c.after as usize]
        };
        for t in self.triggers.iter_mut() {
            let consumers = &self.consumers[t.range()];
            if consumers.len() < 2 {
                continue;
            }
            let mut best = 0;
            for (i, c) in consumers.iter().take(16).enumerate() {
                let checks = right(c);
                if checks.len() < 3 {
                    continue;
                }
                let mut masks = [0u16; LOOKS];
                for (j, other) in consumers.iter().take(16).enumerate().skip(i + 1) {
                    let tail = right(other);
                    let count = checks
                        .iter()
                        .zip(tail)
                        .take(checks.len().min(tail.len()).saturating_sub(1))
                        .take_while(|(a, b)| a == b)
                        .count();
                    for mask in &mut masks[..count] {
                        *mask |= 1 << j;
                    }
                }
                for (pos, mask) in masks.into_iter().enumerate().skip(1) {
                    let score = (pos + 1) * mask.count_ones() as usize;
                    if score > best {
                        best = score;
                        t.filters = (pos + 1) as u8;
                        t.shared_mask = mask | (1 << i);
                    }
                }
            }
        }
    }

    fn prepare_triggers(&mut self) {
        // A trigger may have several consumers. Require a particular case
        // only at positions where all of them already check for it.
        let literals = self
            .triggers
            .iter()
            .map(Trigger::literal)
            .collect::<Vec<_>>();
        self.matcher.restrict_case(&literals, |id| {
            self.consumers[self.triggers[id].range()]
                .iter()
                .try_fold((u16::MAX, u16::MAX), |(lower, upper), c| {
                    let (lo, hi) = c.entry.as_ref()?.case_masks();
                    Some((lower & lo, upper & hi))
                })
                .unwrap_or_default()
        });
        self.share_lookarounds();
        // Limit table growth and use one only when several searches
        // would visit the same bytes. Leave all other probes alone.
        const _: () = assert!(LOOKS < 16);
        let mut batches = Vec::new();
        for t in &mut self.triggers {
            if batches.len() == 15 {
                break;
            }
            let row = &mut self.consumers[t.range()];
            if row.len() < 5 {
                continue;
            }
            let probes = row.iter().take(16).map(|c| c.probe.pair);
            let mut bytes = 0;
            let mut end = 0;
            let mut count = 0;
            for p in probes.clone().filter(|p| p.end != 0) {
                bytes += usize::from(p.end - p.start);
                end = end.max(p.end);
                count += 1;
            }
            if count < 5 || bytes < 4 * end as usize {
                continue;
            }
            batches.push(PairBatch::compile(probes));
            t.filters |= (batches.len() as u8) << 4;
            for c in row.iter_mut().take(16) {
                c.probe.pair = PairProbe::default();
            }
        }
        self.pair_batches = batches.into_boxed_slice();
    }

    fn shared_filters<const PARTIAL: bool>(
        &self,
        t: &Trigger,
        data: &[u8],
        end: usize,
    ) -> (u16, (usize, usize)) {
        let batch = (t.filters >> 4) as usize;
        let mut rejected = if batch == 0 {
            0
        } else {
            self.pair_batches[batch - 1].rejects(&data[end..])
        };
        if t.shared_mask & !rejected == 0 {
            return (rejected, (0, 0));
        }
        let c = &self.consumers[t.start as usize + t.shared_mask.trailing_zeros() as usize];
        let mid = c.start as usize + c.before as usize;
        let mut interval = (0, 0);
        if !run_context::<false, PARTIAL, true>(
            &self.checks[mid..mid + t.shared_len()],
            &self.classes,
            data,
            end,
            &self.spans,
            &mut interval,
        ) {
            rejected |= t.shared_mask;
        }
        (rejected, interval)
    }

    pub(super) fn build(patterns: &[(&Hir, bool)]) -> Option<Self> {
        Self::program(patterns, Plan::Select)
    }
    fn program(patterns: &[(&Hir, bool)], plan: Plan) -> Option<Self> {
        let prefix = plan != Plan::Select;
        if patterns.len() < 32 {
            return None;
        }
        let mut triggers = BTreeMap::<Vec<u8>, Vec<Consumer>>::new();
        let mut checks = Vec::new();
        let mut classes = Vec::new();
        let mut intern = BTreeMap::new();
        let mut always = vec![true; patterns.len()];
        for (index, (hir, _)) in patterns.iter().enumerate() {
            // Prefer a short bounded replay. A block can also look
            // backwards through arbitrarily many bytes of its own input.
            let mut req = if prefix {
                Required::stream(hir)
            } else {
                Required::new()
            };
            if plan == Plan::Select || (plan == Plan::Block && req.width < 2) {
                req = Required::new();
                req.visit(hir, Context::ANY, Context::ANY);
            }
            // Injection precedes the last trigger byte. A single-byte
            // trigger therefore needs an earlier mandatory position.
            let single = plan == Plan::Block
                && req.width == 1
                && req
                    .best
                    .iter()
                    .all(|(word, b, _)| word.len() > 1 || !b.checks().is_empty());
            if prefix && req.width >= 2 {
                req.expand_optional();
            }
            if req.width >= 2 || single {
                for (mut trigger, before, after) in req.best {
                    let rewind = if prefix && before.max_len > REWIND - WIDTH {
                        let next = u16::try_from(classes.len()).ok()?;
                        *intern.entry(before.prefix_bytes).or_insert_with(|| {
                            classes.push(before.prefix_bytes);
                            next
                        })
                    } else {
                        0
                    };
                    let start = u32::try_from(checks.len()).ok()?;
                    let after = extend_trigger(&mut trigger, after.checks(), false);
                    let depth = if prefix && before.max_len <= REWIND - WIDTH {
                        before.max_len.saturating_add(trigger.len()).min(REWIND) as u16
                    } else {
                        0
                    };
                    let before = extend_trigger(&mut trigger, before.checks(), true);
                    let len = trigger.len() as u8;
                    for c in before.iter().chain(after) {
                        let next = u16::try_from(classes.len()).ok()?;
                        let bytes = *intern.entry(c.bytes).or_insert_with(|| {
                            classes.push(c.bytes);
                            next
                        });
                        checks.push(Check {
                            bytes,
                            min: c.min,
                            max: c.max,
                        });
                    }
                    let probe = Probe::new(&checks[start as usize..], before.len(), len, &classes);
                    triggers.entry(trigger).or_default().push(Consumer {
                        depth,
                        rewind,
                        entry: None,
                        probe,
                        index: u32::try_from(index).ok()?,
                        start,
                        before: before.len() as u8,
                        after: after.len() as u8,
                    });
                }
                always[index] = false;
            }
        }
        let inactive = always.iter().filter(|&&x| !x).count();
        if inactive < patterns.len() / 2 {
            return None;
        }
        let literals: Vec<_> = triggers.keys().map(Vec::as_slice).collect();
        let matcher = Triggers::new(&literals, true);
        let mut requirements = Vec::new();
        let mut gates = Vec::new();
        let mut anchors = vec![];
        if plan != Plan::Stream {
            for (i, (h, _)) in patterns.iter().enumerate() {
                requirements.push(runs::required(h));
                gates.push(if plan == Plan::Select {
                    runs::Gate::build(h)
                } else {
                    None
                });
                // Both ends are anchored, so every consumed byte must be in
                // the union of reachable classes. A final LF may follow '$'.
                if h.properties().look_set_prefix().contains(Look::Start)
                    && h.properties().look_set_suffix().contains(Look::End)
                {
                    let mut cs = ByteSet::byte(b'\n');
                    cs.include(h);
                    anchors.push((i, cs));
                }
            }
        }
        let mut consumers = Vec::with_capacity(triggers.values().map(Vec::len).sum());
        let mut packed = Vec::with_capacity(triggers.len());
        for (word, list) in triggers {
            let start = consumers.len();
            consumers.extend(list);
            packed.push(Trigger::new(&word, start, consumers.len())?);
        }
        let mut groups = Self {
            roots: None,
            pair_batches: Box::default(),
            spans: if prefix {
                classes
                    .iter()
                    .map(|set| Shufti::new(&std::array::from_fn(|b| set.contains(b as u8))))
                    .collect()
            } else {
                Box::default()
            },
            anchors: anchors.into_boxed_slice(),
            anchor_table: None,
            anchor_indices: Box::default(),
            anchor_always_mask: 0,
            always_non_anchor: false,
            classes: classes.into_boxed_slice(),
            checks: checks.into_boxed_slice(),
            gates: gates.into_boxed_slice(),
            requirements: requirements.into_boxed_slice(),
            req_indices: Box::default(),
            matcher,
            triggers: packed.into_boxed_slice(),
            consumers: consumers.into_boxed_slice(),
            always: always.into_boxed_slice(),
            inactive,
        };
        groups.init_fast_tables();
        Some(groups)
    }

    pub(super) fn init_fast_tables(&mut self) {
        let mut table = None;
        let mut indices = Vec::new();
        let mut always_mask = 0u64;
        if !self.anchors.is_empty() && self.anchors.len() <= 64 {
            let mut tbl = Box::new([0u64; 256]);
            for (bit, &(index, mask)) in self.anchors.iter().enumerate() {
                let m = 1u64 << bit;
                indices.push(index as u16);
                if self.always[index] {
                    always_mask |= m;
                }
                for b in 0..256usize {
                    if mask.contains(b as u8) {
                        tbl[b] |= m;
                    }
                }
            }
            table = Some(tbl);
        }
        self.anchor_table = table;
        self.anchor_indices = indices.into_boxed_slice();
        self.anchor_always_mask = always_mask;
        self.always_non_anchor = self.always.iter().enumerate().any(|(i, &on)| {
            on && self.requirements.get(i).copied().unwrap_or(0) == 0
                && !self.anchors.iter().any(|&(idx, _)| idx == i)
        });
        self.req_indices = self
            .requirements
            .iter()
            .enumerate()
            .filter_map(|(i, &r)| (r != 0).then_some((i as u16, r)))
            .collect();
    }

    pub(super) fn select(&self, data: &[u8], enabled: &mut Vec<bool>) -> bool {
        enabled.clear();
        enabled.extend_from_slice(&self.always);
        let mut remaining = self.inactive;
        let mut budget = data.len().max(4096);
        // Search raw bytes, then verify the full folded literal once
        // per candidate, shared by all of its consumers.
        self.matcher.candidates(data, |id, end| {
            let trigger = &self.triggers[id];
            let literal = trigger.literal();
            if end < literal.len() || !data[end - literal.len()..end].eq_ignore_ascii_case(literal)
            {
                return false;
            }
            // Subscribers of one trigger can have different lookarounds;
            // individual expressions can also have several triggers.
            for c in self.consumers[trigger.range()].iter() {
                if enabled[c.index()] || !c.probe.permits(&self.classes, data, end) {
                    continue;
                }
                let start = c.start as usize;
                let mid = start + c.before as usize;
                let stop = mid + c.after as usize;
                if permits::<false>(&self.checks[mid..stop], &self.classes, data, end)
                    && permits::<true>(
                        &self.checks[start..mid],
                        &self.classes,
                        data,
                        end - literal.len(),
                    )
                    && self.gates[c.index()]
                        .as_ref()
                        .is_none_or(|g| g.check(data, end, &mut budget))
                {
                    enabled[c.index()] = true;
                    remaining -= 1;
                }
            }
            remaining == 0
        });

        if let Some(tbl) = &self.anchor_table {
            let live_mask = if remaining == self.inactive {
                self.anchor_always_mask
            } else {
                let mut m = self.anchor_always_mask;
                for (k, &idx) in self.anchor_indices.iter().enumerate() {
                    if enabled[idx as usize] {
                        m |= 1u64 << k;
                    }
                }
                m
            };
            if live_mask != 0 {
                let mut alive = live_mask;
                let slice = &data[..data.len().min(RANGE)];
                let mut chunks = slice.chunks_exact(4);
                for c in &mut chunks {
                    alive &= tbl[c[0] as usize]
                        & tbl[c[1] as usize]
                        & tbl[c[2] as usize]
                        & tbl[c[3] as usize];
                    if alive == 0 {
                        break;
                    }
                }
                if alive != 0 {
                    for &b in chunks.remainder() {
                        alive &= tbl[b as usize];
                        if alive == 0 {
                            break;
                        }
                    }
                }
                let mut dead = live_mask & !alive;
                while dead != 0 {
                    let k = dead.trailing_zeros() as usize;
                    dead &= dead - 1;
                    enabled[self.anchor_indices[k] as usize] = false;
                }
            }
        } else if !self.anchors.is_empty() {
            let mut observed = None;
            for &(index, mask) in self.anchors.iter() {
                if !enabled[index] {
                    continue;
                }
                let seen = *observed.get_or_insert_with(|| {
                    let mut set = ByteSet::NONE;
                    for &b in &data[..data.len().min(RANGE)] {
                        set.insert(b);
                    }
                    set
                });
                if !seen.is_subset_of(mask) {
                    enabled[index] = false;
                }
            }
        }
        // On short buffers a single pass over the eight run classes is cheaper
        // than repeated per-rule scans.
        if data.len() <= 256 {
            if !self.req_indices.is_empty()
                && self
                    .req_indices
                    .iter()
                    .any(|&(idx, _)| enabled[idx as usize])
            {
                let observed = runs::observed(data);
                for &(idx, needed) in self.req_indices.iter() {
                    enabled[idx as usize] &= needed & !observed == 0;
                }
            }
            return self.always_non_anchor || enabled.contains(&true);
        }
        // For a handful of live rules, try a single necessary run on
        // each one. Otherwise share the eight-class scan over the buffer.
        if !self.req_indices.is_empty() {
            let mut checked = 0usize;
            let mut check_all = false;
            let mut more = false;
            for &(idx, needed) in self.req_indices.iter() {
                if !enabled[idx as usize] {
                    continue;
                }
                if checked < 4 {
                    checked += 1;
                    if runs::permits(data, needed) {
                        check_all = true;
                        break;
                    }
                    enabled[idx as usize] = false;
                } else {
                    more = true;
                    break;
                }
            }
            if check_all || more {
                let observed = runs::observed(data);
                for &(idx, needed) in self.req_indices.iter() {
                    enabled[idx as usize] &= needed & !observed == 0;
                }
            }
        }
        self.always_non_anchor || enabled.contains(&true)
    }

    pub(super) fn heap_bytes(&self) -> usize {
        self.roots
            .as_ref()
            .map_or(0, |r| size_of_val(&**r) + r.size())
            + size_of_val(&*self.spans)
            + self.always.len()
            + size_of_val(&*self.requirements)
            + size_of_val(&*self.req_indices)
            + size_of_val(&*self.gates)
            + size_of_val(&*self.anchors)
            + self.anchor_table.as_deref().map_or(0, size_of_val)
            + size_of_val(&*self.anchor_indices)
            + size_of_val(&*self.classes)
            + size_of_val(&*self.checks)
            + self.matcher.heap_bytes()
            + size_of_val(&*self.triggers)
            + size_of_val(&*self.pair_batches)
            + size_of_val(&*self.consumers)
            + self
                .consumers
                .iter()
                .filter_map(|c| c.entry.as_ref())
                .map(|e| e.size())
                .sum::<usize>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batched_windows_match_individual_probes_at_all_boundaries() {
        let probes = std::array::from_fn::<_, 16, _>(|i| match i {
            0 => PairProbe::default(),
            1 | 2 => PairProbe {
                bytes: *b"Ab",
                start: 2,
                end: 5,
            },
            15 => PairProbe {
                bytes: [0x9f, 0xe2],
                start: 126,
                end: 129,
            },
            _ => PairProbe {
                bytes: [i as u8, i as u8 + 1],
                start: i as u8 - 2,
                end: (7 * i) as u8,
            },
        });
        let table = PairBatch::compile(probes.iter().copied());
        let mut data = std::array::from_fn::<_, 130, _>(|i| i as u8 ^ 0x20);
        for pos in [0, 1, 2, 3, 4, 126, 127, 128] {
            for bytes in [*b"aB", [0xbf, 0xc2], [0, 0]] {
                data[pos..pos + 2].copy_from_slice(&bytes);
                for len in 0..=data.len() {
                    let input = &data[..len];
                    let mut expected = 0u16;
                    for (i, p) in probes.iter().enumerate() {
                        if !p.permits(input) {
                            expected |= 1 << i;
                        }
                    }
                    assert_eq!(table.rejects(input), expected);
                }
            }
        }
    }

    const CHUNK: usize = 4096;

    fn compile(patterns: &[&str]) -> Groups {
        let hirs: Vec<_> = patterns
            .iter()
            .copied()
            .chain(std::iter::repeat_n("filler", 32))
            .map(|s| {
                regex_syntax::ParserBuilder::new()
                    .unicode(false)
                    .utf8(false)
                    .build()
                    .parse(s)
                    .unwrap()
            })
            .collect();
        let exprs: Vec<_> = hirs.iter().map(|h| (h, false)).collect();
        Groups::build(&exprs).unwrap()
    }

    #[test]
    fn shared_triggers_and_alternatives_span_every_chunk_alignment() {
        let groups = compile(&[
            "alpha|bravo",
            "alpha",
            "bravo",
            "(?i:alPha|charlie)",
            "alpha[0-9]",
            "alpha[!@]",
            "alpha(?:bravo)?",
            "(?:alpha|)",
            r"\xFFx[0-7]",
        ]);
        let mut enabled = Vec::new();
        for pad in 0..=WIDTH {
            let mut data = vec![0; CHUNK - pad];
            data.extend_from_slice(b"alpha5 bravo \xffx2");
            groups.select(&data, &mut enabled);
            assert_eq!(
                enabled[..9],
                [true, true, true, true, true, false, true, true, true],
                "chunk split at {pad}"
            );
        }
        groups.select(b"ChArLiE", &mut enabled);
        assert!(enabled[3] && enabled[7]);
        assert!(!enabled[0] && !enabled[1] && !enabled[2]);
    }

    #[test]
    fn short_confirmation_masks_only_ascii_letters_and_unused_lanes() {
        let literal = b"az[\\\x00@9\xfflong";
        for len in 1..=literal.len() {
            let key = &literal[..len];
            let trigger = Trigger::new(key, 0, 1).unwrap();
            assert_eq!(trigger.literal(), key);
            for view in [len, len.max(8)] {
                let mut data = literal[..view].to_ascii_uppercase();
                for lane in 0..view {
                    let old = data[lane];
                    for byte in 0..=255 {
                        data[lane] = byte;
                        assert_eq!(
                            trigger.confirms(&data),
                            data[..len].eq_ignore_ascii_case(key)
                        );
                    }
                    data[lane] = old;
                }
            }
        }
    }

    #[test]
    fn variable_arms_preserve_common_suffix_checks() {
        let groups = compile(&[r"hostname:[a-z](?:[a-z]{1,6}-api|[a-z]{1,9}\.api)"]);
        let mut enabled = Vec::new();
        groups.select(b"hostname:abcdefghijkl", &mut enabled);
        assert!(!enabled[0]);
        for suffix in ["ab-api", "abcdefg-api", "ab.api", "abcdefghij.api"] {
            let data = format!("hostname:{suffix}");
            groups.select(data.as_bytes(), &mut enabled);
            assert!(enabled[0], "{data}");
        }
    }

    #[test]
    fn terminal_delimiters_are_only_required_before_more_input() {
        let groups = compile(&[
            r"tag[A-Z]{3}(?:[;,]|\z)",
            r"tag[A-Z]{3}(?:[;,]|$)",
            r"tag[A-Z]{3}(?:[;,]|(?m:$))",
            r"tag[A-Z]{3}(?:[;,]|\b)",
            r"tag[A-Z]{3}(?:[;,]|)",
            r"tag[A-Z]{3}(?:[;,]|$)?",
        ]);
        let mut enabled = Vec::new();
        groups.select(b"tagABCD", &mut enabled);
        assert_eq!(enabled[..6], [false, false, false, true, true, true]);
        for data in ["tagABC", "tagABC;", "tagABC,more", "tagABC\n", "tagABC\r\n"] {
            groups.select(data.as_bytes(), &mut enabled);
            assert!(enabled[..6].iter().all(|&v| v), "{data:?}");
        }
    }

    #[test]
    fn split_lookarounds_keep_incomplete_prefixes() {
        let classes = [
            ByteSet::byte(b' '),
            ByteSet::byte(b'a'),
            ByteSet::byte(b'b'),
            ByteSet::byte(b';'),
        ];
        let spans = classes.map(|set| Shufti::new(&std::array::from_fn(|b| set.contains(b as u8))));
        let checks = [
            Check {
                bytes: 0,
                min: 0,
                max: 2,
            },
            Check {
                bytes: 1,
                min: 1,
                max: 4,
            },
            Check {
                bytes: 2,
                min: 2,
                max: 10,
            },
            Check {
                bytes: 3,
                min: 0,
                max: 1,
            },
        ];
        for text in [
            "  aaabb;",
            "abb;",
            " abbb!",
            "  aab",
            "abz",
            "xx",
            " aabbbbbbbb;",
        ] {
            for end in 0..=text.len() {
                let bytes = &text.as_bytes()[..end];
                let unsplit = check_context::<false, true>(&checks, &classes, bytes, 0, &spans);
                for cut in 1..checks.len() {
                    let mut interval = (0, 0);
                    let split = run_context::<false, true, true>(
                        &checks[..cut],
                        &classes,
                        bytes,
                        0,
                        &spans,
                        &mut interval,
                    ) && run_context::<false, true, false>(
                        &checks[cut..],
                        &classes,
                        bytes,
                        0,
                        &spans,
                        &mut interval,
                    );
                    assert_eq!(split, unsplit, "{text:?} {end} {cut}");
                }
            }
        }
    }

    #[test]
    fn partial_runs_reject_only_irreparable_suffixes() {
        let classes = [ByteSet::ANY, ByteSet::byte(b'x')];
        let spans = classes.map(|set| Shufti::new(&std::array::from_fn(|b| set.contains(b as u8))));
        // The run can start anywhere from 0 to 'latest'. Test scalar and
        // SIMD lengths, including every way a write can cut a valid run.
        for latest in [0, 1, 5] {
            for width in [1, 3, 7, 8, 12, 16, 31] {
                let checks = [
                    Check {
                        bytes: 0,
                        min: 0,
                        max: latest,
                    },
                    Check {
                        bytes: 1,
                        min: width,
                        max: width,
                    },
                ];
                let len = usize::from(latest + width);
                for bad in 0..=len {
                    let mut data = vec![b'x'; len];
                    if bad < len {
                        data[bad] = b'!';
                    }
                    for cut in 0..=len {
                        let bytes = &data[..cut];
                        let possible = (0..=usize::from(latest)).any(|start| {
                            bytes
                                .iter()
                                .skip(start)
                                .take(usize::from(width))
                                .all(|&b| b == b'x')
                        });
                        assert_eq!(
                            check_context::<false, true>(&checks, &classes, bytes, 0, &spans),
                            possible,
                            "latest={latest} width={width} bad={bad} cut={cut}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn lookarounds_keep_variable_width_paths_and_respect_edges() {
        let groups = compile(&[
            r"k[012][a-z]{2,4}!",
            r"(?:xy|ab){1,3}[A-Z]{8,12}",
            r"[0-9]{2}[0-9 ]{0,6}keyword[a-z]*[012]{2}",
            r"\A[A-Za-z]{8,32}(?P<__kfv_eod>\z)",
            r"(?u:[é-ê])utf8(?u:☕)",
            r"(?:a|bc){4,}marker(?:[0-9]+)?!",
            r"zz[0-9]{129,200}[ab]",
        ]);
        let mut enabled = Vec::new();
        for (index, data) in [
            "k2abc!".to_string(),
            "xyabxyABCDEFGH".to_string(),
            "42 1  2 keywordaa01".to_string(),
            "alphabet\n".to_string(),
            "éutf8☕".to_string(),
            "bcabcabcmarker!".to_string(),
            format!("zz{}a", "1".repeat(200)),
        ]
        .iter()
        .enumerate()
        {
            groups.select(data.as_bytes(), &mut enabled);
            assert!(enabled[index], "expected active group {index}");
        }
        groups.select(b"k0a! xyABCDE 2keyword0 alphabet!", &mut enabled);
        assert!(!enabled[..4].contains(&true));
    }

    #[test]
    fn folded_extensions_and_fixed_probes_are_necessary_conditions() {
        let groups = compile(&[
            r"(?:ab|xy)[Qq][0-9]{43,46}",
            r"[A-Fa-f0-9]{35}:(?:key|tag)[a-z]{13}!",
            r"[0-9]{3,9}_(?:one|two)_[a-f]{2,4}!",
            r"xy(?:ab)?[0-9]{2,4}[rR]",
            r"[a-z]{129,250}:token:[0-9]{130,240}!",
            r"(?:AA|Bb)\x00\xff[A-Z0-9]{17}",
        ]);
        let examples = [
            format!("xyQ{}", "4".repeat(45)),
            format!("{}:tag{}!", "F".repeat(35), "x".repeat(13)),
            "1729_two_abc!".into(),
            "xyab454R".into(),
            format!("{}:token:{}!", "z".repeat(181), "0".repeat(199)),
        ];
        let mut enabled = vec![];
        for (i, text) in examples.iter().enumerate() {
            for split in 0..=WIDTH {
                let mut data = vec![b'#'; CHUNK - split];
                data.extend_from_slice(text.as_bytes());
                groups.select(&data, &mut enabled);
                assert!(enabled[i], "case {i} split {split}");
            }
        }
        let mut bytes = b"Bb\x00\xff".to_vec();
        bytes.extend_from_slice(&[b'3'; 17]);
        groups.select(&bytes, &mut enabled);
        assert!(enabled[5]);
        groups.select(b"xyQ123456! tagnope 111_one_! xyab45! token:", &mut enabled);
        assert!(!enabled[..6].contains(&true));
    }

    #[test]
    fn dense_triggers_cannot_exhaust_verification_of_later_matches() {
        let groups = compile(&["marker.{0,32}[a-f]{8}"]);
        let mut enabled = Vec::new();
        let mut data = b"marker!".repeat(4096);
        data.extend_from_slice(b"marker abcdefab");
        groups.select(&data, &mut enabled);
        assert!(enabled[0]);
    }
}
