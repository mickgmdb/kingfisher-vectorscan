//! Position NFA adapted from Vectorscan's src/nfa/limex_{internal.h,
//! compile.cpp,runtime_impl.h}. The common forward and self transitions
//! use bit shifts and masks. Exceptions carry arbitrary successors,
//! assertions, reports and (when requested) the earliest start offset.
//! Sparse lists of active words let us avoid scanning every position of
//! a large database when only a few paths are live.
//!
//! Copyright (c) 2015-2020, Intel Corporation. See LICENSE-VECTORSCAN
//! (BSD-3-Clause) for the redistribution conditions and disclaimer.

pub(super) mod accel;
mod checkpoint;
mod class;
mod compact;
mod compile;
mod dfa;
mod fixed;
use fixed::RunState;
mod flood;
mod gough;
mod mcclellan;
pub(super) use mcclellan::McClellan8;
mod origins;
use origins::Origins;
mod prefix;
pub(super) use prefix::BlockTail;
pub mod queue;
mod replay;
pub(super) mod runs;
pub(super) mod selection;
pub mod sheng;
mod snapshot;
mod stream;
use regex_syntax::hir::Look;
use selection::Selection;
use std::mem::{size_of, swap};

const ACCEPT: u32 = 1 << 31;
const SOM: u32 = 1 << 30;
// Each graph position creates at most one new outgoing edge set. The
// stream compiler uses the remaining high bits for a short displacement.
const EDGE_BITS: u32 = 19;
const EDGE_MASK: u32 = (1 << EDGE_BITS) - 1;
const _: () = assert!(compile::MAX_POSITIONS <= EDGE_MASK as usize);
const FINAL_LF: u32 = 1 << 18;
const UTF8_BOUNDARY: u32 = 1 << 19;
// Offset adjustment for a consuming newline in an approximate graph.
const REPORT_BACK: u32 = 1 << 20;
const CLOSING: u32 = 1 << 23;
const UCP_WORD: u32 = 1 << 21;
const UCP_NONWORD: u32 = 1 << 22;
const UNICODE: u32 = Look::WordUnicode as u32
    | Look::WordUnicodeNegate as u32
    | Look::WordStartUnicode as u32
    | Look::WordEndUnicode as u32
    | Look::WordStartHalfUnicode as u32
    | Look::WordEndHalfUnicode as u32;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
struct Edge {
    dest: u32,
    guard: u32,
}

#[derive(Clone, Debug, Default)]
struct Word {
    // The LimEx reachMap redirects a byte to one of the distinct
    // reachability masks for these 64 positions.
    reach_map: u16,
    // A triggered engine can store an additional exception mask
    // per byte class at this offset from its ordinary reach mask.
    exception_offset: u16,
    reach_base: u32,
    shift: u64,
    stay: u64,
    exception: u64,
}

/// Temporary index into the final table. Bound the work for colliding
/// inputs, including untrusted snapshots. A probe miss only loses sharing.
struct ReachMaps(Vec<u16>);

// Each word creates at most one byte map. Reserve u16::MAX as an empty slot.
const _: () = assert!(compile::MAX_POSITIONS < 64 * (u16::MAX as usize - 1));

impl ReachMaps {
    fn new(words: usize) -> Self {
        Self(vec![u16::MAX; (2 * words).next_power_of_two()])
    }

    fn intern(&mut self, maps: &mut Vec<[u8; 256]>, map: [u8; 256]) -> u16 {
        let mut bits = 0u64;
        for bytes in map.as_chunks::<8>().0 {
            bits = bits.rotate_left(7) ^ u64::from_le_bytes(*bytes);
        }
        let hash = bits.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32;
        let mask = self.0.len() - 1;
        let start = hash as usize & mask;
        let id = maps.len() as u16;
        for i in 0..16 {
            let slot = &mut self.0[(start + i) & mask];
            if *slot == u16::MAX {
                *slot = id;
                break;
            }
            if maps[*slot as usize] == map {
                return *slot;
            }
        }
        maps.push(map);
        id
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct Limex {
    prefixes: Option<Box<prefix::Program>>,
    dfa: Option<Box<dfa::Dfa>>,
    mandatory: Option<Box<super::groups::Mandatory>>,
    multiline: Box<[Replay]>,
    recheck: Box<[Replay]>,
    fuzzy_replay: Box<[(usize, bool)]>,
    suffix_queues: Option<Box<selection::Queues>>,
    run_class: Option<Box<fixed::Run>>,
    mpv: Option<Box<super::mpv::Mpv>>,
    castle: Option<std::sync::Arc<super::castle::Castle>>,
    words: Vec<Word>,
    reach_maps: Vec<[u8; 256]>,
    reach_table: Vec<u64>,
    first: u64,
    starts: Vec<Vec<(usize, u64)>>,
    guarded: Vec<Edge>,
    exceptions: Vec<u32>,
    edge_sets: Vec<u32>,
    edges: Vec<Edge>,
    reports: usize,
    ends: Vec<usize>,
    alphabet: Option<mcclellan::Alphabet>,
    accel: Option<accel::Accel>,
    looks: u32,
    relative_width: u16,
    som: bool,
    defer_final_lf: bool,
    guarded_accepts: bool,
    tables_verified: bool,
}

#[derive(Clone, Debug)]
struct Active {
    bits: Vec<u64>,
    live: Vec<usize>,
    origins: Origins,
}

impl Active {
    fn clear(&mut self) {
        self.origins.clear();
        for w in self.live.drain(..) {
            self.bits[w] = 0;
        }
    }

    #[inline]
    fn insert(&mut self, word: usize, bits: u64) {
        if bits != 0 {
            let slot = &mut self.bits[word];
            let was_empty = *slot == 0;
            *slot |= bits;
            if was_empty {
                self.live.push(word);
            }
        }
    }

    // SAFETY: caller guarantees `word < self.bits.len()`.
    #[inline(always)]
    unsafe fn insert_unchecked(&mut self, word: usize, bits: u64) {
        if bits != 0 {
            let slot = unsafe { self.bits.get_unchecked_mut(word) };
            let was_empty = *slot == 0;
            *slot |= bits;
            if was_empty {
                self.live.push(word);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Delivered {
    offset: u64,
    bits: u64,
}

// Sparse groups of expressions whose deferred assertions have a
// separate report key on the next stream write. Store a 32-bit range
// and mask in eight bytes even for an isolated high report number.
#[derive(Clone, Copy, Debug)]
pub(super) struct Replay {
    base: u32,
    bits: u32,
}

impl Replay {
    fn pack(indices: &[usize]) -> Box<[Self]> {
        debug_assert!(indices.windows(2).all(|w| w[0] < w[1]));
        let mut groups = Vec::<Self>::new();
        for &index in indices {
            let base = u32::try_from(index).unwrap() & !31;
            if groups.last().map(|g| g.base) != Some(base) {
                groups.push(Self { base, bits: 0 });
            }
            groups.last_mut().unwrap().bits |= 1 << (index % 32);
        }
        groups.into_boxed_slice()
    }

    fn contains(groups: &[Self], index: usize) -> bool {
        groups
            .binary_search_by_key(&(index as u32 & !31), |g| g.base)
            .is_ok_and(|i| groups[i].bits & (1 << (index % 32)) != 0)
    }

    fn clear(groups: &[Self], reports: &mut Reports, offset: u64) {
        for g in groups {
            let last = &mut reports.last[g.base as usize / 64][offset as usize & 1];
            if last.offset == offset {
                last.bits &= !(u64::from(g.bits) << (g.base & 32));
            }
        }
    }

    pub(super) fn visit(self, mut f: impl FnMut(usize)) {
        let mut bits = self.bits;
        while bits != 0 {
            f((self.base + bits.trailing_zeros()) as usize);
            bits &= bits - 1;
        }
    }
}

#[derive(Clone, Debug)]
struct Reports {
    prior: selection::Prior,
    ready: Vec<usize>,
    from: Vec<u64>,
    // Only meaningful within one write, after a prior non-empty write.
    resumed_at: u64,
    // Bitmask of touched `last` entries (0..63); bit 63 means slot >= 63 was
    // touched so reset falls back to filling the whole Vec.
    dirty: u64,
    // A chunk-end probe can report matches which the first byte of the
    // following chunk also establishes. The second slot covers a deferred
    // end-before-final-LF assertion at the previous boundary.
    last: Vec<[Delivered; 2]>,
}

impl Reports {
    #[inline]
    fn mark_dirty(&mut self, slot: usize) {
        self.dirty |= 1u64 << slot.min(63);
    }

    #[inline]
    fn clear_last(&mut self) {
        let mut dirty = self.dirty;
        if dirty == 0 {
            return;
        }
        self.dirty = 0;
        if dirty & (1u64 << 63) != 0 {
            self.last.fill([Delivered::default(); 2]);
            return;
        }
        while dirty != 0 {
            let slot = dirty.trailing_zeros() as usize;
            dirty &= dirty - 1;
            self.last[slot] = [Delivered::default(); 2];
        }
    }

    #[inline]
    fn probed(&self, offset: u64) -> bool {
        offset != 0 && offset == self.resumed_at
    }

    #[inline]
    fn claim(&mut self, index: usize, offset: u64) -> bool {
        // Only this boundary or its predecessor can be revisited. A tag
        // resets a 64-report block lazily on first use.
        let slot = index / 64;
        self.mark_dirty(slot);
        let last = &mut self.last[slot][offset as usize & 1];
        if last.offset != offset {
            *last = Delivered { offset, bits: 0 };
        }
        let bit = 1u64 << (index % 64);
        let fresh = last.bits & bit == 0;
        last.bits |= bit;
        fresh
    }

    #[inline]
    fn queue(&mut self, index: usize, from: u64, offset: u64, adjusted: bool) {
        let Some(end) = offset.checked_sub(adjusted as u64) else {
            return;
        };
        let fresh = self.claim(index, end);
        if fresh {
            self.ready.push((index << 1) | adjusted as usize);
        }
        // Only SOM expressions need per-ID merger storage. A boundary
        // probe may already have emitted this end on the previous write.
        let slot = if adjusted {
            index + 64 * self.last.len()
        } else {
            index
        };
        if let Some(origin) = self.from.get_mut(slot) {
            *origin = if fresh { from } else { (*origin).min(from) };
        }
    }

    // An editable LF at the next position can report the same end with
    // an earlier start. Keep ordinary SOM reports for one transition, in
    // the same slots used by adjusted edges. The right-edge probe flushes
    // the remaining keys before returning to the caller.
    fn defer_som(&mut self, offset: u64, report: &mut impl FnMut(usize, u64, u64) -> bool) -> bool {
        let stride = 64 * self.last.len();
        let mut pending = 0;
        for i in 0..self.ready.len() {
            let key = self.ready[i];
            let index = key >> 1;
            if key & 1 == 0 {
                self.ready[pending] = key | 1;
                pending += 1;
            } else if report(index, self.from[stride + index], offset - 1) {
                self.ready.clear();
                return true;
            }
        }
        self.ready.truncate(pending);
        for key in &self.ready {
            let index = key >> 1;
            self.from[stride + index] = self.from[index];
        }
        false
    }

    fn emit(
        &mut self,
        nfa: &Limex,
        next: Option<&Active>,
        offset: u64,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        if self.ready.len() > 1 && matches!(self.prior, selection::Prior::ClassPair(..)) {
            nfa.order_mixed(self, offset, next.is_some());
        }
        // Limit projection to the small classified heaps ordered above.
        let project =
            self.ready.len() <= 8 && matches!(self.prior, selection::Prior::ClassPair(..));
        let combined = matches!(self.prior, selection::Prior::ClassPair(u16::MAX, _));
        for key in self.ready.drain(..) {
            let index = key >> 1;
            let slot = if key & 1 != 0 {
                index + 64 * self.last.len()
            } else {
                index
            };
            if project
                && next.is_some_and(|bits| {
                    nfa.project_before_guard(bits, index, combined, |i| report(i, 0, offset + 1))
                })
            {
                return true;
            }
            if report(
                index,
                self.from.get(slot).copied().unwrap_or(0),
                offset - (key & 1) as u64,
            ) {
                return true;
            }
        }
        false
    }
}

#[derive(Clone, Debug)]
pub(super) struct State {
    prefix_history: [u8; prefix::WIDTH],
    prefix_width: u8,
    run: RunState,
    mpv: Option<Box<super::mpv::State>>,
    castle: Option<Box<super::castle::State>>,
    current: Active,
    next: Active,
    reports: Reports,
    offset: u64,
    previous: Option<u8>,
    prev_unicode_word: bool,
    pending: [u8; 4],
    pending_len: usize,
    final_lf: Option<u32>,
    cache: mcclellan::Cache,
    pub(super) single_eligible: [u64; 2],
    selection: Option<Selection>,
    saved: Vec<(usize, u64)>,
}

fn bytes<T>(v: &Vec<T>) -> usize {
    size_of::<T>() * v.capacity()
}

impl State {
    pub(super) fn heap_bytes(&self) -> usize {
        let active = |a: &Active| bytes(&a.live) + bytes(&a.bits) + a.origins.heap_bytes();
        active(&self.current)
            + active(&self.next)
            + self.mpv.as_deref().map_or(0, super::mpv::State::heap_bytes)
            + self
                .castle
                .as_deref()
                .map_or(0, super::castle::State::heap_bytes)
            + bytes(&self.reports.ready)
            + bytes(&self.reports.from)
            + bytes(&self.reports.last)
            + bytes(&self.saved)
            + self.cache.heap_bytes()
            + self.selection.as_ref().map_or(0, Selection::heap_bytes)
    }

    pub(super) fn reset(&mut self) {
        if let Some(mpv) = &mut self.mpv {
            mpv.reset();
        }
        if let Some(castle) = &mut self.castle {
            castle.reset();
        }
        match &mut self.run {
            RunState::Class(length) => *length = 0,
            RunState::Rotated(_) => {
                self.next.bits.fill(0);
                self.run = RunState::Plain;
            }
            RunState::Ending(_) => {
                self.current.bits.fill(0);
                self.run = RunState::Plain;
            }
            RunState::Plain => {}
        }
        if self.prefix_width != 0 {
            self.prefix_history.fill(0);
        }
        self.current.clear();
        self.next.clear();
        self.offset = 0;
        self.previous = None;
        self.prev_unicode_word = false;
        self.pending_len = 0;
        self.final_lf = None;
        self.reports.ready.clear();
        self.reports.resumed_at = 0;
        self.reports.prior = selection::Prior::Empty;
        self.reports.clear_last();
    }
}

// A guard is a conjunction of assertions at the boundary between bytes.
// None plus !eod denotes an unknown next byte at a stream chunk boundary.
fn assertions(
    prev: Option<u8>,
    next: Option<u8>,
    eod: bool,
    prev_word: bool,
    next_word: Option<bool>,
) -> u32 {
    use Look::*;
    let mut mask = 0;
    if prev.is_none() {
        mask |= Start as u32;
    }
    // Vectorscan does not start a new line after the final newline.
    // At a chunk boundary the following byte is still unknown.
    if prev.is_none() || (prev == Some(b'\n') && next.is_some()) {
        mask |= StartLF as u32 | StartCRLF as u32;
    }
    let left = prev.is_some_and(regex_syntax::is_word_byte);
    if !left {
        mask |= WordStartHalfAscii as u32;
    }
    if !prev_word {
        mask |= WordStartHalfUnicode as u32;
    }
    if next.is_none() && !eod {
        // UTF-8 scans hold back incomplete scalars at a chunk boundary.
        return mask | UTF8_BOUNDARY;
    }
    if !matches!(next, Some(0x80..=0xbf)) {
        mask |= UTF8_BOUNDARY;
    }
    if eod {
        mask |= End as u32 | FINAL_LF;
    }
    if eod || next == Some(b'\n') {
        mask |= EndLF as u32;
    }
    if prev == Some(b'\r') && next != Some(b'\n') {
        mask |= StartCRLF as u32;
    }
    if eod || next == Some(b'\r') || (next == Some(b'\n') && prev != Some(b'\r')) {
        mask |= EndCRLF as u32;
    }
    let right = next.is_some_and(regex_syntax::is_word_byte);
    if !right {
        mask |= WordEndHalfAscii as u32;
    }
    mask |= match (left, right) {
        (true, false) => WordAscii as u32 | WordEndAscii as u32,
        (false, true) => WordAscii as u32 | WordStartAscii as u32,
        _ => WordAsciiNegate as u32,
    };
    // nfagraph/ng_asserts.cpp: UCP prefilters allow a high byte in both
    // character classes. Exact Unicode assertions still use the scalar below.
    mask |= if matches!(prev, Some(128..)) || matches!(next, Some(128..)) {
        UCP_WORD | UCP_NONWORD
    } else if left != right {
        UCP_WORD
    } else {
        UCP_NONWORD
    };
    if let Some(right) = next_word {
        if !right {
            mask |= WordEndHalfUnicode as u32;
        }
        mask |= match (prev_word, right) {
            (true, false) => WordUnicode as u32 | WordEndUnicode as u32,
            (false, true) => WordUnicode as u32 | WordStartUnicode as u32,
            _ => WordUnicodeNegate as u32,
        };
    } else {
        // Continuation bytes cannot satisfy a Unicode boundary.
        mask &= !UNICODE;
    }
    mask
}

struct Step<'a> {
    next: &'a mut Active,
    reports: &'a mut Reports,
    byte: Option<u8>,
    mask: u32,
    offset: u64,
    final_lf_only: bool,
    selection: Option<&'a Selection>,
}

impl Limex {
    // Vectorscan deduplicates reports within a write. A fresh assertion
    // at the first boundary of the next write can share an endpoint with
    // a prior unguarded accept. A vacuous expression already accepts at
    // every offset, so it has no independent assertion reports.
    #[cfg(test)]
    pub(super) fn enable_boundary_replay(
        &mut self,
        allowed: impl Fn(usize) -> bool,
        aliased: impl Fn(usize) -> bool,
    ) {
        self.enable_boundary_replay_with(allowed, |i| aliased(i).then_some(i), None);
    }

    pub(super) fn enable_boundary_replay_with(
        &mut self,
        allowed: impl Fn(usize) -> bool,
        alias: impl Fn(usize) -> Option<usize>,
        roots: Option<&selection::Roots>,
    ) {
        if self.looks == 0 {
            return;
        }
        const EARLY: u8 = 1;
        const DEFERRED: u8 = 2;
        const VACUOUS: u8 = 4;
        const LF: u8 = 8;
        const FINAL: u8 = 16;
        const OTHER: u8 = 32;
        let mut paths = vec![0u8; self.reports];
        for (root, edges) in [(false, &self.edges), (true, &self.guarded)] {
            for edge in edges {
                if edge.dest & ACCEPT == 0
                    || (edge.guard & REPORT_BACK != 0 && edge.guard & Look::End as u32 == 0)
                {
                    continue;
                }
                let flags = &mut paths[(edge.dest & !(ACCEPT | SOM)) as usize];
                if edge.guard & !UTF8_BOUNDARY == 0 {
                    *flags |= if root { VACUOUS } else { EARLY };
                } else {
                    *flags |= DEFERRED;
                    if edge.guard & !(Look::WordAscii as u32) != Look::EndLF as u32 {
                        *flags |= OTHER;
                    }
                    if edge.guard & Look::EndLF as u32 != 0 {
                        *flags |= LF;
                    }
                    if edge.guard & (FINAL_LF | REPORT_BACK) != 0 {
                        *flags |= FINAL;
                    }
                }
            }
        }
        let suppressed = if self.looks & (Look::EndLF as u32 | FINAL_LF) != 0 && !self.som {
            self.merge_lf_suffixes(&mut paths, DEFERRED | LF, roots, DEFERRED, &alias)
        } else {
            Vec::new()
        };
        let mut multiline = Vec::new();
        let mut recheck = Vec::new();
        for (index, flags) in paths.into_iter().enumerate() {
            if flags & (DEFERRED | VACUOUS) != DEFERRED || !allowed(index) {
                continue;
            }
            // A different expression sharing the same report key may
            // have already delivered the unguarded endpoint.
            let early = flags & EARLY != 0 || alias(index).is_some();
            if early {
                recheck.push(index);
            }
            if flags & LF != 0 || (flags & FINAL != 0 && early) {
                multiline.push(index);
            }
        }
        self.recheck = Replay::pack(&recheck);
        // Ordinary replay indices name reports. Indices with the high
        // bit set name terminal positions to suppress on LF replay,
        // or on the EOD probe when both high bits are set.
        // All sorted ranges use a single packed allocation.
        multiline.extend(suppressed);
        self.enable_multiline(multiline.into_boxed_slice());
    }

    pub(super) fn begin_write(&self, state: &mut State) -> &[Replay] {
        // A split UTF-8 scalar leaves the position graph at the preceding
        // boundary. Its first byte already belongs to the previous write,
        // so an assertion there shares that write's deduplication key.
        if state.offset == 0 || state.pending_len != 0 || self.recheck.is_empty() {
            return &[];
        }
        state.reports.resumed_at = state.offset;
        Replay::clear(&self.recheck, &mut state.reports, state.offset);
        &self.recheck
    }

    // A terminal multiline dollar has two native report paths, a normal
    // newline accept and an acceptEod after the final LF. Stream close
    // deduplicates the second path independently of earlier writes.
    pub(super) fn enable_multiline(&mut self, reports: Box<[usize]>) {
        self.multiline = Replay::pack(&reports);
    }

    pub(super) fn enable_fuzzy_replay(
        &mut self,
        expressions: &[(&regex_syntax::hir::Hir, bool)],
        indices: &[usize],
        ext: &[crate::Ext],
        patterns: &[crate::Pattern],
    ) {
        use regex_syntax::hir::{Hir, HirKind};
        // An intact literal pair can trigger a suffix even if the budget
        // breaks the literal into distance+1 pieces. Estimate when the
        // separate LF-to-acceptEod edge survives literal extraction.
        fn longest_literal(hir: &Hir) -> usize {
            match hir.kind() {
                HirKind::Literal(lit) => lit.0.len(),
                HirKind::Capture(c) => longest_literal(&c.sub),
                HirKind::Concat(parts) => parts.iter().map(longest_literal).max().unwrap_or(0),
                _ => 0,
            }
        }
        self.fuzzy_replay = expressions
            .iter()
            .enumerate()
            .filter_map(|(i, (hir, _))| {
                let key = indices[i];
                let d = ext[key].edit_distance.max(ext[key].hamming_distance);
                (d > 0
                    && hir.properties().look_set().contains(Look::EndLF)
                    && !patterns[key].flags.contains(crate::Flag::SINGLEMATCH))
                .then(|| {
                    (
                        i,
                        (expressions[i].1 && hir.properties().maximum_len().is_none())
                            || longest_literal(hir) < 2 * (d as usize + 1),
                    )
                })
            })
            .collect();
    }

    pub(super) fn begin_fuzzy_close<'a>(
        &'a self,
        state: &'a mut State,
    ) -> impl Iterator<Item = usize> + 'a {
        self.fuzzy_replay.iter().map(move |&(i, _)| {
            for slot in &mut state.reports.last[i / 64] {
                slot.bits &= !(1 << (i % 64));
            }
            i
        })
    }

    pub(super) fn begin_close(&self, state: &mut State) -> &[Replay] {
        // The LF of an approximate final-dollar expression may have
        // been substituted. Its adjusted accept still targets offset-1.
        if state.offset == 0 || (state.final_lf.is_none() && self.looks & REPORT_BACK == 0) {
            return &[];
        }
        let offset = state.offset - 1;
        // Clearing report deduplication must not visit position masks.
        let n = self.multiline.partition_point(|g| g.base < ACCEPT);
        let reports = &self.multiline[..n];
        Replay::clear(reports, &mut state.reports, offset);
        reports
    }

    pub(super) fn guard_utf8_empty(&mut self, reports: &[usize]) {
        if reports.is_empty() {
            return;
        }
        for edge in &mut self.guarded {
            if edge.dest & ACCEPT != 0 {
                let report = (edge.dest & !(ACCEPT | SOM)) as usize;
                if reports.binary_search(&report).is_ok() {
                    edge.guard |= UTF8_BOUNDARY;
                    self.looks |= UTF8_BOUNDARY;
                }
            }
        }
    }

    pub(super) fn heap_bytes(&self) -> usize {
        self.run_class.as_deref().map_or(0, fixed::Run::heap_bytes)
            + self.mpv.as_deref().map_or(0, super::mpv::Mpv::heap_bytes)
            + self
                .castle
                .as_deref()
                .map_or(0, super::castle::Castle::heap_bytes)
            + self.dfa.as_deref().map_or(0, dfa::Dfa::bytes)
            + std::mem::size_of_val(&*self.multiline)
            + std::mem::size_of_val(&*self.recheck)
            + std::mem::size_of_val(&*self.fuzzy_replay)
            + self
                .suffix_queues
                .as_deref()
                .map_or(0, selection::Queues::size)
            + self
                .mandatory
                .as_deref()
                .map_or(0, super::groups::Mandatory::heap_bytes)
            + self
                .prefixes
                .as_deref()
                .map_or(0, prefix::Program::heap_bytes)
            + match &self.accel {
                Some(accel::Accel::Offset(plan)) => plan.heap_bytes(),
                _ => 0,
            }
            + bytes(&self.words)
            + bytes(&self.reach_maps)
            + bytes(&self.reach_table)
            + bytes(&self.edge_sets)
            + bytes(&self.starts)
            + self.starts.iter().map(bytes).sum::<usize>()
            + bytes(&self.guarded)
            + bytes(&self.exceptions)
            + bytes(&self.edges)
            + bytes(&self.ends)
            + self.alphabet.as_ref().map_or(0, |a| a.size())
    }

    pub(super) fn start(&self) -> State {
        let rose = self.prefixes.is_some() && self.words.is_empty();
        // A streaming Rose leftfix has one SOM position without
        // general LimEx transition tables. A fixed role needs none.
        let words =
            if let Some(fixed::Run::Chain(_) | fixed::Run::Ending(_)) = self.run_class.as_deref() {
                // Preserve the position numbering in VSS checkpoints.
                self.positions().div_ceil(64)
            } else if self.dfa.is_some() || (rose && self.som) {
                1
            } else {
                self.words.len()
            };
        let seeded = self.alphabet.as_ref().is_some_and(|a| a.seeded());
        let active = |words, som| {
            let mut bits = vec![0u64; words];
            // Fault 4 KiB pages during worker creation so zero-initialized
            // anonymous mappings do not take minor page faults in the first scan.
            if words >= 512 {
                let ptr = bits.as_mut_ptr();
                for i in (0..words).step_by(512) {
                    // SAFETY: `i < words == bits.len()`.
                    unsafe {
                        ptr.add(i).write_volatile(0);
                    }
                }
                // SAFETY: `words >= 512`, so `words - 1 < bits.len()`.
                unsafe {
                    ptr.add(words - 1).write_volatile(0);
                }
            }
            Active {
                bits,
                live: Vec::with_capacity(if seeded && words > 0 { 16 } else { 0 }),
                origins: Origins::new(
                    if som { self.positions() } else { 0 },
                    // Wide UTF-8 classes can have hundreds of positions, but
                    // only the paths for the current scalar are usually live.
                    // Dense frontiers promote themselves after sixteen starts.
                    self.prefixes.is_some()
                        || self.positions() >= 1024
                        || (self.positions() >= 256 && self.guarded.len() >= 16),
                ),
            }
        };
        State {
            single_eligible: [0; 2],
            mpv: self.mpv.as_deref().map(super::mpv::Mpv::start),
            castle: self.castle.as_ref().map(super::castle::Castle::start),
            run: if matches!(self.run_class.as_deref(), Some(fixed::Run::Class(_))) {
                RunState::Class(0)
            } else {
                RunState::Plain
            },
            prefix_history: [0; prefix::WIDTH],
            prefix_width: self.prefixes.as_ref().map_or(0, |p| p.width() as u8),
            current: active(words, self.som),
            next: if self.dfa.is_some() {
                active(0, false)
            } else {
                active(words, self.som)
            },
            reports: Reports {
                prior: selection::Prior::Empty,
                ready: Vec::with_capacity(if seeded { 4 } else { 0 }),
                resumed_at: 0,
                dirty: 0,
                from: if self.som && !rose && self.dfa.is_none() {
                    let extra = if self.looks & REPORT_BACK != 0 {
                        self.reports.div_ceil(64) * 64
                    } else {
                        0
                    };
                    vec![0; self.reports + extra]
                } else {
                    Vec::new()
                },
                last: if rose || self.mpv.is_some() || self.castle.is_some() {
                    Vec::new()
                } else {
                    vec![[Delivered::default(); 2]; self.reports.div_ceil(64)]
                },
            },
            offset: 0,
            previous: None,
            prev_unicode_word: false,
            pending: [0; 4],
            pending_len: 0,
            final_lf: None,
            cache: if seeded {
                mcclellan::Cache::seeded(words >= 512)
            } else {
                mcclellan::Cache::default()
            },
            selection: None,
            saved: Vec::new(),
        }
    }

    #[inline]
    pub(super) fn positions(&self) -> usize {
        self.ends.last().copied().unwrap_or(0)
    }

    #[inline]
    fn outgoing(&self, pos: usize) -> &[Edge] {
        let (index, _) = self.exception(pos);
        self.edge_set(index)
    }
    #[inline]
    fn edge_set(&self, index: usize) -> &[Edge] {
        let lo = self.edge_sets[index] as usize;
        let hi = self.edge_sets[index + 1] as usize;
        &self.edges[lo..hi]
    }

    // SAFETY: caller guarantees `self.tables_verified && index + 1 < self.edge_sets.len()`.
    #[inline(always)]
    unsafe fn edge_set_unchecked(&self, index: usize) -> &[Edge] {
        debug_assert!(self.tables_verified && index + 1 < self.edge_sets.len());
        unsafe {
            let lo = *self.edge_sets.get_unchecked(index) as usize;
            let hi = *self.edge_sets.get_unchecked(index + 1) as usize;
            std::slice::from_raw_parts(self.edges.as_ptr().add(lo), hi - lo)
        }
    }

    #[inline]
    fn reach(&self, word: usize, byte: u8) -> u64 {
        let word = &self.words[word];
        let map = &self.reach_maps[word.reach_map as usize];
        self.reach_table[word.reach_base as usize + map[byte as usize] as usize]
    }

    pub(super) fn verify_tables(&mut self) {
        self.tables_verified = self.check_tables();
    }

    fn check_tables(&self) -> bool {
        let n = self.words.len();
        if n == 0 || self.edge_sets.len() < 2 {
            return false;
        }
        for (w, word) in self.words.iter().enumerate() {
            let Some(map) = self.reach_maps.get(word.reach_map as usize) else {
                return false;
            };
            let max_col = map.iter().copied().max().unwrap_or(0) as usize;
            let Some(end) = (word.reach_base as usize)
                .checked_add(max_col)
                .and_then(|v| v.checked_add(word.exception_offset as usize))
            else {
                return false;
            };
            if end >= self.reach_table.len() {
                return false;
            }
            if w + 1 == n && word.shift >> 63 != 0 {
                return false;
            }
        }
        for pair in self.edge_sets.windows(2) {
            let lo = pair[0] as usize;
            let hi = pair[1] as usize;
            if lo > hi || hi > self.edges.len() {
                return false;
            }
        }
        for edge in &self.edges {
            if edge.dest & ACCEPT == 0 && (edge.dest as usize) / 64 >= n {
                return false;
            }
        }
        self.check_exceptions(n, self.edge_sets.len() - 1)
    }

    // Expose the caller's byte and final-LF constants in the inner
    // exceptional-edge loop, including on lazy DFA cache misses.
    #[inline(always)]
    fn follow(&self, step: &mut Step<'_>, edge: Edge, start: u64) {
        if edge.guard & !(step.mask | REPORT_BACK) != 0 {
            return;
        }
        let dest = (edge.dest & !(ACCEPT | SOM)) as usize;
        if step.final_lf_only
            && edge.guard & FINAL_LF == 0
            && (edge.dest & ACCEPT == 0
                || edge.guard & Look::EndLF as u32 == 0
                || !Replay::contains(&self.multiline, dest))
        {
            return;
        }
        if edge.dest & ACCEPT != 0 {
            // The preceding write's right-edge probe has already emitted
            // every unguarded accept. Only new assertions can report here.
            if step.reports.probed(step.offset) && edge.guard & !UTF8_BOUNDARY == 0 {
                return;
            }
            if step.mask & CLOSING != 0 && edge.guard & Look::End as u32 == 0 {
                if let Ok(i) = self
                    .fuzzy_replay
                    .binary_search_by_key(&dest, |&(key, _)| key)
                {
                    if edge.guard & REPORT_BACK == 0 || !self.fuzzy_replay[i].1 {
                        return;
                    }
                }
            }
            step.reports.queue(
                dest,
                if edge.dest & SOM != 0 { start } else { 0 },
                step.offset,
                edge.guard & REPORT_BACK != 0,
            );
        } else if let Some(byte) = step.byte {
            let w = dest / 64;
            let bit = 1 << (dest % 64);
            if self.reach(w, byte) & bit == 0 {
                return;
            }
            if edge.dest & SOM != 0 {
                step.next
                    .origins
                    .write(dest, start, step.next.bits[w] & bit != 0);
            }
            step.next.insert(w, bit);
        }
    }

    // Boundary-only probe (no byte consumed): only ACCEPT edges can fire.
    // Skips `self.guarded` when no guarded root accepts, skips direct-only
    // exception positions, and in two-pass EOD separation (`check_mask != 0`)
    // reports whether any guarded accept matches `check_mask` so pass 2 can
    // be skipped completely when none exist.
    #[inline]
    fn probe_edge(
        &self,
        current: &Active,
        selection: Option<&Selection>,
        reports: &mut Reports,
        mask: u32,
        check_mask: u32,
        offset: u64,
    ) -> bool {
        let mut has_guarded = false;
        let probed = reports.probed(offset);
        let closing = mask & CLOSING != 0;
        let allow = mask | REPORT_BACK;
        let check_allow = check_mask | REPORT_BACK;
        let mut try_edge = |edge: Edge, start: u64| {
            if edge.dest & ACCEPT == 0 {
                return;
            }
            if edge.guard & !allow != 0 {
                if check_mask != 0 && edge.guard & !check_allow == 0 {
                    has_guarded = true;
                }
                return;
            }
            if probed && edge.guard & !UTF8_BOUNDARY == 0 {
                return;
            }
            let dest = (edge.dest & !(ACCEPT | SOM)) as usize;
            if closing && edge.guard & Look::End as u32 == 0 {
                if let Ok(i) = self
                    .fuzzy_replay
                    .binary_search_by_key(&dest, |&(key, _)| key)
                {
                    if edge.guard & REPORT_BACK == 0 || !self.fuzzy_replay[i].1 {
                        return;
                    }
                }
            }
            reports.queue(
                dest,
                if edge.dest & SOM != 0 { start } else { 0 },
                offset,
                edge.guard & REPORT_BACK != 0,
            );
        };
        if self.guarded_accepts {
            let guarded = selection.map_or(&self.guarded, |s| &s.guarded);
            for &edge in guarded {
                try_edge(edge, offset);
            }
        }
        let skip = if mask & Look::End as u32 != 0 && probed {
            ACCEPT | SOM
        } else {
            0
        };
        let check_multiline = skip != 0 && self.multiline.last().is_some_and(|g| g.base >= skip);
        for &w in &current.live {
            let mut special = current.bits[w] & self.words[w].exception;
            while special != 0 {
                let pos = w * 64 + special.trailing_zeros() as usize;
                special &= special - 1;
                let (index, _) = self.exception(pos);
                if index == 0 {
                    continue;
                }
                if check_multiline && Replay::contains(&self.multiline, skip as usize | pos) {
                    continue;
                }
                let from = if self.som {
                    current.origins.get(pos)
                } else {
                    0
                };
                for &edge in self.edge_set(index) {
                    try_edge(edge, from);
                }
            }
        }
        has_guarded
    }

    #[inline]
    fn advance(&self, current: &Active, mut step: Step<'_>) {
        let guarded = step.selection.map_or(&self.guarded, |s| &s.guarded);
        if let Some(byte) = step.byte {
            if !step.final_lf_only {
                step.next.clear();
                if self.first != 0 && step.selection.is_none() {
                    step.next.insert(0, self.first & self.reach(0, byte));
                }
                self.insert_starts(step.selection, byte, step.next);
            }
        }
        for &edge in guarded {
            let start = step.offset;
            self.follow(&mut step, edge, start);
        }
        let skip = if step.final_lf_only {
            ACCEPT
        } else if step.byte.is_none()
            && step.mask & Look::End as u32 != 0
            && step.reports.probed(step.offset)
        {
            ACCEPT | SOM
        } else {
            0
        };
        for &w in &current.live {
            let bits = current.bits[w];
            let word = &self.words[w];
            if let Some(byte) = step.byte {
                if !step.final_lf_only {
                    let forward = bits & word.shift;
                    let reach = self.reach(w, byte);
                    step.next
                        .insert(w, ((forward << 1) | (bits & word.stay)) & reach);
                    if forward >> 63 != 0 {
                        step.next.insert(w + 1, self.reach(w + 1, byte) & 1);
                    }
                }
            }
            let mut special = bits & word.exception;
            while special != 0 {
                let pos = w * 64 + special.trailing_zeros() as usize;
                special &= special - 1;
                let from = if self.som {
                    current.origins.get(pos)
                } else {
                    0
                };
                if skip != 0
                    && self.multiline.last().is_some_and(|g| g.base >= skip)
                    && Replay::contains(&self.multiline, skip as usize | pos)
                {
                    continue;
                }
                for &edge in self.outgoing(pos) {
                    self.follow(&mut step, edge, from);
                }
            }
        }
    }

    #[inline]
    fn consume(
        &self,
        state: &mut State,
        byte: u8,
        word: Option<bool>,
        end: bool,
        eod: bool,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        let mut mask = if self.looks == 0 {
            0
        } else {
            assertions(
                state.previous,
                Some(byte),
                false,
                state.prev_unicode_word,
                word,
            )
        };
        if end && byte == b'\n' && (self.looks & FINAL_LF != 0 || !self.multiline.is_empty()) {
            if eod {
                mask |= FINAL_LF;
            } else {
                state.final_lf = Some(mask | FINAL_LF);
            }
        }
        self.advance(
            &state.current,
            Step {
                selection: state.selection.as_ref(),
                next: &mut state.next,
                reports: &mut state.reports,
                byte: Some(byte),
                mask,
                offset: state.offset,
                final_lf_only: false,
            },
        );
        if !state.reports.ready.is_empty() && self.direct_ties() {
            self.order_first(&mut state.reports, state.offset, 0);
        }
        let stopped = if self.som && self.looks & REPORT_BACK != 0 {
            state.reports.defer_som(state.offset, report)
        } else {
            state
                .reports
                .emit(self, Some(&state.next), state.offset, report)
        };
        if stopped {
            return true;
        }
        swap(&mut state.current, &mut state.next);
        state.previous = Some(byte);
        state.offset += 1;
        false
    }

    fn skip_impossible(&self, state: &mut State, data: &[u8], eod: bool) -> bool {
        // A stream's next chunk might still supply a missing suffix.
        if eod
            && state.offset == 0
            && data.len() >= 64
            && state.selection.is_none()
            && self.mandatory.as_ref().is_some_and(|m| !m.possible(data))
        {
            state.offset = data.len() as u64;
            state.previous = data.last().copied();
            return true;
        }
        false
    }

    pub(super) fn scan(
        &self,
        state: &mut State,
        mut data: &[u8],
        eod: bool,
        mut report: impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        let width = u64::from(self.relative_width);
        let mut report = |id, from, to: u64| {
            report(
                id,
                if width == 0 {
                    from
                } else {
                    to.saturating_sub(width)
                },
                to,
            )
        };
        // Unit tests call Limex directly with many different closures. Share
        // one instantiation of the nested prefix, Rose and literal matchers
        // across those callbacks. Production keeps static dispatch.
        #[cfg(test)]
        let mut report: &mut dyn FnMut(usize, u64, u64) -> bool = &mut report;
        let closing = data.is_empty() && eod && !self.fuzzy_replay.is_empty();
        if self.skip_impossible(state, data, eod) {
            return false;
        }
        if let Some(dfa) = &self.dfa {
            return dfa.scan(state, data, self.accel.as_ref(), eod, &mut report);
        }
        if let Some(mpv) = &self.mpv {
            let base = state.offset;
            state.offset += data.len() as u64;
            return mpv.scan(state.mpv.as_mut().unwrap(), base, data, &mut report);
        }
        if let Some(castle) = &self.castle {
            let base = state.offset;
            state.offset += data.len() as u64;
            return castle.scan(state.castle.as_mut().unwrap(), base, data, &mut report);
        }
        if let Some(fixed::Run::Ending(end)) = self.run_class.as_deref() {
            return end.scan(state, data, eod, &mut report);
        }
        if let Some(stopped) = self.scan_repeat(state, data, |from, to| report(0, from, to)) {
            return stopped;
        }
        if !data.is_empty() {
            if self.direct_ties() {
                state.reports.prior = selection::Prior::Write;
                state.reports.resumed_at = state.offset;
            }
            state.final_lf = None;
            if let Some(accel::Accel::Offset(plan)) = &self.accel {
                if plan.skip_start(state, data) {
                    return false;
                }
            }
        } else if eod {
            // The previous active vector is still available after swapping.
            // Replay just the postponed '$' transitions across the last LF,
            // merging the resulting positions into the live EOD state.
            if let Some(mask) = state.final_lf.take() {
                let offset = state.offset - 1;
                self.advance(
                    &state.next,
                    Step {
                        selection: state.selection.as_ref(),
                        next: &mut state.current,
                        reports: &mut state.reports,
                        byte: Some(b'\n'),
                        mask,
                        offset,
                        final_lf_only: true,
                    },
                );
                if state.reports.emit(self, None, offset, &mut report) {
                    return true;
                }
            }
        }
        if let Some(prefixes) = &self.prefixes {
            if prefixes.scan(self, state, data, eod, &mut report) {
                return true;
            }
            // A prefix engine has no independent starts or nullable rules.
            // The right-edge probe can only accept an active suffix.
            if self.words.is_empty() || state.current.live.is_empty() {
                return false;
            }
        } else if self.alphabet.is_some()
            && !data.is_empty()
            && ((eod && state.offset == 0)
                || ((data.len() >= 16 || self.alphabet.as_ref().is_some_and(|a| a.seeded()))
                    && self.looks & (UTF8_BOUNDARY | REPORT_BACK) == 0
                    && self.fuzzy_replay.is_empty()))
        {
            let single =
                u128::from(state.single_eligible[0]) | (u128::from(state.single_eligible[1]) << 64);
            if let Some(stopped) = self.determinized::<false>(state, data, eod, single, &mut report)
            {
                return stopped;
            }
        } else if self.looks & (UNICODE | UTF8_BOUNDARY) == 0 {
            let mut i = 0;
            let mut accel_at = usize::from(state.offset == 0);
            while i < data.len() {
                if i >= accel_at
                    && state.current.live.is_empty()
                    && state.reports.ready.is_empty()
                    && data.len() - i >= accel::MIN_LEN
                {
                    if let Some(accel) = self.acceleration(state.selection.as_ref()) {
                        let skipped = accel.skip(data, i, &mut accel_at);
                        if skipped > 0 {
                            i += skipped;
                            state.offset += skipped as u64;
                            state.previous = Some(data[i - 1]);
                            continue;
                        }
                    }
                }
                let b = data[i];
                // Check one actual transition with unchanged left context.
                // Leave the last byte for normal EOD and final-LF handling.
                // At i == 0 the preceding chunk-end probe may already have
                // reported this endpoint. A deduplicated callback is not
                // evidence that the next transition will also be silent.
                if i != 0
                    && data.len() - i > 64
                    && state.previous == Some(b)
                    && data[i..i + 8] == [b; 8]
                {
                    let mut reported = false;
                    if self.consume(state, b, None, false, false, &mut |id, from, to| {
                        reported = true;
                        report(id, from, to)
                    }) {
                        return true;
                    }
                    if !reported
                        && state.reports.ready.is_empty()
                        && state.current.fixed(&state.next)
                    {
                        let skipped = flood::span(&data[i + 1..data.len() - 1], [b; 8]);
                        state.offset += skipped as u64;
                        i += skipped;
                    }
                } else if self.consume(state, b, None, i + 1 == data.len(), eod, &mut report) {
                    return true;
                }
                if i == 0 && state.offset > 1 {
                    // Only the initial probe revisits the previous write.
                    // Adjusted reports after consuming a new byte belong
                    // to the new write's independent deduplication set.
                    for &(key, _) in self.fuzzy_replay.iter() {
                        let slot =
                            &mut state.reports.last[key / 64][(state.offset - 1) as usize & 1];
                        slot.bits &= !(1 << (key % 64));
                    }
                }
                i += 1;
            }
        } else {
            // Unicode word assertions and zero-width UTF-8 reports need a
            // scalar boundary. Preserve at most three bytes between calls.
            while state.pending_len != 0 || !data.is_empty() {
                if state.pending_len == 0 {
                    state.pending[0] = data[0];
                    state.pending_len = 1;
                    data = &data[1..];
                }
                let width = match state.pending[0] {
                    0xc2..=0xdf => 2,
                    0xe0..=0xef => 3,
                    0xf0..=0xf4 => 4,
                    _ => 1,
                };
                let take = data.len().min(width - state.pending_len);
                state.pending[state.pending_len..state.pending_len + take]
                    .copy_from_slice(&data[..take]);
                state.pending_len += take;
                data = &data[take..];
                if state.pending_len < width && !eod {
                    break;
                }
                let word = std::str::from_utf8(&state.pending[..state.pending_len])
                    .ok()
                    .and_then(|s| s.chars().next())
                    .is_some_and(regex_syntax::is_word_character);
                for i in 0..state.pending_len {
                    let last = data.is_empty() && i + 1 == state.pending_len;
                    if self.consume(
                        state,
                        state.pending[i],
                        (i == 0).then_some(word),
                        last,
                        eod,
                        &mut report,
                    ) {
                        return true;
                    }
                }
                state.pending_len = 0;
                state.prev_unicode_word = word;
            }
        }
        if !eod && self.direct_ties() {
            self.right_edge::<true>(state, eod, closing, false, &mut report)
        } else {
            self.right_edge::<false>(state, eod, closing, false, &mut report)
        }
    }

    fn right_edge<const ORDER: bool>(
        &self,
        state: &mut State,
        eod: bool,
        closing: bool,
        unfiltered: bool,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        // Probe the right edge without consuming a byte. On an open stream
        // only assertions independent of future input may succeed here.
        let mask = assertions(
            state.previous,
            None,
            eod,
            state.prev_unicode_word,
            Some(false),
        ) | if closing { CLOSING } else { 0 };
        // Rose drains consuming accepts before the EOD program. Keep
        // claims across the two probes when both paths accept one ID.
        // Merging start offsets or adjusting endpoints needs all paths.
        let separate = eod
            && !closing
            && self.reports > 1
            && self.looks != 0
            && !self.som
            && self.looks & REPORT_BACK == 0;
        let run_second = if separate {
            let has_guarded = self.probe_edge(
                &state.current,
                state.selection.as_ref(),
                &mut state.reports,
                0,
                mask,
                state.offset,
            );
            if state.reports.ready.len() > 1 {
                self.order_suffixes(&mut state.reports, true);
            }
            if state.reports.emit(self, None, state.offset, report) {
                return true;
            }
            has_guarded
        } else {
            true
        };
        if !run_second {
            return false;
        }
        self.probe_edge(
            &state.current,
            state.selection.as_ref(),
            &mut state.reports,
            mask,
            0,
            state.offset,
        );
        if ORDER && !state.reports.ready.is_empty() {
            self.order_first(&mut state.reports, state.offset, 0);
        }
        // The unfiltered queue runs before literal-triggered queues.
        // Preserve expression order for simultaneous delayed accepts.
        if !separate && eod && state.reports.ready.len() > 1 {
            self.order_suffixes(&mut state.reports, true);
        }
        if separate && state.reports.ready.len() > 1 {
            state.reports.ready.sort_unstable_by_key(|&key| {
                let index = key >> 1;
                let first =
                    unfiltered && state.selection.as_ref().is_some_and(|s| s.enabled[index]);
                (!first, index)
            });
        }
        state.reports.emit(self, None, state.offset, report)
    }
}

#[cfg(test)]
mod tests;

/// Direct position-graph matching, corresponding to util/ng_find_matches.h.
/// The graph utility always tracks starts, including on nullable expressions
/// which the public scanner intentionally rejects in leftmost-start mode.
#[cfg(feature = "internal-tests")]
pub fn find_matches(
    pattern: &crate::Pattern,
    input: &[u8],
    edit: u32,
    hamming: u32,
    not_eod: bool,
) -> Option<Vec<(u64, u64)>> {
    let source = &pattern.expression;
    let hir = super::parser::parse_info(source, pattern.flags).ok()?;
    let mut engine = Limex::compile_ext(&[(&hir, true)], &[(edit, hamming)]).ok()?;
    if super::parser::control_verbs(source, pattern.flags)
        .1
        .contains(crate::Flag::UTF8)
    {
        engine.guard_utf8_empty(&[0]);
    }
    let mut matches = Vec::new();
    engine.scan(&mut engine.start(), input, !not_eod, |_, from, to| {
        matches.push((from, to));
        false
    });
    Some(matches)
}

impl Limex {
    #[inline]
    pub(super) fn scan_repeat(
        &self,
        state: &mut State,
        data: &[u8],
        report: impl FnMut(u64, u64) -> bool,
    ) -> Option<bool> {
        match self.run_class.as_deref()? {
            fixed::Run::Class(class) => {
                let base = state.offset;
                state.offset += data.len() as u64;
                let RunState::Class(length) = &mut state.run else {
                    unreachable!()
                };
                Some(class.scan(length, base, data, report))
            }
            fixed::Run::Chain(chain) => Some(chain.scan(state, data, report)),
            // Closing reports must pass through the final-pair dispatcher.
            fixed::Run::Ending(_) | fixed::Run::Classes(_) | fixed::Run::Mixed(_) => None,
        }
    }
}
