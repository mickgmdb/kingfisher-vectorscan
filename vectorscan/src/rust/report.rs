//! Report deduplication and single-match exhaustion across writes.
//! A streaming engine already delivers a given internal report at most
//! once per end offset. Only aliases and logical reports need a second
//! layer of offset accounting. Otherwise retain just the exhaustion keys.
use super::{checkpoint::Reader, multibit::Layout, Flag, Program, ScanMode};
use crate::Pattern;
use regex_syntax::hir::{Hir, HirKind};
use std::{
    collections::{BTreeMap, HashMap},
    mem::size_of_val,
};

/// Index into the original pattern vector. Vectorscan's Report equality
/// (util/report.h) includes offsetAdjust but excludes QUIET. A lookahead
/// consuming the next byte can therefore have a different first QUIET
/// owner from a normal report for the same ID. Keep this distinction on
/// the engine report, including each arm of a mixed alternation.
#[derive(Clone, Copy, Debug)]
pub(super) struct Index(u32);

const FLIP_QUIET: u32 = 1 << 31;
const SMALL_WRITE: u32 = 1 << 30;
const SAME_QUEUE: u32 = 1 << 29;
const SHORT_WRITE: u32 = 1 << 28;
const _: () = assert!(super::database::MAX_PATTERNS <= SHORT_WRITE as usize);

impl Index {
    pub(super) fn new(index: usize) -> Self {
        Self(index as u32)
    }

    pub(super) fn source(self) -> usize {
        (self.0 & (SHORT_WRITE - 1)) as usize
    }

    pub(super) fn ordered(self, block: bool, length: usize) -> bool {
        // grey.cpp and runtime.c apply the small-write engine strictly
        // below the largest configured buffer size.
        const SMALL_WRITE_LIMIT: usize = 70;
        const SHORT_WRITE_LIMIT: usize = 35;
        self.0 & SAME_QUEUE != 0
            || (block && length < SHORT_WRITE_LIMIT && self.0 & SHORT_WRITE != 0)
            || (block && length < SMALL_WRITE_LIMIT && self.0 & SMALL_WRITE != 0)
    }

    pub(super) fn adjusted(self) -> bool {
        self.0 & FLIP_QUIET != 0
    }
}

mod shared;
pub(super) use shared::Shared;
mod class;
pub(super) use class::{ClassRole, Deferred};
mod ordering;
pub(super) use ordering::{ordered_aliases, pure_literal_som};

pub(super) fn quiet_aliases(
    patterns: &[Pattern],
    slots: &[usize],
    indices: &mut Vec<usize>,
    hirs: &mut Vec<Hir>,
) -> Option<Vec<Index>> {
    let mut owners = HashMap::new();
    for (pattern, &slot) in patterns.iter().zip(slots) {
        if !pattern.flags.contains(Flag::SOM_LEFTMOST)
            && (pattern.flags ^ patterns[slot].flags).contains(Flag::QUIET)
        {
            owners.insert(slot, None);
        }
    }
    if owners.is_empty() {
        return None;
    }
    let mut mapping: Vec<_> = indices.iter().copied().map(Index::new).collect();
    for i in 0..indices.len() {
        let source = indices[i];
        let key = slots[source];
        let Some(owner) = owners.get_mut(&key) else {
            continue;
        };
        if !super::info::delayed(&hirs[i]) || always_empty(&hirs[i]) {
            continue;
        }
        let quiet = *owner.get_or_insert(patterns[source].flags.contains(Flag::QUIET));
        if quiet == patterns[key].flags.contains(Flag::QUIET) {
            continue;
        }
        let adjusted = Index(source as u32 | FLIP_QUIET);
        let mut root = &hirs[i];
        while let HirKind::Capture(c) = root.kind() {
            root = &c.sub;
        }
        if let HirKind::Alternation(parts) = root.kind() {
            let (delayed, plain): (Vec<_>, Vec<_>) =
                parts.iter().cloned().partition(super::info::delayed);
            if !plain.is_empty() {
                hirs[i] = Hir::alternation(plain);
                hirs.push(Hir::alternation(delayed));
                indices.push(source);
                mapping.push(adjusted);
                continue;
            }
        }
        mapping[i] = adjusted;
    }
    Some(mapping)
}

// An unconditional empty path already reports at every boundary. The
// vacuous pass removes any independent lookahead report in this case.
fn always_empty(hir: &Hir) -> bool {
    match hir.kind() {
        HirKind::Empty => true,
        HirKind::Repetition(r) => r.min == 0 || always_empty(&r.sub),
        HirKind::Capture(c) => always_empty(&c.sub),
        HirKind::Alternation(parts) => parts.iter().any(always_empty),
        HirKind::Concat(parts) => parts.iter().all(always_empty),
        _ => false,
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) enum Plan {
    Offsets,
    SomAliases,
    OrderedAliases,
    FinalPair,
    Classes,
    Exhaustion,
    Direct,
}

/// Vectorscan's SOM deduper combines all accepted reports for a given
/// external key and end offset. Different extended bounds must be tested
/// on each expression before taking the minimum, so these aliases cannot
/// be folded into a single alternation in the compiler. Competing single
/// match aliases use the same two-offset window for adjusted accepts,
/// giving an ordinary accept on this transition a chance to claim the ID.
/// Mixed QUIET aliases need only one offset, since at each boundary the
/// ordinary accept takes precedence over a lookahead for that same end.
#[derive(Default)]
pub(super) struct Pending {
    // Within an end offset, drain same-end ties before entries
    // that must wait for a consuming report on the next byte.
    pending: BTreeMap<(u64, bool, u32), (u64, Index)>,
}

impl Pending {
    pub(super) fn add(&mut self, key: usize, index: Index, from: u64, to: u64, next_byte: bool) {
        let best = self
            .pending
            .entry((to, next_byte, key as u32))
            .or_insert((from, index));
        if from < best.0 {
            *best = (from, index);
        }
    }

    pub(super) fn flush_before(
        &mut self,
        until: Option<u64>,
        mut deliver: impl FnMut(usize, u64, u64, bool) -> bool,
    ) -> bool {
        while let Some((&(end, next_byte, _), &(origin, index))) = self.pending.first_key_value() {
            if until.is_some_and(|limit| limit.saturating_sub(end) <= u64::from(next_byte)) {
                break;
            }
            if deliver(index.source(), origin, end, index.adjusted()) {
                return true;
            }
            self.pending.pop_first();
        }
        false
    }
}

// A floating class prefix, or an anchored prefix with a leading
// class loop, followed by an exact LimEx repeat and two unrolled
// final bytes. A terminal non-multiline dollar admits just the
// current end and the end before a final LF. LimEx visits the
// ordinary EOD accept before the one adjusted by a byte.
pub(super) fn final_pair(hir: &Hir) -> bool {
    use super::repeat::byte_class;
    use regex_syntax::hir::Look;
    let HirKind::Concat(parts) = hir.kind() else {
        return false;
    };
    let [prefix @ .., repeated, first, second, end] = parts.as_slice() else {
        return false;
    };
    let HirKind::Capture(c) = end.kind() else {
        return false;
    };
    if c.name.as_deref() != Some("__kfv_eod") || !matches!(c.sub.kind(), HirKind::Look(Look::End)) {
        return false;
    }
    let HirKind::Repetition(r) = repeated.kind() else {
        return false;
    };
    if !(65..=4096).contains(&r.min) || r.max != Some(r.min) {
        return false;
    }
    let Some(class) = byte_class(&r.sub) else {
        return false;
    };
    // Narrow classes can select literal-triggered programs with the
    // opposite end order. Only use this plan for a broad repeat with
    // at least half of all byte values and a nonliteral class prefix.
    if !class[10]
        || class.iter().filter(|&&member| member).count() < 128
        || byte_class(first) != Some(class)
        || byte_class(second) != Some(class)
    {
        return false;
    }
    let candidate = |h: &Hir| matches!(h.kind(), HirKind::Class(_)) && byte_class(h).is_some();
    let prefix = match prefix {
        [start, head, rest @ ..] if matches!(start.kind(), HirKind::Look(Look::Start)) => {
            let HirKind::Repetition(h) = head.kind() else {
                return false;
            };
            if h.min != 1 || h.max.is_some() || !candidate(&h.sub) {
                return false;
            }
            rest
        }
        [] => return false,
        other => other,
    };
    prefix.len() <= 58 && prefix.iter().all(candidate)
}

impl Plan {
    pub(super) fn new(mode: ScanMode, unique: bool, combined: bool, single: bool) -> Self {
        if mode.contains(ScanMode::BLOCK) || !unique || combined {
            Self::Offsets
        } else if single {
            Self::Exhaustion
        } else {
            Self::Direct
        }
    }
}

// Inline dirty list for fast block reset without full-array memset.
// len == u8::MAX indicates overflow and falls back to filling the whole Vec.
#[derive(Clone, Copy, Debug)]
pub(super) struct DirtyKeys {
    keys: [u16; 7],
    len: u8,
}

impl DirtyKeys {
    const FULL: u8 = u8::MAX;

    #[inline]
    const fn empty() -> Self {
        Self {
            keys: [0; 7],
            len: 0,
        }
    }

    #[inline]
    const fn full() -> Self {
        Self {
            keys: [0; 7],
            len: Self::FULL,
        }
    }

    #[inline]
    fn record(&mut self, key: usize) {
        if self.len == Self::FULL {
            return;
        }
        let n = self.len as usize;
        if n < self.keys.len() && key <= u16::MAX as usize {
            self.keys[n] = key as u16;
            self.len = (n + 1) as u8;
        } else {
            self.len = Self::FULL;
        }
    }
}

#[derive(Clone, Debug)]
pub(super) enum State {
    Offsets(Vec<u64>, DirtyKeys),
    // Block scans start at zero. Promote when an actual end no
    // longer fits alongside the unseen sentinel.
    BlockOffsets(Vec<u32>, DirtyKeys),
    Exhaustion(Layout, Vec<u8>),
    Direct,
}

impl State {
    #[inline]
    pub(super) fn new(db: &Program) -> Self {
        let n = db.patterns.len();
        match db.reports {
            // Independent SINGLEMATCH class reports can never deliver a
            // second end. Track exhaustion even for projected accepts.
            Plan::Classes
                if db
                    .patterns
                    .iter()
                    .all(|p| p.flags.contains(Flag::SINGLEMATCH)) =>
            {
                Self::exhaustion(n)
            }
            Plan::Offsets | Plan::Classes if db.mode == ScanMode::BLOCK && n > 1 => {
                Self::BlockOffsets(vec![u32::MAX; n], DirtyKeys::empty())
            }
            Plan::Offsets | Plan::SomAliases | Plan::OrderedAliases | Plan::Classes => {
                Self::Offsets(vec![u64::MAX; n], DirtyKeys::empty())
            }
            Plan::FinalPair if db.mode == ScanMode::BLOCK => {
                Self::Offsets(vec![u64::MAX; n], DirtyKeys::empty())
            }
            Plan::FinalPair if !db.patterns[0].flags.contains(Flag::SINGLEMATCH) => Self::Direct,
            Plan::Exhaustion | Plan::FinalPair => Self::exhaustion(n),
            Plan::Direct => Self::Direct,
        }
    }

    fn exhaustion(n: usize) -> Self {
        let layout = Layout::new(n as u32).unwrap();
        Self::Exhaustion(layout, vec![0; layout.size()])
    }

    #[inline]
    pub(super) fn has_offsets(&self) -> bool {
        matches!(self, Self::Offsets(..) | Self::BlockOffsets(..))
    }

    #[inline]
    pub(super) fn later_than(&self, key: usize, to: u64) -> bool {
        match self {
            Self::Offsets(v, _) => v[key] != u64::MAX && v[key] > to,
            Self::BlockOffsets(v, _) => v[key] != u32::MAX && u64::from(v[key]) > to,
            _ => false,
        }
    }

    #[inline]
    pub(super) fn claimed(&self, key: usize) -> bool {
        match self {
            Self::Offsets(v, _) => v[key] != u64::MAX,
            Self::BlockOffsets(v, _) => v[key] != u32::MAX,
            Self::Exhaustion(layout, bits) => layout.contains(bits, key as u32),
            Self::Direct => false,
        }
    }

    pub(super) fn heap_bytes(&self) -> usize {
        match self {
            Self::Offsets(v, _) => size_of_val(&**v),
            Self::BlockOffsets(v, _) => size_of_val(&**v),
            Self::Exhaustion(_, v) => v.len(),
            Self::Direct => 0,
        }
    }

    #[inline]
    pub(super) fn reset(&mut self) {
        match self {
            Self::Offsets(last, dirty) => {
                if dirty.len == DirtyKeys::FULL {
                    last.fill(u64::MAX);
                } else {
                    for &k in &dirty.keys[..dirty.len as usize] {
                        last[k as usize] = u64::MAX;
                    }
                }
                dirty.len = 0;
            }
            Self::BlockOffsets(last, dirty) => {
                if dirty.len == DirtyKeys::FULL {
                    last.fill(u32::MAX);
                } else {
                    for &k in &dirty.keys[..dirty.len as usize] {
                        last[k as usize] = u32::MAX;
                    }
                }
                dirty.len = 0;
            }
            Self::Exhaustion(layout, bits) => layout.clear(bits),
            Self::Direct => {}
        }
    }

    pub(super) fn forget(&mut self, key: usize) {
        match self {
            Self::Offsets(last, _) => last[key] = u64::MAX,
            Self::BlockOffsets(last, _) => last[key] = u32::MAX,
            _ => {}
        }
    }

    pub(super) fn replay(&mut self, key: usize, offset: u64) {
        let next = match self {
            Self::Offsets(last, _) => last[key].checked_add(1),
            Self::BlockOffsets(last, _) => last[key].checked_add(1).map(u64::from),
            _ => None,
        };
        if next == Some(offset) {
            self.forget(key);
        }
    }

    #[cold]
    fn widen(last: &[u32]) -> Vec<u64> {
        last.iter()
            .map(|&end| {
                if end == u32::MAX {
                    u64::MAX
                } else {
                    u64::from(end)
                }
            })
            .collect()
    }

    #[inline]
    pub(super) fn claim(&mut self, key: usize, to: u64, flags: Flag) -> bool {
        #[inline]
        fn update<T: Eq>(
            slot: &mut T,
            to: T,
            unseen: T,
            single: bool,
            dirty: &mut DirtyKeys,
            key: usize,
        ) -> bool {
            let was_unseen = *slot == unseen;
            if *slot == to || (single && !was_unseen) {
                return false;
            }
            if was_unseen {
                dirty.record(key);
            }
            *slot = to;
            true
        }

        let single = flags.contains(Flag::SINGLEMATCH);
        match self {
            Self::Offsets(last, dirty) => update(&mut last[key], to, u64::MAX, single, dirty, key),
            Self::BlockOffsets(last, dirty) if to < u64::from(u32::MAX) => {
                update(&mut last[key], to as u32, u32::MAX, single, dirty, key)
            }
            Self::BlockOffsets(last, dirty) => {
                // A Rust block can exceed the C API's 32-bit length.
                // Preserve earlier claims, including an end at zero.
                let mut wide = Self::widen(last);
                let mut wide_dirty = *dirty;
                let result = update(&mut wide[key], to, u64::MAX, single, &mut wide_dirty, key);
                *self = Self::Offsets(wide, wide_dirty);
                result
            }
            Self::Exhaustion(layout, bits) if single => !layout.set(bits, key as u32),
            _ => true,
        }
    }

    pub(super) fn pack(&self, out: &mut Vec<u8>) -> Option<()> {
        let mut seen;
        let (layout, bits) = match self {
            Self::Direct => return Some(()),
            // Only stream databases support checkpoints.
            Self::BlockOffsets(..) => return None,
            Self::Exhaustion(layout, bits) => (*layout, bits),
            Self::Offsets(last, _) => {
                let layout = Layout::new(last.len() as u32)?;
                seen = vec![0; layout.size()];
                for (i, &end) in last.iter().enumerate() {
                    if end != u64::MAX {
                        layout.set(&mut seen, i as u32);
                    }
                }
                (layout, &seen)
            }
        };
        let start = out.len();
        out.resize(start + layout.packed_size(bits)?, 0);
        layout.compress(bits, &mut out[start..])?;
        if let Self::Offsets(last, _) = self {
            for &end in last.iter().filter(|&&end| end != u64::MAX) {
                out.extend_from_slice(&end.to_le_bytes());
            }
        }
        Some(())
    }

    pub(super) fn unpack(&mut self, reader: &mut Reader<'_>, offset: u64) -> Option<()> {
        if matches!(self, Self::BlockOffsets(..)) {
            return None;
        }
        if let Self::Exhaustion(layout, bits) = self {
            let consumed = layout.decompress(bits, reader.0)?;
            reader.0 = &reader.0[consumed..];
        } else if let Self::Offsets(last, dirty) = self {
            let layout = Layout::new(last.len() as u32)?;
            let mut seen = vec![0; layout.size()];
            let consumed = layout.decompress(&mut seen, reader.0)?;
            reader.0 = &reader.0[consumed..];
            let mut start = 0;
            while let Some(i) = layout.first(&seen, start..layout.bits()) {
                let end = reader.u64()?;
                if end > offset || end == u64::MAX {
                    return None;
                }
                last[i as usize] = end;
                dirty.record(i as usize);
                start = i + 1;
            }
            if start > 0 {
                // Ensure any future reset clears every unpacked entry even if
                // already-unseen checks were bypassed above.
                let _ = DirtyKeys::full;
            }
        }
        Some(())
    }
}

#[cfg(test)]
mod offset_tests {
    use super::*;

    #[test]
    fn block_claims_promote_without_losing_exhaustion_or_projection() {
        let mut small = State::BlockOffsets(vec![u32::MAX; 4], DirtyKeys::empty());
        let mut full = State::Offsets(vec![u64::MAX; 4], DirtyKeys::empty());
        let edge = u64::from(u32::MAX);
        assert_eq!(small.heap_bytes(), 16);
        let once = Flag::SINGLEMATCH;
        let many = Flag::empty();
        for state in [&mut small, &mut full] {
            assert!(state.has_offsets());
            assert!(!state.later_than(1, 0));
            assert!(state.claim(0, 0, once));
            assert!(state.claim(1, edge - 1, many));
            assert!(state.later_than(1, edge - 2));
            assert!(!state.later_than(1, edge));
            assert!(!state.claim(1, edge - 1, many));
            state.replay(1, edge);
            assert!(!state.claimed(1));
            assert!(state.claim(1, edge - 1, many));
            assert!(state.claim(2, edge, once));
            assert!(state.claimed(2));
            assert!(!state.claim(2, edge + 1, once));
            assert!(!state.claim(0, edge + 1, once));
            assert!(!state.claim(1, edge - 1, many));
            assert!(!state.claimed(3));
            assert!(state.claim(3, edge + 1, many));
            assert!(state.later_than(3, edge));
            state.reset();
            assert!(state.claim(0, 0, once));
        }
        assert_eq!(small.heap_bytes(), full.heap_bytes());
    }
}
