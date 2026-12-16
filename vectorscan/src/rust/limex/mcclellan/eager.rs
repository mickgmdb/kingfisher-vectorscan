//! McClellan rows for frequently reached subsets of always-on starts.
//! Each mapped transition is either a complete successor or a smaller
//! core plus extra LimEx positions. Union distributes over transitions of
//! an untagged NFA, so both paths have exactly the same live positions.
//! All accepting positions stay in LimEx, including final-LF assertions.
mod snapshot;
use super::*;
use std::{cmp::Reverse, collections::BinaryHeap};

// The high bit distinguishes a core row from the index of a split
// successor. The shared builder and worker both bound IDs by ROW_LIMIT.
pub(super) const SPLIT: u16 = 1 << 15;
// A new write can suppress the first transition's report, even when
// there are no explicit guarded replay roles. Keep this bit independent
// of Reports::probed, which only marks explicit boundary replay.
const FIRST: u16 = 1 << 14;
const _: () = assert!(ROW_LIMIT <= FIRST as usize);

#[derive(Debug)]
struct Spill {
    row: u16,
    len: u16,
    offset: u32,
}

#[derive(Debug)]
pub(super) struct Eager {
    spills: Vec<Spill>,
    pub(super) dense: Vec<u16>,
    pub(super) width: usize,
    pub(super) remap: [u8; 256],
    pub(super) subsets: Vec<Subset>,
    pub(super) sparse: Vec<u32>,
    pub(super) index: KeyMap,
}

impl Eager {
    fn new(
        spills: Vec<Spill>,
        dense: Vec<u16>,
        width: usize,
        remap: [u8; 256],
        subsets: Vec<Subset>,
        sparse: Vec<u32>,
        index: KeyMap,
    ) -> Self {
        assert!(width > 0 && dense.len().is_multiple_of(width));
        let rows = dense.len() / width;
        assert!(remap.iter().all(|&c| (c as usize) < width));
        assert!(dense.iter().all(|&v| v >= SPLIT || (v as usize) < rows));
        assert!(spills.iter().all(|s| (s.row as usize) < rows));
        Self {
            spills,
            dense,
            width,
            remap,
            subsets,
            sparse,
            index,
        }
    }

    #[inline(always)]
    fn rows(&self) -> usize {
        self.dense.len() / self.width
    }
}
impl Alphabet {
    pub(in crate::rust) fn seeded(&self) -> bool {
        self.eager.is_some()
    }
    pub(in crate::rust) fn size(&self) -> usize {
        256 + self.eager.as_ref().map_or(0, |e| {
            crate::rust::ARC_HEADER
                + std::mem::size_of::<Eager>()
                + bytes(&e.spills)
                + bytes(&e.dense)
                + bytes(&e.subsets)
                + super::index_bytes(&e.index)
                + bytes(&e.sparse)
        })
    }
}
fn row_limit(width: usize) -> usize {
    const BUDGET: usize = 640 << 10;
    (BUDGET / (width * 2 + 120)).min(4096)
}

impl Limex {
    pub(in crate::rust) fn build_roots(&mut self, always: &[bool]) {
        if self.alphabet.is_none() {
            return;
        }
        // Only roots without a trigger can reach these rows. Exclude
        // positions belonging to other expressions when merging columns.
        let masks = self.position_mask(always);
        let reaches: Vec<_> = masks
            .into_iter()
            .enumerate()
            .filter(|&(_, mask)| mask != 0)
            .map(|(w, mask)| std::array::from_fn(|b| self.reach(w, b as u8) & mask))
            .collect();
        let compact = Alphabet::build(&reaches);
        let remap = *compact.remap;
        let width = compact.width;
        let alphabet = &compact;
        let mut chars = vec![0; width];
        for b in 0u8..=255 {
            chars[alphabet.remap[b as usize] as usize] = b;
        }
        let mut state = self.start();
        let mut cache = Cache::default();
        cache.initialize();
        let mut weights = vec![0u64; width];
        for &col in alphabet.remap.iter() {
            weights[col as usize] += 1;
        }
        let mut scores = vec![0u64; ROW_LIMIT];
        let mut mapping = vec![UNKNOWN; ROW_LIMIT];
        let mut order = Vec::new();
        let mut heap = BinaryHeap::new();
        for (id, score) in scores.iter_mut().take(EMPTY_ROWS).enumerate() {
            *score = 1u64 << 48;
            // intern() and the accelerator use the first seven IDs
            // directly, independent of any later state priorities.
            heap.push((u64::MAX, Reverse(id)));
        }
        let mut dense = Vec::new();
        // Estimate descriptor, hash, sparse words and split-successor
        // storage at 120 bytes per row in addition to transition columns.
        let limit = row_limit(width);
        while let Some((_, Reverse(i))) = heap.pop() {
            let score = scores[i];
            if order.len() == limit {
                break;
            }
            if mapping[i] != UNKNOWN {
                continue;
            }
            if cache.may_report(i, self) {
                continue;
            }
            mapping[i] = order.len() as u16;
            order.push(i);
            cache.restore(i, &mut state.current);
            let prev = match cache.subsets[i].context {
                0 => None,
                1 => Some(b'\r'),
                2 => Some(b'\n'),
                3 => Some(b'a'),
                4 => Some(b'!'),
                5 => Some(0x80),
                _ => Some(0xc0),
            };
            for (col, &byte) in chars.iter().enumerate() {
                let mask = assertions(prev, Some(byte), false, false, None);
                self.advance(
                    &state.current,
                    Step {
                        selection: None,
                        next: &mut state.next,
                        reports: &mut state.reports,
                        byte: Some(byte),
                        mask,
                        offset: (dense.len() + 1) as u64,
                        final_lf_only: false,
                    },
                );
                debug_assert!(state.reports.ready.is_empty());

                let (id, flushed) = cache.intern(&state.next, byte);
                if flushed {
                    return;
                }
                let dest = id as usize;
                if mapping[dest] == UNKNOWN && dest >= EMPTY_ROWS {
                    let delta = (score * weights[col] / 256).max(1);
                    scores[dest] += delta;
                    heap.push((scores[dest], Reverse(dest)));
                }
                dense.push(id);
            }
        }
        let mut sparse = Vec::new();
        let spills = split_successors(
            self,
            &cache,
            &order,
            &mut mapping,
            &mut state.current,
            &mut sparse,
        );
        for v in &mut dense {
            *v = mapping[*v as usize];
        }
        let super::Index::Full(mut index) = cache.index else {
            unreachable!()
        };
        index.retain(|_, id| {
            *id = mapping[*id as usize];
            *id < SPLIT
        });
        // Keep only the words of the chosen rows in the shared table,
        // in the same order as their new IDs.
        cache.subsets = order
            .into_iter()
            .map(|id| {
                let mut subset = cache.subsets[id];
                let words = subset.data(&cache.sparse);
                subset.offset = sparse.len() as u32;
                sparse.extend_from_slice(words);
                subset
            })
            .collect();
        sparse.shrink_to_fit();
        index.shrink_to_fit();
        cache.subsets.shrink_to_fit();
        dense.shrink_to_fit();

        self.alphabet.as_mut().unwrap().eager = Some(std::sync::Arc::new(Eager::new(
            spills,
            dense,
            width,
            remap,
            cache.subsets,
            sparse,
            index,
        )));
        self.filter_residuals();
        self.compress_exceptions();
    }
}

// Choose a large contained row with the same left context. After the
// search budget runs out the empty row is always safe. In both cases
// every unmatched bit is carried by the ordinary position graph.
fn split_successors(
    nfa: &Limex,
    cache: &Cache,
    order: &[usize],
    mapping: &mut [u16],
    active: &mut Active,
    sparse: &mut Vec<u32>,
) -> Vec<Spill> {
    let mut choices: [Vec<(u32, usize)>; EMPTY_ROWS] = std::array::from_fn(|_| Vec::new());
    for (id, &i) in order.iter().enumerate() {
        let sub = &cache.subsets[i];
        let count = sub
            .iter(&cache.sparse)
            // A self-loop can persist for most of a stream. Keep it in
            // the shared row even at the cost of a few transient positions.
            .map(|(w, b)| b.count_ones() + 64 * (b & nfa.words[w].stay).count_ones())
            .sum::<u32>();
        choices[sub.context as usize].push((count, id));
    }
    for v in &mut choices {
        v.sort_unstable_by_key(|&(count, _)| Reverse(count));
    }
    let mut work = 16_000_000usize;
    let mut spills = Vec::new();
    for (i, sub) in cache.subsets.iter().enumerate() {
        if mapping[i] != UNKNOWN {
            continue;
        }
        cache.restore(i, active);
        let mut row = sub.context as usize;
        for &(_, candidate) in &choices[row] {
            if work == 0 {
                break;
            }
            work -= 1;
            let other = &cache.subsets[order[candidate]];
            if other.live <= sub.live {
                work = work.saturating_sub(other.live as usize);
                if other
                    .iter(&cache.sparse)
                    .all(|(w, b)| active.bits[w] & b == b)
                {
                    row = candidate;
                    break;
                }
            }
        }
        for (w, b) in cache.subsets[order[row]].iter(&cache.sparse) {
            active.bits[w] &= !b;
        }
        active.live.retain(|&w| active.bits[w] != 0);
        let added = Subset::encode(active, sub.context, sparse);
        mapping[i] = SPLIT | spills.len() as u16;
        spills.push(Spill {
            row: row as u16,
            len: added.len,
            offset: added.offset,
        });
    }
    spills.shrink_to_fit();
    spills
}

impl Eager {
    #[inline]
    fn insert(&self, row: u16, active: &mut Active) {
        for (w, bits) in self.subsets[row as usize].iter(&self.sparse) {
            active.insert(w, bits);
        }
    }

    #[inline]
    fn next(&self, row: u16, byte: u8) -> u16 {
        self.dense[row as usize * self.width + self.remap[byte as usize] as usize]
    }

    // SAFETY: caller guarantees `(row as usize) < self.rows()`. `Eager::new`
    // enforces `remap[byte] < width` and `dense.len() == rows * width`.
    #[inline(always)]
    unsafe fn next_unchecked(&self, row: u16, byte: u8) -> u16 {
        debug_assert!((row as usize) < self.rows());
        unsafe {
            *self.dense.get_unchecked(
                row as usize * self.width + *self.remap.get_unchecked(byte as usize) as usize,
            )
        }
    }
}

// A split stream advances its always-on DFA even while learning.
// Longer windows reduce the number of residual subsets interned.
pub(super) const SPAN: usize = 32;
pub(super) const EXTRA: usize = (SPAN - 8) / 2;
const _: () = assert!(SPAN.is_power_of_two() && SPAN >= 16 && SPAN <= u8::MAX as usize);
const _: () = assert!(EXTRA * 2 == 24);

/// Load `tail` (0..=24 bytes) into three zero-padded native-endian `u64` words
/// without emitting a libc `memcpy` call for dynamic short lengths.
#[inline(always)]
fn load_tail_words(tail: &[u8]) -> [u64; 3] {
    debug_assert!(tail.len() <= SPAN - 8);
    let len = tail.len();
    let ptr = tail.as_ptr();
    let mut out = [0u64; 3];
    // SAFETY: every read is bounded by `len <= 24`.
    unsafe {
        if len >= 8 {
            out[0] = ptr.cast::<u64>().read_unaligned();
            if len >= 16 {
                out[1] = ptr.add(8).cast::<u64>().read_unaligned();
                if len == 24 {
                    out[2] = ptr.add(16).cast::<u64>().read_unaligned();
                } else if len > 16 {
                    out[2] = super::load_short_word(&tail[16..]);
                }
            } else if len > 8 {
                out[1] = super::load_short_word(&tail[8..]);
            }
        } else if len > 0 {
            out[0] = super::load_short_word(tail);
        }
    }
    out
}

impl Wide {
    #[inline(always)]
    fn stream_key(data: &[u8], state: u16) -> Self {
        if data.len() == SPAN {
            // Full 32-byte window: 4 direct unaligned loads, zero stack copy.
            let w0 = u64::from_ne_bytes(data[0..8].try_into().unwrap());
            let w1 = u64::from_ne_bytes(data[8..16].try_into().unwrap());
            let w2 = u64::from_ne_bytes(data[16..24].try_into().unwrap());
            let w3 = u64::from_ne_bytes(data[24..32].try_into().unwrap());
            let input = ((w0.rotate_left(13) ^ w1).rotate_left(13) ^ w2).rotate_left(13) ^ w3;
            return Self {
                input,
                from: state,
                span: SPAN as u8,
                used: SPAN as u8,
                ..Self::EMPTY
            };
        }
        if data.len() <= 8 {
            return Self::new(data, state as usize);
        }
        let mut key = Self::new(&data[..8], state as usize);
        key.span = data.len() as u8;
        let [w0, w1, w2] = load_tail_words(&data[8..]);
        // Spread windows with common prefixes across multiple slots.
        // The suffix is independently checked in full. For a fixed suffix
        // this rotation and XOR sequence is invertible, so equal keys also
        // guarantee exact equality of the first eight bytes.
        key.input = ((key.input.rotate_left(13) ^ w0).rotate_left(13) ^ w1).rotate_left(13) ^ w2;
        key
    }

    #[inline(always)]
    fn stream_extra(data: &[u8]) -> [u16; EXTRA] {
        if data.len() <= 8 {
            return [0; EXTRA];
        }
        let words = if data.len() == SPAN {
            let p = data.as_ptr();
            // SAFETY: `data.len() == SPAN == 32`.
            unsafe {
                [
                    p.add(8).cast::<u64>().read_unaligned(),
                    p.add(16).cast::<u64>().read_unaligned(),
                    p.add(24).cast::<u64>().read_unaligned(),
                ]
            }
        } else {
            load_tail_words(&data[8..])
        };
        // SAFETY: `[u64; 3]` and `[u16; EXTRA]` are both 24 bytes with all bit patterns valid.
        unsafe { std::mem::transmute::<[u64; 3], [u16; EXTRA]>(words) }
    }

    #[inline(always)]
    fn stream_matches(stored: &[u16], data: &[u8]) -> bool {
        debug_assert_eq!(stored.len(), EXTRA);
        let [w0, w1, w2] = if data.len() == SPAN {
            let p = data.as_ptr();
            // SAFETY: `data.len() == SPAN == 32`.
            unsafe {
                [
                    p.add(8).cast::<u64>().read_unaligned(),
                    p.add(16).cast::<u64>().read_unaligned(),
                    p.add(24).cast::<u64>().read_unaligned(),
                ]
            }
        } else {
            load_tail_words(&data[8..])
        };
        let s = stored.as_ptr().cast::<u64>();
        // SAFETY: `stored` holds `EXTRA == 12` `u16`s = 24 bytes, matching 3 unaligned `u64`s.
        unsafe {
            ((s.read_unaligned() ^ w0)
                | (s.add(1).read_unaligned() ^ w1)
                | (s.add(2).read_unaligned() ^ w2))
                == 0
        }
    }

    #[cfg(test)]
    #[inline]
    fn stream(data: &[u8], state: u16) -> (Self, [u16; EXTRA]) {
        (Self::stream_key(data, state), Self::stream_extra(data))
    }
}

impl Cache {
    // Split transitions need a small, frequently updated subset index.
    // Probe a bounded sequence before replacement. Each entry combines
    // a nonzero row ID and a short fingerprint. The caller still checks
    // the exact subset, including its shared DFA row, on every hit.
    #[inline]
    pub(super) fn split_slot(&mut self, key: u64) -> usize {
        const COUNT: usize = SEEDED_COUNT / 2;
        if self.rows.len() < HINT_ROWS + COUNT {
            self.rows.resize(HINT_ROWS + COUNT, 0);
        }
        let hash = key.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32;
        // The high product bits depend on every input bit. A separate
        // odd stride visits distinct slots in the power-of-two table,
        // even when many subsets land in the same neighborhood.
        // Repeated evictions otherwise create fresh IDs and strand
        // learned transitions that referred to the previous IDs.
        let first = (hash >> (u32::BITS - COUNT.trailing_zeros())) as usize;
        let stride = (hash as usize & (COUNT - 1)) | 1;
        for i in 0..16 {
            let slot = HINT_ROWS + ((first + i * stride) & (COUNT - 1));
            let entry = self.rows[slot];
            if entry == 0 || (entry ^ key as u32) & 0xffff_0000 == 0 {
                return slot;
            }
        }
        HINT_ROWS + first
    }

    // On repeated input, the wide cache can skip whole groups of bytes
    // including their sparse positions. On fresh input avoid building
    // subsets that may never be reused. This predictor only chooses an
    // execution strategy. All wide hits still require exact comparisons.
    #[cfg(test)]
    pub(in crate::rust) fn repeated(&mut self, data: &[u8]) -> bool {
        self.reuse_distance(data).is_some()
    }

    fn reuse_distance(&mut self, data: &[u8]) -> Option<usize> {
        self.reuse_hint::<false>(data)
            .filter(|&period| data.len().max(period) <= 6 * SEEDED_COUNT)
    }

    // A cycle of blocks can exceed the transition budget even though
    // each block fits. Learn a proportional prefix of each one, so later
    // blocks do not evict all the transitions learned at the beginning.
    pub(in crate::rust) fn reusable_prefix(&mut self, data: &[u8]) -> usize {
        if data.len() > u16::MAX as usize {
            return 0;
        }
        let Some(period) = self.reuse_hint::<true>(data) else {
            return 0;
        };
        let distance = period.max(data.len());
        const BUDGET: usize = 6 * SEEDED_COUNT;
        if distance <= BUDGET {
            return data.len();
        }
        // Both lengths fit in the 16-bit prediction clock, including
        // on 32-bit targets where the product must fit usize.
        data.len() * BUDGET / distance
    }

    fn reuse_hint<const BLOCK: bool>(&mut self, data: &[u8]) -> Option<usize> {
        // Seeded databases have no worker-local dense row offsets. Reuse
        // that space for a last-row hint and a small fingerprint table.
        const SLOTS: usize = HINT_ROWS - 2;
        if self.rows.len() < HINT_ROWS {
            self.rows.clear();
            self.rows.resize(2 + SLOTS, 0);
        }
        // Allow headroom for partial windows, literal injections and
        // reporting transitions, including eight-byte residual windows.
        // Clock wrap and fingerprint collisions can change the strategy
        // but never substitute cached output for different input.
        let now = self.rows[1].wrapping_add(data.len() as u32);
        self.rows[1] = now;
        let mut hash = data.len() as u64;
        if data.len() >= 16 {
            let load = |n| u64::from_ne_bytes(data[n..n + 8].try_into().unwrap());
            hash = hash.wrapping_add(load(0));
            // Spread block samples across the input. Stream fragments
            // often differ in the short prefix following a split.
            let second = if BLOCK { data.len() / 4 } else { 8 };
            hash ^= load(second).rotate_left(9)
                ^ load((data.len() - 8) / 2).rotate_left(39)
                ^ load(data.len() - 8).rotate_left(21);
        } else {
            for &b in data {
                hash = hash.rotate_left(7) ^ u64::from(b);
            }
        }
        // Fit the fingerprint and the low 16 bits of the clock in one
        // word. A false prediction can only start a checked cache lookup.
        let key = (hash.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32) as u32;
        let pos = 2 + key as usize % SLOTS;
        let stamp = (key & 0xffff_0000).max(0x1_0000);
        let last = std::mem::replace(&mut self.rows[pos], stamp | u32::from(now as u16));
        let elapsed = (now as u16).wrapping_sub(last as u16) as usize;
        (last & 0xffff_0000 == stamp).then_some(elapsed)
    }
}

impl Limex {
    // A checkpoint or interleaved stream contains its full set of live
    // positions. Only peel off a cached row after checking containment.
    pub(in crate::rust) fn begin_core(&self, state: &mut State, data: &[u8]) -> Option<u16> {
        let e = self.alphabet.as_ref()?.eager.as_deref()?;
        // The caller carries one core row through all trigger splits.
        // A repeated write still uses the shared DFA for every cache miss.
        // The high bit is free in every row ID. It carries the learning
        // decision until this write ends, never into persisted state.
        let mode = if let Some(period) = state.cache.reuse_distance(data) {
            if state.cache.wide.is_empty() {
                // Pre-size a first run of checked windows based on the reuse
                // distance. Leave room for probe collisions without growing an
                // entire table several times during this first learned write.
                let windows = (period * 2 / SPAN)
                    .next_power_of_two()
                    .clamp(64, SEEDED_COUNT * 16 / SPAN);
                state.cache.wide.reserve_exact(windows);
            }
            SPLIT
        } else {
            0
        };
        let mode = mode | if state.offset != 0 { FIRST } else { 0 };
        let prev = state.previous.map_or(0, context);
        let id = state.cache.rows[0] as u16;
        let sub = &e.subsets[id as usize];
        if sub.context != prev
            || !sub
                .iter(&e.sparse)
                .all(|(w, b)| state.current.bits[w] & b == b)
        {
            return Some(mode | u16::from(prev));
        }
        for (w, b) in sub.iter(&e.sparse) {
            state.current.bits[w] &= !b;
        }
        state.current.live.retain(|&w| state.current.bits[w] != 0);
        Some(id | mode)
    }

    // A spill adds residual words after the current byte. Delaying a
    // suffix past one could reverse their order on a simultaneous match.
    pub(in crate::rust) fn stays_in_core(&self, tag: u16, data: &[u8]) -> bool {
        let e = self.alphabet.as_ref().unwrap().eager.as_deref().unwrap();
        let mut id = tag & !(SPLIT | FIRST);
        for &b in data {
            id = e.next(id, b);
            if id >= SPLIT {
                return false;
            }
        }
        true
    }

    // Keep the core in a register across byte transitions. Only the
    // residual positions (including literal injections) need sparse work.
    // Rejoin before handling the last LF so close can replay the full set.
    pub(in crate::rust) fn run_core(
        &self,
        state: &mut State,
        core: &mut Option<u16>,
        data: &[u8],
        end: bool,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        let Some(tag) = *core else {
            return self.scan(state, data, false, report);
        };
        let last = end
            && (self.looks & FINAL_LF != 0 || !self.multiline.is_empty())
            && data.last() == Some(&b'\n');
        let len = data.len() - usize::from(last);
        let mode = tag & SPLIT;
        let id = tag & !(SPLIT | FIRST);
        let body = &data[..len];
        // A short fragment already carrying multiple residual words
        // often requires many NFA steps. Learn a few of these before the
        // reuse predictor fires. Limit speculation to small tables
        // (at most 128 windows) and 64 residual subsets before starting
        // another fragment on fresh input.
        let speculate = state.current.live.len() >= 3
            // A full window spreads the cost of encoding two subsets
            // over enough transitions to justify a speculative entry.
            && (SPAN..=4 * SPAN).contains(&len)
            && state.cache.wide.len() <= 128
            // On a non-repeating stream, stop before another doubling
            // after filling the first 4 KiB of prediction history.
            && (state.cache.wide.len() < 128 || state.cache.rows[1] <= 4096)
            && state.cache.subsets.len() < 64
            && state.cache.sparse.len() < 1536;
        if mode == 0 && speculate && state.cache.wide.is_empty() {
            // A speculative batch can start 64 subsets with several
            // active words each. Skip the intermediate allocations.
            state.cache.subsets.reserve(64);
            state.cache.sparse.reserve(4 * 64);
        }
        let Some(id) = (if mode == 0 && !speculate {
            self.core_bytes::<false>(state, id, body, false, report)
        } else {
            self.core_bytes::<true>(state, id, body, tag & FIRST != 0, report)
        }) else {
            return true;
        };
        state.offset += len as u64;
        state.previous = len.checked_sub(1).map(|i| data[i]).or(state.previous);
        *core = Some(id | mode | if len == 0 { tag & FIRST } else { 0 });
        if end {
            // The shared row cannot report. Probe only the residual
            // positions before restoring it for the next write. At a
            // trailing LF first deliver ordinary accepts, then rejoin
            // before consuming LF so close can replay the full set.
            let stopped = !state.current.live.is_empty()
                && (!last || self.stream_queues())
                && self.right_edge::<true>(state, false, false, false, report);
            self.alphabet
                .as_ref()
                .unwrap()
                .eager
                .as_deref()
                .unwrap()
                .insert(id, &mut state.current);
            state.cache.rows[0] = id.into();
            if stopped {
                return true;
            }
            if last {
                if self.consume(state, b'\n', None, true, false, report) {
                    return true;
                }
                if !state.current.live.is_empty() {
                    return self.right_edge::<true>(state, false, false, false, report);
                }
            }
        }
        false
    }

    // A core step must not insert any new residuals in the middle
    // of a local run. Leave the first spill to the ordinary byte loop.
    #[inline(always)]
    fn local_core(&self, current: &mut Active, data: &[u8], id: &mut u16, e: &Eager) -> usize {
        assert!((*id as usize) < e.rows());
        let step = |b| {
            // SAFETY: `*id < e.rows()`, and every `to < SPLIT` in `e.dense` satisfies `to < e.rows()`.
            let to = unsafe { e.next_unchecked(*id, b) };
            if to >= SPLIT {
                return false;
            }
            *id = to;
            true
        };
        match current.live.len() {
            1 => self.local_run::<1>(current, data, step),
            2 => self.local_run::<2>(current, data, step),
            3 => self.local_run::<3>(current, data, step),
            4 => self.local_run::<4>(current, data, step),
            _ => 0,
        }
    }

    // Fresh data and a miss in a learned window require exactly the same
    // sparse transitions. Advance either path until the next report, then
    // let the caller handle callback delivery and cache bookkeeping.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn next_core_report<'a>(
        &self,
        mut current: &'a mut Active,
        mut next: &'a mut Active,
        reports: &mut super::super::Reports,
        base: u64,
        previous: Option<u8>,
        data: &[u8],
        mut i: usize,
        mut id: u16,
        e: &Eager,
    ) -> (&'a mut Active, &'a mut Active, usize, u16) {
        let stop = data.len();
        assert!((id as usize) < e.rows());
        let mut retry = i;
        let mut declined = 0;
        while i < stop {
            if current.live.is_empty() {
                let dense = e.dense.as_ptr();
                let remap = &e.remap;
                let width = e.width;
                // SAFETY: `id < e.rows()`, every `remap[b] < width`, `dense.len() == rows * width`,
                // and every `to < SPLIT` in `dense` satisfies `to < e.rows()`.
                unsafe {
                    while i + 4 <= stop {
                        let c0 = *remap.get_unchecked(*data.get_unchecked(i) as usize) as usize;
                        let c1 = *remap.get_unchecked(*data.get_unchecked(i + 1) as usize) as usize;
                        let c2 = *remap.get_unchecked(*data.get_unchecked(i + 2) as usize) as usize;
                        let c3 = *remap.get_unchecked(*data.get_unchecked(i + 3) as usize) as usize;
                        let t0 = *dense.add(id as usize * width + c0);
                        if t0 >= SPLIT {
                            break;
                        }
                        let t1 = *dense.add(t0 as usize * width + c1);
                        if t1 >= SPLIT {
                            id = t0;
                            i += 1;
                            break;
                        }
                        let t2 = *dense.add(t1 as usize * width + c2);
                        if t2 >= SPLIT {
                            id = t1;
                            i += 2;
                            break;
                        }
                        let t3 = *dense.add(t2 as usize * width + c3);
                        if t3 >= SPLIT {
                            id = t2;
                            i += 3;
                            break;
                        }
                        id = t3;
                        i += 4;
                    }
                    while i < stop {
                        let c = *remap.get_unchecked(*data.get_unchecked(i) as usize) as usize;
                        let to = *dense.add(id as usize * width + c);
                        if to >= SPLIT {
                            break;
                        }
                        id = to;
                        i += 1;
                    }
                }
                if i == stop {
                    break;
                }
            } else if (i >= retry || current.live.len() != declined) && current.live.len() <= 4 {
                let advanced = self.local_core(current, &data[i..stop], &mut id, e);
                // A chain of exception arcs can reject the local loop
                // on every byte. After an immediate rejection, use a
                // few ordinary transitions before preparing it again.
                if advanced == 0 {
                    declined = current.live.len();
                    retry = i + 4;
                }
                i += advanced;
                if i == stop {
                    break;
                }
            }
            let b = data[i];
            // SAFETY: `id < e.rows()` is maintained across transitions and spills.
            let mut dest = unsafe { e.next_unchecked(id, b) };
            let mut late = 0;
            if !current.live.is_empty() {
                let prev = i.checked_sub(1).map(|j| data[j]).or(previous);
                let offset = base + i as u64;
                // A right-context assertion reaches its report one
                // byte later than an ordinary accept at the same end.
                // Keep that order even if both fit in this write.
                late = self.advance_words::<true, true>(current, next, reports, b, prev, offset);
                std::mem::swap(&mut current, &mut next);
            }
            if dest >= SPLIT {
                let spill = &e.spills[(dest - SPLIT) as usize];
                let start = spill.offset as usize;
                for (w, bits) in Subset::decode(&e.sparse[start..start + spill.len as usize]) {
                    current.insert(w, bits);
                }
                dest = spill.row;
            }
            id = dest;
            i += 1;
            if !reports.ready.is_empty() {
                self.order_first(reports, base + i as u64 - 1, late);
                break;
            }
        }
        (current, next, i, id)
    }

    fn core_bytes<const LEARN: bool>(
        &self,
        state: &mut State,
        mut id: u16,
        data: &[u8],
        first: bool,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> Option<u16> {
        let alphabet = self.alphabet.as_ref().unwrap();
        let e = alphabet.eager.as_deref().unwrap();
        let len = data.len();
        let mut i = 0;
        let cache = &mut state.cache;
        let mut encoded = id;
        if LEARN && len != 0 {
            if cache.wide.is_empty() || cache.width != 0 {
                cache.eager = alphabet.eager.clone();
                cache.width = 0;
                cache.initialize();
            }
            encoded = cache.intern_with(&state.current, 0, id).0;
        }
        // A hit can skip decoding the residual subset until a miss or
        // the end of this fragment. Keep its core row with the subset.
        let mut materialized = encoded;
        state.final_lf = None;
        // Only exchange references in the inner loop. Each residual
        // step clears its source as it consumes the sparse words.
        state.next.clear();
        let here = std::ptr::addr_of!(state.current);
        let mut current = &mut state.current;
        let mut next = &mut state.next;
        while i < len {
            let begin = i;
            let stop = if LEARN { (i + SPAN).min(len) } else { len };
            let mut record = None;
            let mut event = UNKNOWN;
            if LEARN {
                let chunk = &data[i..stop];
                let key = Wide::stream_key(chunk, encoded);
                let slot = cache.slot(key);
                let hit = cache.wide[slot];
                let probed = first && i == 0;
                if hit.matches(key)
                    && (key.span <= 8
                        || Wide::stream_matches(&cache.dense[slot * EXTRA..][..EXTRA], chunk))
                    && (hit.event == UNKNOWN || hit.used > 1 || !probed)
                {
                    i += hit.used as usize;
                    if hit.event != UNKNOWN {
                        let offset = state.offset + i as u64 - 1;
                        state.reports.queue(hit.event as usize, 0, offset, false);
                        self.order_first(&mut state.reports, offset, 0);
                        if state.reports.emit(self, None, offset, report) {
                            return None;
                        }
                    }
                    encoded = hit.to;
                    continue;
                }
                if materialized != encoded {
                    id = cache.restore_core(encoded, current);
                }
                // Never cache a suppressed first-byte report as silence.
                if !probed || !cache.may_report(encoded as usize, self) {
                    record = Some((slot, key));
                }
            }
            while i < stop {
                (current, next, i, id) = self.next_core_report(
                    current,
                    next,
                    &mut state.reports,
                    state.offset,
                    state.previous,
                    &data[..stop],
                    i,
                    id,
                    e,
                );
                if !state.reports.ready.is_empty() {
                    if LEARN {
                        if let [key] = state.reports.ready[..] {
                            if key & 1 == 0 {
                                event = u16::try_from(key >> 1).unwrap_or(UNKNOWN);
                            }
                        }
                        if event == UNKNOWN {
                            record = None;
                        }
                    }
                    if state
                        .reports
                        .emit(self, None, state.offset + i as u64 - 1, report)
                    {
                        return None;
                    }
                    if LEARN {
                        break;
                    }
                }
            }
            if LEARN {
                let (to, flushed) = cache.intern_with(current, 0, id);
                if !flushed {
                    if let Some((slot, mut wide)) = record {
                        wide.to = to;
                        wide.used = (i - begin) as u8;
                        wide.event = event;
                        cache.learn_span(slot, wide, Wide::stream_extra(&data[begin..stop]));
                    }
                }
                encoded = to;
                materialized = to;
            }
        }
        if LEARN && materialized != encoded {
            id = cache.restore_core(encoded, current);
        }
        if !std::ptr::eq(current, here) {
            std::mem::swap(&mut state.current, &mut state.next);
        }
        Some(id)
    }
}

impl Cache {
    fn restore_core(&self, id: u16, active: &mut Active) -> u16 {
        active.clear();
        if (id as usize) < self.base {
            return id;
        }
        let subset = &self.subsets[id as usize - self.base];
        for (w, bits) in subset.iter(&self.sparse) {
            active.insert(w, bits);
        }
        debug_assert_ne!(subset.core, UNKNOWN);
        subset.core
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rust::limex::origins::Origins;

    #[test]
    fn block_cache_partitions_repeated_ranges_without_changing_stream_policy() {
        let mut cache = Cache::default();
        let a = [b'a'; 4096];
        let b = [b'b'; 4096];
        assert_eq!(cache.reusable_prefix(&a), 0);
        assert_eq!(cache.reusable_prefix(&a), a.len());
        assert_eq!(cache.reusable_prefix(&b), 0);
        let prefix = cache.reusable_prefix(&a);
        assert!(prefix > 0 && prefix < a.len());
        assert_eq!(cache.reusable_prefix(&b), prefix);
        let joined = [b'x'; 4 * 4096];
        assert_eq!(cache.reusable_prefix(&joined), 0);
        assert_eq!(cache.reusable_prefix(&joined), 6 * SEEDED_COUNT);
        assert_eq!(cache.reusable_prefix(&vec![0; 65536]), 0);
        assert!(!cache.repeated(&joined));
        assert!(!cache.repeated(&joined));
    }

    #[test]
    fn repeated_windows_expire_and_clock_wrap_is_safe() {
        let mut cache = Cache::default();
        let data = [b'a'; 4096];
        assert!(!cache.repeated(&data));
        assert!(cache.repeated(&data));
        cache.rows[1] = u32::MAX - 32;
        assert!(!cache.repeated(&data));
        assert!(cache.repeated(&data));
        cache.rows[1] += 8192;
        assert!(!cache.repeated(&data));
    }

    #[test]
    fn small_wide_cache_grows_and_preserves_only_prediction_hints() {
        let mut cache = Cache {
            residual: true,
            ..Cache::default()
        };
        let input = [b'X'; 512];
        assert!(!cache.repeated(&input));
        cache.initialize();
        assert_eq!(cache.wide.len(), 64);
        assert!(cache.repeated(&input));
        let hints = cache.rows.clone();
        for i in 0..4096u64 {
            let mut key = Wide::new(&i.to_ne_bytes(), (i % 9) as usize);
            key.to = (i % 32) as u16;
            let slot = cache.slot(key);
            cache.learn(slot, key);
            assert!(cache.wide.len().is_power_of_two());
            assert!(cache.wide.len() <= SEEDED_COUNT);
            let saved = cache.wide[cache.slot(key)];
            assert!(saved.matches(key));
            assert_eq!(saved.to, key.to);
        }
        assert_eq!(cache.wide.len(), SEEDED_COUNT);
        cache.initialize();
        assert_eq!(cache.rows, hints);
        assert!(cache.wide.iter().all(|w| w.from == UNKNOWN));
        cache.invalidate();
        assert!(cache.rows.is_empty());
    }

    #[test]
    fn crowded_split_index_reuses_subset_ids() {
        // The first eight masks have distinct tags but the same primary
        // slot. The last mask shares the first mask's tag and differs
        // only at bit 63. Ignoring the high bits would let the two
        // masks repeatedly evict each other.
        let masks = [86, 187, 408, 490, 633, 903, 992, 1043, 86 | (1 << 63)];
        let mut cache = Cache {
            base: 1,
            residual: true,
            ..Cache::default()
        };
        let mut active = Active {
            bits: vec![0],
            live: vec![0],
            origins: Origins::new(0, false),
        };
        for _ in 0..16 {
            for (i, &mask) in masks.iter().enumerate() {
                active.bits[0] = mask;
                let (id, flushed) = cache.intern_with(&active, 0, 0);
                assert!(!flushed);
                assert_eq!(id as usize, i + 1);
            }
        }
        assert_eq!(cache.subsets.len(), masks.len());
    }

    #[test]
    fn seeded_cache_recycles_row_and_sparse_storage() {
        for n in [1, 17, 64] {
            let mut cache = Cache::default();
            cache.initialize();
            cache.eager = Some(std::sync::Arc::new(Eager {
                spills: vec![],
                dense: vec![],
                width: 0,
                remap: [0; 256],
                subsets: std::mem::take(&mut cache.subsets),
                sparse: vec![],
                index: HashMap::default(),
            }));
            cache.initialize();
            let mut active = Active {
                bits: vec![u64::MAX; n],
                live: (0..n).collect(),
                origins: Origins::new(0, false),
            };
            let limit = SEEDED_COUNT.min(SEEDED_WORDS / (3 * n));
            for i in 0..=2 * limit {
                let mask = u64::MAX - i as u64;
                active.bits[0] = mask;
                let (row, flushed) = cache.intern(&active, b'a');
                assert_eq!(flushed, i != 0 && i % limit == 0);
                assert!(cache.subsets.len() <= SEEDED_COUNT);
                assert!(cache.sparse.capacity() <= SEEDED_WORDS);
                cache.restore(row as usize, &mut active);
                assert_eq!(active.bits[0], mask);
                assert!(active.bits[1..].iter().all(|&v| v == u64::MAX));
            }
        }
    }
    #[test]
    fn split_windows_check_suffix_even_for_identical_hashes() {
        let a = [0u8; SPAN];
        let mut b = a;
        // Cancel the rotation of the first word with the next word.
        b[..8].copy_from_slice(&1u64.to_ne_bytes());
        b[8..16].copy_from_slice(&1u64.rotate_left(13).to_ne_bytes());
        let (left, suffix) = Wide::stream(&a, 0);
        let (right, other) = Wide::stream(&b, 0);
        assert!(left.matches(right));
        assert_ne!(suffix, other);
        let mut cache = Cache {
            residual: true,
            ..Cache::default()
        };
        cache.initialize();
        let slot = cache.slot(left);
        cache.learn_span(slot, left, suffix);
        assert_eq!(cache.slot(right), slot);
        assert_ne!(cache.dense[slot * EXTRA..][..EXTRA], other);
    }

    #[test]
    fn local_steps_stop_before_either_graph_needs_a_spill() {
        use crate::rust::limex::Word;
        let mut engine = Limex {
            words: vec![Word {
                shift: u64::MAX,
                ..Word::default()
            }],
            reach_maps: vec![[0; 256]],
            reach_table: vec![u64::MAX],
            ..Limex::default()
        };
        let core = Eager::new(
            vec![],
            vec![1, 2, SPLIT],
            1,
            [0; 256],
            vec![],
            vec![],
            KeyMap::default(),
        );
        for (gate, expected) in [(0, 2), (2, 1), (1, 0)] {
            engine.words[0].exception = gate;
            let mut active = engine.start().current;
            active.insert(0, 1);
            let mut row = 0;
            let used = engine.local_core(&mut active, b"abcd", &mut row, &core);
            assert_eq!(used, expected);
            assert_eq!(usize::from(row), expected);
            assert_eq!(active.bits, [1 << expected]);
        }
    }

    #[test]
    fn split_stream_learning_preserves_boundary_probes_and_context() {
        let rules = [
            r"a",
            r"ab|a\b",
            r"(?m:^a[bx]*$)",
            r"(?:ab|\xFF){1,4}x",
            r"a(?P<__kfv_eod>\z)",
            r"\b[ax]{2,7}\B",
            r"a[\x00-\xff]{0,19}b",
            r"\xFF{512}z",
        ];
        let hirs: Vec<_> = rules
            .iter()
            .map(|expr| {
                regex_syntax::ParserBuilder::new()
                    .unicode(false)
                    .utf8(false)
                    .build()
                    .parse(expr)
                    .unwrap()
            })
            .collect();
        let patterns: Vec<_> = hirs.iter().map(|hir| (hir, false)).collect();
        let mut engine = Limex::compile(&patterns).unwrap();
        engine.enable_boundary_replay(|_| true, |_| false);
        let mut plain = engine.clone();
        plain.alphabet = None;
        engine.build_roots(&[true; 8]);
        let mut optimized = engine.start();
        let mut ordinary = plain.start();
        let mut seed = 719u32;
        let mut input = b"aaaaaabx".repeat(12);
        for _ in 0..4096 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            input.push(b"aabbxxx\n\r \xff\x80"[(seed >> 24) as usize % 12]);
        }
        input.extend_from_slice(b"\na\n");
        for width in [1, 7, 16, 31, 32, 64, 257, 1024, 4096] {
            // Exercise a mode switch between the ordinary full-subset
            // cache and the split cache on the same worker.
            for split in [true, true, false, true, true] {
                optimized.reset();
                ordinary.reset();
                for part in input.chunks(width).chain([&[][..]]) {
                    let scan = |nfa: &Limex, state: &mut State, learn: bool| {
                        nfa.begin_write(state);
                        if part.is_empty() {
                            nfa.begin_close(state);
                        }
                        let mut hits = vec![];
                        let mut report = |id, from, to| {
                            hits.push((id, from, to));
                            false
                        };
                        if learn && !part.is_empty() {
                            state.cache.repeated(part);
                            let mut row = nfa.begin_core(state, part);
                            assert_ne!(row.unwrap() & SPLIT, 0);
                            let at = part.len() / 3;
                            assert!(!nfa.run_core(
                                state,
                                &mut row,
                                &part[..at],
                                false,
                                &mut report
                            ));
                            assert!(!nfa.run_core(state, &mut row, &part[at..], true, &mut report));
                        } else {
                            assert!(!nfa.scan(state, part, part.is_empty(), report));
                        }
                        hits.sort_unstable();
                        hits
                    };
                    assert_eq!(
                        scan(&engine, &mut optimized, split),
                        scan(&plain, &mut ordinary, false),
                        "width {width}, offset {}",
                        ordinary.offset
                    );
                    assert_eq!(optimized.current.bits, ordinary.current.bits);
                }
            }
        }
        assert!(optimized.cache.wide.len() > 64);
        assert_eq!(optimized.cache.width, 0);
        assert!(!optimized.cache.dense.is_empty());
    }
    #[test]
    fn split_cache_preserves_active_word_order_on_reentry() {
        // Two triggers start residuals in different words. The same
        // positions can be reached in either order by different writes.
        let hirs = [r"Xa{64}z", r"Ya{64}z", r"\xFF{512}Z"].map(|expr| {
            regex_syntax::ParserBuilder::new()
                .unicode(false)
                .utf8(false)
                .build()
                .parse(expr)
                .unwrap()
        });
        let patterns: Vec<_> = hirs.iter().map(|hir| (hir, false)).collect();
        let mut engine = Limex::compile(&patterns).unwrap();
        engine.build_roots(&[false, false, true]);
        assert!(engine.alphabet.as_ref().unwrap().seeded());
        let mut state = engine.start();
        let mut data = vec![b'a'; 64];
        data.extend_from_slice(b"z!");
        let mut run = |reverse: bool, learn: bool, stop: bool| {
            state.reset();
            engine.begin_write(&mut state);
            let row = engine.begin_core(&mut state, &data).unwrap() & !(SPLIT | FIRST);
            let mut positions = [0, engine.ends[0]];
            if reverse {
                positions.reverse();
            }
            for p in positions {
                state.current.insert(p / 64, 1 << (p % 64));
            }
            let mut reports = vec![];
            let mut emit = |id, _, end| {
                reports.push((id, end));
                stop
            };
            let result = if learn {
                engine.core_bytes::<true>(&mut state, row, &data, false, &mut emit)
            } else {
                engine.core_bytes::<false>(&mut state, row, &data, false, &mut emit)
            };
            assert_eq!(result.is_none(), stop);
            reports
        };
        let a = run(false, false, false);
        let b = run(true, false, false);
        assert_eq!(a.len(), 2);
        assert_eq!(a.iter().rev().copied().collect::<Vec<_>>(), b);
        for _ in 0..4 {
            for (reverse, expected) in [(false, &a), (true, &b)] {
                assert_eq!(&run(reverse, true, false), expected);
                assert_eq!(run(reverse, true, true), expected[..1]);
            }
        }
    }

    #[test]
    fn split_index_recycles_without_reusing_stale_rows() {
        let mut cache = Cache::default();
        cache.initialize();
        cache.eager = Some(std::sync::Arc::new(Eager {
            spills: vec![],
            dense: vec![],
            width: 0,
            remap: [0; 256],
            subsets: std::mem::take(&mut cache.subsets),
            sparse: vec![],
            index: HashMap::default(),
        }));
        cache.repeated(&[0; 64]);
        let prediction = cache.rows.clone();
        cache.initialize();
        let mut residual = Active {
            bits: vec![1],
            live: vec![0],
            origins: Origins::new(0, false),
        };
        for i in 0..3 * SEEDED_COUNT {
            // Exercise exact residuals shared by multiple left contexts.
            let bits = 1 + (i / EMPTY_ROWS) as u64;
            residual.bits[0] = bits;
            let core = (i % EMPTY_ROWS) as u16;
            let (row, flushed) = cache.intern_with(&residual, 0, core);
            assert_eq!(flushed, i != 0 && i % SEEDED_COUNT == 0);
            assert_eq!(cache.intern_with(&residual, 0, core), (row, false));
            assert_eq!(cache.restore_core(row, &mut residual), core);
            assert_eq!(residual.bits, [bits]);
        }
        assert_eq!(&cache.rows[..HINT_ROWS], &prediction);
        assert!(matches!(&cache.index, super::super::Index::Full(map) if map.is_empty()));
        cache.initialize();
        assert_eq!(cache.rows, prediction);
    }
    #[test]
    fn split_reports_stop_at_the_same_event_on_cache_hits_and_misses() {
        let hirs = [r"a", r"ab", r"ab{1,3}", r"\xFF{512}z"].map(|expr| {
            regex_syntax::ParserBuilder::new()
                .unicode(false)
                .utf8(false)
                .build()
                .parse(expr)
                .unwrap()
        });
        let patterns: Vec<_> = hirs.iter().map(|hir| (hir, false)).collect();
        let mut engine = Limex::compile(&patterns).unwrap();
        engine.build_roots(&[true; 4]);
        let input = b"abb|abbb!".repeat(32);
        let mut state = engine.start();
        let mut scan = |limit| {
            state.reset();
            engine.begin_write(&mut state);
            let mut row = engine.begin_core(&mut state, &input);
            assert!(row.is_some());
            let mut events = Vec::new();
            let stopped = engine.run_core(&mut state, &mut row, &input, true, &mut |id, _, end| {
                events.push((id, end));
                events.len() == limit
            });
            assert_eq!(stopped, events.len() == limit);
            events
        };
        let expected = scan(usize::MAX);
        assert_eq!(expected.len(), 32 * 9);
        for limit in [1, 2, 3, 16, 65, expected.len()] {
            assert_eq!(scan(limit), expected[..limit]);
            assert_eq!(scan(usize::MAX), expected);
        }
    }

    #[test]
    fn a_suppressed_first_byte_does_not_silence_an_interior_report() {
        let hirs = [r"ab", r"\xFF{512}z"].map(|expr| {
            regex_syntax::ParserBuilder::new()
                .unicode(false)
                .utf8(false)
                .build()
                .parse(expr)
                .unwrap()
        });
        let patterns: Vec<_> = hirs.iter().map(|hir| (hir, false)).collect();
        let mut engine = Limex::compile(&patterns).unwrap();
        engine.build_roots(&[true; 2]);
        assert!(engine.alphabet.as_ref().unwrap().seeded());
        assert!(engine.recheck.is_empty());
        let mut state = engine.start();
        for separate in [true, false, true, false] {
            state.reset();
            let mut events = vec![];
            let mut report = |id, _, end| {
                events.push((id, end));
                false
            };
            let learn = |state: &mut State, data: &[u8]| {
                engine.begin_write(state);
                state.cache.repeated(data);
                engine.begin_core(state, data)
            };
            let mut row = learn(&mut state, if separate { b"ab" } else { b"abc" });
            assert!(!engine.run_core(&mut state, &mut row, b"ab", separate, &mut report));
            if separate {
                row = learn(&mut state, b"c");
            }
            assert!(!engine.run_core(&mut state, &mut row, b"c", true, &mut report));
            assert_eq!(events, [(0, 2)]);
        }
    }
}
