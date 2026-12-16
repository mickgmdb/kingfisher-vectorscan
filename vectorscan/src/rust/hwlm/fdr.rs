// Copyright (c) 2015-2019, Intel Corporation
// Copyright (c) 2020-2025, VectorCamp PC
// SPDX-License-Identifier: BSD-3-Clause
// See LICENSE-VECTORSCAN for the full notice, conditions and disclaimer.

//! Vectorscan's 64-bit FDR scheme. Each table word rejects combinations
//! of eight literal buckets and eight future end positions. Candidate
//! buckets are confirmed with the native multiply hash and an exact compare.
//! The tables are built once. Scanning needs only a rolling word of state.

use super::super::shufti::{DoubleShufti, RunScan, Shufti};
use std::mem::size_of_val;

#[derive(Clone, Debug)]
pub(super) struct Fdr {
    table: Box<[u64]>,
    start: u64,
    buckets: Box<[Confirm]>,
    engine: Engine,
}

#[derive(Clone, Debug)]
enum Engine {
    ClassRuns {
        stride: usize,
        class: Box<Shufti>,
        width: usize,
    },
    Key {
        pair: [u8; 2],
        delay: usize,
    },
    Pairs {
        mask: Box<DoubleShufti>,
        delay: usize,
    },
    Rolling {
        stride: usize,
        leading: Option<Box<(Shufti, usize)>>,
    },
}

impl Fdr {
    pub(super) fn new(literals: &[&[u8]], caseless: bool) -> Self {
        Self::build(literals, caseless, false, false)
    }

    pub(super) fn short_disjoint(literals: &[&[u8]]) -> Self {
        debug_assert!(literals.len() <= 64 && literals.iter().all(|s| (3..=8).contains(&s.len())));
        Self::build(literals, false, true, true)
    }

    pub(super) fn disjoint(literals: &[&[u8]]) -> Option<Self> {
        let width = literals.iter().map(|s| s.len()).min()?.min(8);
        if width < 3 {
            return None;
        }
        // Distinct suffix words are sufficient. If truncated words collide,
        // compare the full keys to detect duplicates and nested suffixes.
        let mask = u64::MAX << (8 * (8 - width));
        let mut keys: Vec<_> = literals.iter().map(|s| suffix_word(s) & mask).collect();
        keys.sort_unstable();
        if keys.windows(2).any(|pair| pair[0] == pair[1]) {
            let mut sorted = literals.to_vec();
            sorted.sort_unstable_by(|a, b| a.iter().rev().cmp(b.iter().rev()));
            if sorted.windows(2).any(|pair| pair[1].ends_with(pair[0])) {
                return None;
            }
        }
        Some(Self::build(literals, false, true, false))
    }

    fn build(literals: &[&[u8]], caseless: bool, disjoint: bool, small_table: bool) -> Self {
        // IDs and bucket offsets are bounded by the compiler's expression
        // and graph limits. Keep the large, sparsely occupied hash index
        // at its native 32-bit width on 64-bit targets.
        assert!(literals.len() < (1 << 30));
        let first = literals[0];
        // A repeated pair is useful for padded fixed-width terms when
        // the first eight bytes are all the same. Leave larger banks to
        // the class-run filter, which can fall back on dense input.
        if !caseless
            && first.len() >= 8
            && (first[0] != first[1]
                || (literals.len() < 512
                    && first.len() >= 16
                    && literals.iter().all(|s| s.starts_with(&[first[0]; 8]))))
            && literals
                .iter()
                .all(|s| s.len() == first.len() && s[..2] == first[..2])
        {
            // At one common distance from every end, a single Noodle
            // key can replace the rolling bucket filter. Dispatch through
            // the same suffix hash and verify every full candidate.
            let ids: Vec<_> = (0..literals.len()).collect();
            return Self {
                table: Box::new([]),
                start: 0,
                buckets: Box::new([Confirm::new(&ids, literals, 8, false)]),
                engine: Engine::Key {
                    pair: [first[0], first[1]],
                    delay: first.len() - 2,
                },
            };
        }
        if let Some(engine) = Self::pairs(literals, caseless, disjoint) {
            return engine;
        }
        // A large bank drawn from a small alphabet can saturate every
        // suffix bucket. Require an additional 16-byte class match at the
        // shared start distance before chasing the hash index.
        let mut leading = None;
        if !caseless
            && first.len() >= 16
            && literals.len() >= 512
            && literals.iter().all(|s| s.len() == first.len())
        {
            let mut class = [false; 256];
            for literal in literals {
                for &byte in &literal[..16] {
                    class[byte as usize] = true;
                }
            }
            if class.iter().filter(|&&b| b).count() <= 32 {
                leading = Some(Box::new((Shufti::new(&class), first.len())));
            }
        }
        Self::rolling(
            literals,
            caseless,
            leading,
            &assign_buckets(literals),
            small_table,
        )
    }

    // When many literals have a handful of common infixes, search for
    // those with double Shufti instead of retaining a rolling table.
    // Equal distance to the end keeps candidate ends in ascending order.
    fn pairs(literals: &[&[u8]], caseless: bool, disjoint: bool) -> Option<Self> {
        let min = literals.iter().map(|s| s.len()).min()?.min(8);
        if min < 4 {
            return None;
        }
        let mut best = Vec::new();
        let mut delay = 0;
        let mut rank = (0, 0);
        'distance: for d in 0..=min - 2 {
            let mut keys = Vec::with_capacity(4);
            for s in literals {
                let i = s.len() - d - 2;
                let mut key = [s[i], s[i + 1]];
                if caseless {
                    key.make_ascii_uppercase();
                }
                if key[0] == key[1] {
                    continue 'distance;
                }
                if !keys.contains(&key) {
                    if keys.len() == 4 {
                        continue 'distance;
                    }
                    keys.push(key);
                }
            }
            let punctuation = keys
                .iter()
                .filter(|k| k.iter().any(u8::is_ascii_punctuation))
                .count();
            let score = (5 - keys.len(), punctuation);
            if score > rank {
                best = keys;
                delay = d;
                rank = score;
            }
        }
        if best.is_empty() {
            return None;
        }
        if caseless {
            for i in 0..best.len() {
                let [a, b] = best[i];
                for x in [a, a.to_ascii_lowercase()] {
                    for y in [b, b.to_ascii_lowercase()] {
                        if !best.contains(&[x, y]) {
                            best.push([x, y]);
                        }
                    }
                }
            }
        }
        let mask = Box::new(DoubleShufti::new(&[], &best)?);
        let ids = if disjoint {
            (0..literals.len()).collect()
        } else {
            sorted_ids(literals)
        };
        // The infix filter makes sparse hash slots less valuable.
        let bucket = Confirm::build(&ids, literals, min, caseless, 2);
        Some(Self {
            table: Box::new([]),
            start: 0,
            buckets: Box::new([bucket]),
            engine: Engine::Pairs { mask, delay },
        })
    }

    // As in getMultiEntriesAtPosition, the 0x20 bit is a don't-care
    // only for a caseless ASCII letter. Grouped block entries can prove
    // case constraints on parts of an otherwise folded trigger. Rebuild
    // just the pairs wholly inside every literal of their bucket. Keep
    // the original hash and full confirmation for surviving candidates.
    pub(super) fn restrict_case(
        &mut self,
        literals: &[&[u8]],
        masks: impl Fn(usize) -> (u16, u16),
    ) {
        if !matches!(self.engine, Engine::Rolling { .. }) {
            return;
        }
        let ids = sorted_ids(literals);
        let mut stop = ids.len();
        let mask = self.table.len() - 1;
        for (b, bucket) in self.buckets.iter().enumerate() {
            let start = stop - bucket.count as usize;
            let min = literals[ids[start]].len().min(8);
            let reject = (1..min).fold(0, |m, i| m | (1u64 << (i * 8 + b)));
            for row in self.table.iter_mut() {
                *row |= reject;
            }
            for &id in &ids[start..stop] {
                let s = literals[id];
                let (lower, upper) = masks(id);
                let spell = |i: usize| {
                    let byte = s[i];
                    let caps = byte.to_ascii_uppercase();
                    [
                        if upper & (1 << i) != 0 { caps } else { byte },
                        if lower & (1 << i) != 0 { byte } else { caps },
                    ]
                };
                let mut next = spell(s.len() - 1);
                for pos in 1..min {
                    let first = spell(s.len() - 1 - pos);
                    let keep = !(1u64 << (8 * pos + b));
                    for a in first {
                        for c in next {
                            self.table[usize::from(u16::from_le_bytes([a, c])) & mask] &= keep;
                        }
                    }
                    next = first;
                }
            }
            stop = start;
        }
    }

    // Length-sorted partitions put every one-byte trigger at the end.
    // Restrict that bucket only when it contains no longer keys. Position
    // zero is the trigger itself. Each step sees the full preceding byte
    // in the low eight bits of its table index, even in a caseless bank.
    pub(super) fn restrict_singletons(
        &mut self,
        count: usize,
        width: u8,
        allowed: impl Fn(u8) -> bool,
    ) {
        let b = self.buckets.len() - 1;
        if !matches!(self.engine, Engine::Rolling { stride: 1, .. })
            || self.buckets[b].count as usize != count
        {
            return;
        }
        let mut reject = 0;
        for pos in 1..=usize::from(width.min(7)) {
            reject |= 1 << (pos * 8 + b);
        }
        self.start |= reject >> 8;
        for (i, row) in self.table.iter_mut().enumerate() {
            if !allowed(i as u8) {
                *row |= reject;
            }
        }
    }

    pub(super) fn partition(&self) -> impl ExactSizeIterator<Item = u32> + '_ {
        self.buckets.iter().map(|b| b.count)
    }

    // Group snapshots store only the lengths of the contiguous slices
    // chosen by the dynamic program. Re-sorting here ensures each literal
    // occurs exactly once and each bucket begins with its shortest key.
    pub(super) fn from_partition(literals: &[&[u8]], counts: &[u32]) -> Option<Self> {
        if !(1..=8).contains(&counts.len()) || literals.len() >= 1 << 30 {
            return None;
        }
        if counts == [literals.len() as u32] {
            if let Some(engine) = Self::pairs(literals, true, false) {
                return Some(engine);
            }
        }
        let ids = sorted_ids(literals);
        let mut end = ids.len();
        let mut buckets = Vec::with_capacity(counts.len());
        for &count in counts {
            if count == 0 {
                return None;
            }
            let start = end.checked_sub(count as usize)?;
            buckets.push(ids[start..end].to_vec());
            end = start;
        }
        (end == 0).then(|| Self::rolling(literals, true, None, &buckets, false))
    }

    fn rolling(
        literals: &[&[u8]],
        caseless: bool,
        leading: Option<Box<(Shufti, usize)>>,
        assignment: &[Vec<usize>],
        small_table: bool,
    ) -> Self {
        let (stride, bits) = choose_engine(literals);
        // chooseEngine(make_small) subtracts two bits subject to a
        // nine-bit minimum. Keep the stride and full hash confirmation.
        let bits = if small_table {
            bits.saturating_sub(2).max(9)
        } else {
            bits
        };
        let mut table = vec![u64::MAX; 1 << bits];
        let mut start = 0u64;
        // A run of class members is sufficient for a candidate if every
        // byte in every literal belongs to the class and two 16-byte
        // windows cover the literal. Use a single hash of the final eight
        // bytes for confirmation. Keep the rolling rejection masks so a
        // long stretch of class members can switch back to FDR.
        let combine = leading.as_deref().is_some_and(|(class, width)| {
            *width <= 32 && literals.iter().all(|s| class.all(&s[16..]))
        });
        let buckets = assignment
            .iter()
            .enumerate()
            .filter_map(|(b, ids)| {
                let min = literals[ids[0]].len().min(8);
                // createInitialState disallows matches too near the beginning.
                for offset in 0..min - 1 {
                    start |= 1 << (offset * 8 + b);
                }
                setup_tab(&mut table, b, ids, literals, min);
                (!combine).then(|| Confirm::new(ids, literals, min, caseless))
            })
            .collect();
        if combine {
            let (class, width) = *leading.unwrap();
            let ids = (0..literals.len()).collect::<Vec<_>>();
            return Self {
                table: table.into_boxed_slice(),
                start,
                buckets: Box::new([Confirm::build(&ids, literals, 8, false, 3)]),
                engine: Engine::ClassRuns {
                    stride,
                    class: Box::new(class),
                    width,
                },
            };
        }
        if caseless {
            // Each clear bit permits a candidate. The case bit may occur
            // in either indexed byte, depending on the table width. The
            // caller's full confirmation disambiguates punctuation.
            for bit in [0x20, 0x2000] {
                if bit < table.len() {
                    for i in 0..table.len() {
                        table[i] &= table[i ^ bit];
                    }
                }
            }
        }
        Self {
            table: table.into_boxed_slice(),
            start,
            buckets,
            engine: Engine::Rolling { stride, leading },
        }
    }

    pub(super) fn heap_bytes(&self) -> usize {
        let leading = match &self.engine {
            Engine::Rolling { leading, .. } => leading.as_deref().map_or(0, size_of_val),
            Engine::Key { .. } => 0,
            Engine::Pairs { mask, .. } => size_of_val(&**mask),
            Engine::ClassRuns { class, .. } => size_of_val(&**class),
        };
        leading
            + size_of_val(&*self.table)
            + size_of_val(&*self.buckets)
            + self
                .buckets
                .iter()
                .map(|b| size_of_val(&*b.offsets) + size_of_val(&*b.ids))
                .sum::<usize>()
    }

    pub(super) fn scan(
        &self,
        data: &[u8],
        on_candidate: &mut impl FnMut(usize, usize) -> bool,
    ) -> bool {
        let mut base = 0;
        let (stride, leading) = match &self.engine {
            Engine::Rolling { stride, leading } => (*stride, leading.as_deref()),
            Engine::ClassRuns {
                class,
                width,
                stride,
            } => {
                if data.len() < *width {
                    return false;
                }
                // Skip the class filter on dense input such as long
                // hexadecimal records. It would suggest nearly every end.
                if data.len() < 48 || !class.all(&data[..48]) {
                    let bucket = &self.buckets[0];
                    match class.scan_runs(data, *width, |end| {
                        for &id in bucket.candidates(suffix_word(&data[..end])) {
                            if on_candidate(id as usize, end) {
                                return true;
                            }
                        }
                        false
                    }) {
                        RunScan::Done => return false,
                        RunScan::Stopped => return true,
                        RunScan::Dense(resume) => base = resume,
                    }
                }
                (*stride, None)
            }
            Engine::Pairs { mask, delay } => {
                let Some(limit) = data.len().checked_sub(*delay) else {
                    return false;
                };
                let bucket = &self.buckets[0];
                return mask.scan_pairs(&data[..limit], |i| {
                    let end = i + 2 + delay;
                    for &id in bucket.candidates(suffix_word(&data[..end])) {
                        if on_candidate(id as usize, end) {
                            return true;
                        }
                    }
                    false
                });
            }
            Engine::Key { pair, delay } => {
                let delay = *delay;
                let Some(limit) = data.len().checked_sub(delay) else {
                    return false;
                };
                let bucket = &self.buckets[0];
                return super::noodle::<true, false>(&data[..limit], pair, 0, &[], &mut |_, at| {
                    let end = at + delay;
                    for &id in bucket.candidates(suffix_word(&data[..end])) {
                        if on_candidate(id as usize, end) {
                            return true;
                        }
                    }
                    false
                });
            }
        };
        match stride {
            1 => self.run::<1>(data, base, leading, on_candidate),
            2 => self.run::<2>(data, base, leading, on_candidate),
            4 => self.run::<4>(data, base, leading, on_candidate),
            _ => unreachable!(),
        }
    }

    fn run<const STRIDE: usize>(
        &self,
        data: &[u8],
        mut base: usize,
        leading: Option<&(Shufti, usize)>,
        on_candidate: &mut impl FnMut(usize, usize) -> bool,
    ) -> bool {
        let mut state = self.start;
        // get_conf_stride processes two eight-byte groups per iteration.
        // A ninth byte supplies lookahead for the last two-byte key.
        while data.len() - base > 8 {
            let input = &data[base..base + 9];
            let hits = self.step::<STRIDE>(&mut state, input.try_into().unwrap());
            if hits != 0 && self.confirm(data, base, hits, leading, on_candidate) {
                return true;
            }
            base += 8;
        }
        if base == data.len() {
            return false;
        }
        // The last real byte can only affect real matches at offset zero,
        // where the next byte is a wildcard. Suppress hits in the padding.
        let tail = data.len() - base;
        let mut input = [0u8; 9];
        // A previous group supplies safe overlap for a single full-word
        // load. Discard those already processed bytes before filtering.
        let shift = 8 * (8 - tail);
        input[..8].copy_from_slice(&(suffix_word(data) >> shift).to_le_bytes());
        let hits = self.step::<STRIDE>(&mut state, &input) & (u64::MAX >> shift);
        self.confirm(data, base, hits, leading, on_candidate)
    }

    #[inline]
    fn step<const STRIDE: usize>(&self, state: &mut u64, bytes: &[u8; 9]) -> u64 {
        // Each lookup can only rule out matches, so omitting intermediate
        // lookups at strides two and four can only add candidates.
        let mut reject = u128::from(*state);
        for i in (0..8).step_by(STRIDE) {
            let pair = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
            let slot = usize::from(pair) & (self.table.len() - 1);
            reject |= u128::from(self.table[slot]) << (i * 8);
        }
        *state = (reject >> 64) as u64;
        !(reject as u64)
    }

    fn confirm(
        &self,
        data: &[u8],
        base: usize,
        mut hits: u64,
        leading: Option<&(Shufti, usize)>,
        on_candidate: &mut impl FnMut(usize, usize) -> bool,
    ) -> bool {
        if self.buckets.len() == 1 {
            // A combined hash needs one probe per candidate end even
            // when several rolling buckets survived at the same byte.
            hits |= hits >> 4;
            hits |= hits >> 2;
            hits |= hits >> 1;
            hits &= 0x0101_0101_0101_0101;
        }
        while hits != 0 {
            let bit = hits.trailing_zeros() as usize;
            let bucket = &self.buckets[bit % 8];
            let end = base + bit / 8 + 1;
            let input = &data[..end];
            if let Some((class, len)) = leading {
                if end < *len || !class.all(&data[end - len..end - len + 16]) {
                    hits &= !(0xff << (bit & !7));
                    continue;
                }
            }
            for &id in bucket.candidates(suffix_word(input)) {
                if on_candidate(id as usize, end) {
                    return true;
                }
            }
            hits &= hits - 1;
        }
        false
    }
}

// fdr_engine_description.cpp findDesiredStride and chooseEngine, specialized
// to the 64-bit, eight-bucket engine without the small-table option.
fn choose_engine(literals: &[&[u8]]) -> (usize, usize) {
    let count = literals.len();
    let min = literals.iter().map(|s| s.len()).min().unwrap().min(8);
    let desired = match count {
        _ if min == 1 => 1,
        ..=249 if min == 4 && literals.iter().filter(|s| s.len() == 4).count() > 2 => 2,
        ..=249 => min,
        250..=799 => min - 1,
        800..=4999 => (min - 1).min(2),
        _ => 1,
    };
    let stride = if desired >= 4 {
        4
    } else if desired >= 2 {
        2
    } else {
        1
    };
    let ideal = match count {
        ..=19 => 10,
        20..=99 => 11,
        100..=999 => 12,
        1000..=9999 => 13,
        _ => 15,
    };
    (
        stride,
        if stride == 1 {
            ideal
        } else {
            (ideal + 1).min(13)
        },
    )
}

// assignStringsToBuckets sorts by length and then by suffix. Keep the
// original IDs for callbacks.
fn sorted_ids(literals: &[&[u8]]) -> Vec<usize> {
    let mut ids = (0..literals.len()).collect::<Vec<_>>();
    ids.sort_by(|&i, &j| {
        literals[i]
            .len()
            .cmp(&literals[j].len())
            .then_with(|| literals[i].iter().rev().cmp(literals[j].iter().rev()))
    });
    ids
}

// The dynamic program partitions at most 511 groups using the native
// count^1.05 / min_length^3 cost function.
fn assign_buckets(literals: &[&[u8]]) -> Vec<Vec<usize>> {
    let ids = sorted_ids(literals);
    let len = |id: usize| literals[id].len().min(8);
    let mut cuts = vec![0];
    let max_per_chunk = ids.len() / (512 - 8) + 1;
    for i in 1..ids.len() {
        if cuts.len() == 511 {
            break;
        }
        let prior = len(ids[i - 1]);
        if len(ids[i]) != prior
            || (prior > 1
                && i - cuts.last().unwrap() >= max_per_chunk
                && literals[ids[i]] != literals[ids[i - 1]])
        {
            cuts.push(i);
        }
    }
    let n = cuts.len();
    cuts.push(ids.len());
    let counts = (0..=ids.len())
        .map(|i| (i as f64).powf(1.05))
        .collect::<Vec<_>>();
    let groups = n.min(8);
    let mut best = vec![vec![(f64::INFINITY, 0); n + 1]; groups + 1];
    best[0][n].0 = 0.0;
    for b in 1..=groups {
        for i in 0..=n - b {
            let factor = (len(ids[cuts[i]]) as f64).powi(-3);
            for j in i + 1..=n + 1 - b {
                let score = factor * counts[cuts[j] - cuts[i]] + best[b - 1][j].0;
                if score < best[b][i].0 {
                    best[b][i] = (score, j);
                }
            }
        }
    }
    let mut buckets = Vec::with_capacity(groups);
    let mut i = 0;
    for b in (1..=groups).rev() {
        let j = best[b][i].1;
        buckets.push(ids[cuts[i]..cuts[j]].to_vec());
        i = j;
    }
    buckets.reverse(); // Check buckets with longer literals first.
    buckets
}

// fdr_compile.cpp setupTab and getMultiEntriesAtPosition. Bit 8*p+b is
// clear if the indexed pair could belong to bucket b, p bytes from its
// end. At p=0 the second byte is free. At p=len the first byte is free.
// Beyond the shortest literal, both bytes are free for every table row.
fn setup_tab(table: &mut [u64], bucket: usize, ids: &[usize], literals: &[&[u8]], min: usize) {
    let mask = table.len() - 1;
    for pos in 0..8 {
        let keep = !(1u64 << (8 * pos + bucket));
        if pos > min {
            for row in table.iter_mut() {
                *row &= keep;
            }
            continue;
        }
        for &id in ids {
            let s = literals[id];
            let at = s.len() - pos;
            if pos == 0 {
                for slot in (usize::from(s[at - 1])..table.len()).step_by(256) {
                    table[slot] &= keep;
                }
            } else if at == 0 {
                let first = (usize::from(s[0]) << 8) & mask;
                for row in &mut table[first..first + 256] {
                    *row &= keep;
                }
            } else {
                let pair = u16::from_le_bytes([s[at - 1], s[at]]);
                table[usize::from(pair) & mask] &= keep;
            }
        }
    }
}

#[derive(Clone, Debug)]
struct Confirm {
    mask: u64,
    shift: u32,
    count: u32,
    offsets: Box<[u32]>,
    ids: Box<[u32]>,
}

// fdr_confirm.h mul_hash_64
#[inline]
fn hash(word: u64, mask: u64, shift: u32) -> usize {
    ((word & mask).wrapping_mul(0x0b4e_0ef3_7bc3_2127) >> shift) as usize
}

// fillLitInfo places the last byte in the most significant byte of a
// little-endian word and zero-pads the beginning for short inputs.
#[inline]
fn suffix_word(s: &[u8]) -> u64 {
    let len = s.len();
    if len >= 8 {
        u64::from_le_bytes(s[len - 8..].try_into().unwrap())
    } else {
        let mut word = 0u64;
        for &b in s {
            word = (word >> 8) | (u64::from(b) << 56);
        }
        word
    }
}

impl Confirm {
    fn new(ids: &[usize], literals: &[&[u8]], min: usize, caseless: bool) -> Self {
        // getFDRConfirm uses lg2(count) + 4. With a full eight-byte
        // suffix and direct singletons, larger banks can spend one bit
        // less per hash. Collisions still receive full confirmation.
        let extra = if min == 8 && literals.len() >= 2048 {
            3
        } else {
            4
        };
        Self::build(ids, literals, min, caseless, extra)
    }

    fn build(ids: &[usize], literals: &[&[u8]], min: usize, caseless: bool, extra: u32) -> Self {
        let mut mask = u64::MAX << (8 * (8 - min));
        if caseless {
            mask &= !u64::from_le_bytes([0x20; 8]);
        }
        let bits = (ids.len().ilog2() + extra).min(16);
        let shift = 64 - bits;
        let slot = |id: usize| hash(suffix_word(literals[id]), mask, shift);
        let mut offsets = vec![0u32; (1 << bits) + 1];
        for &id in ids {
            offsets[slot(id)] += 1;
        }
        for i in 1..offsets.len() {
            offsets[i] += offsets[i - 1];
        }
        let mut ordered = vec![0; ids.len()];
        for &id in ids {
            let index = &mut offsets[slot(id)];
            *index -= 1;
            ordered[*index as usize] = id as u32;
        }
        // Most nonempty hash entries represent one literal. Keep that ID
        // directly in its slot, and store only genuine collisions separately.
        let mut collisions = Vec::new();
        for key in 0..offsets.len() - 1 {
            let values = &ordered[offsets[key] as usize..offsets[key + 1] as usize];
            offsets[key] = match values {
                [] => u32::MAX,
                [id] => *id,
                _ => {
                    let at = collisions.len() as u32;
                    collisions.push(values.len() as u32);
                    collisions.extend_from_slice(values);
                    (1 << 31) | at
                }
            };
        }
        offsets.pop();
        Self {
            mask,
            shift,
            count: ids.len() as u32,
            offsets: offsets.into_boxed_slice(),
            ids: collisions.into_boxed_slice(),
        }
    }

    #[inline]
    fn candidates(&self, word: u64) -> &[u32] {
        let key = hash(word, self.mask, self.shift);
        let value = self.offsets[key];
        if value == u32::MAX {
            &[]
        } else if value & (1 << 31) == 0 {
            &self.offsets[key..key + 1]
        } else {
            let i = (value & 0x7fffffff) as usize;
            &self.ids[i + 1..i + 1 + self.ids[i] as usize]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Matcher;

    #[test]
    fn block_case_masks_reject_only_impossible_spellings() {
        let literals: &[&[u8]] = &[b"ab", b"cd", b"ef", b"!", b"12345678abcdefgh"];
        let mut table = super::Fdr::from_partition(literals, &[1, 3, 1]).unwrap();
        // AB has an uppercase first byte, cd lowercase, ef unconstrained.
        // Only the final eight bytes contribute to the long literal.
        table.restrict_case(literals, |id| match id {
            0 => (0, 1),
            1 => (1, 0),
            4 => (1 << 9, 1 << 8),
            _ => (0, 0),
        });
        for pad in 0..16 {
            for (id, bytes, valid) in [
                (0, b"Ab".as_slice(), true),
                (0, b"ab", false),
                (1, b"cD", true),
                (1, b"CD", false),
                (2, b"Ef", true),
                (2, b"ef", true),
                (3, b"!", true),
                (4, b"12345678Abcdefgh", true),
                (4, b"12345678abcdefgh", false),
                (4, b"12345678ABcdefgh", false),
            ] {
                let mut data = vec![b'#'; pad];
                data.extend_from_slice(bytes);
                assert_eq!(
                    table.scan(&data, &mut |i, end| i == id && end == data.len()),
                    valid,
                    "{pad} {bytes:?}"
                );
            }
        }
    }

    #[test]
    fn singleton_prefixes_use_the_actual_byte_at_every_alignment() {
        use super::Fdr;
        let literals: &[&[u8]] = &[b"!", b":", b"word", b"other"];
        for width in [1, 2, 7, 16] {
            let mut table = Fdr::from_partition(literals, &[2, 2]).unwrap();
            table.restrict_singletons(2, width, |b| b.is_ascii_uppercase());
            let run = usize::from(width.min(7));
            for pad in 0..16 {
                for bad in 0..=run {
                    let mut data = vec![b'-'; pad];
                    data.resize(pad + run, b'K');
                    if bad != run {
                        data[pad + bad] = b'k';
                    }
                    data.push(b'!');
                    let mut accepted = false;
                    table.scan(&data, &mut |id, end| {
                        accepted |= id == 0 && end == data.len();
                        false
                    });
                    assert_eq!(accepted, bad == run, "{data:?}");
                }
            }
        }
        // Legacy layouts can mix short and long triggers in one bucket.
        let mut mixed = Fdr::from_partition(literals, &[1, 3]).unwrap();
        mixed.restrict_singletons(2, 7, |_| false);
        assert!(mixed.scan(b"word", &mut |id, end| id == 2 && end == 4));
    }

    #[test]
    fn delayed_pairs_keep_mixed_widths_and_restore_folded_banks() {
        use super::{Engine, Fdr};
        let words: Vec<_> = (0..96)
            .map(|i| {
                if i % 2 == 0 {
                    format!("Token{i:03}=")
                } else {
                    format!("Name{i:03}=")
                }
            })
            .collect();
        let refs: Vec<_> = words.iter().map(String::as_bytes).collect();
        let case = Fdr::new(&refs, false);
        let folded = Fdr::new(&refs, true);
        let counts: Vec<_> = folded.partition().collect();
        let restored = Fdr::from_partition(&refs, &counts).unwrap();
        assert_eq!(counts, [96]);
        for (engine, insensitive) in [(&case, false), (&folded, true), (&restored, true)] {
            assert!(matches!(engine.engine, Engine::Pairs { .. }));
            assert!(engine.table.is_empty());
            for padding in 0..65 {
                let mut data = vec![b'-'; padding];
                data.extend_from_slice(b"en002=Token002=nAME041=Name095=token000");
                let mut hits = Vec::new();
                assert!(!engine.scan(&data, &mut |id, end| {
                    let word = refs[id];
                    if let Some(i) = end.checked_sub(word.len()) {
                        if data[i..end] == *word
                            || (insensitive && data[i..end].eq_ignore_ascii_case(word))
                        {
                            hits.push((id, end - padding));
                        }
                    }
                    false
                }));
                let mut expected = vec![(2, 15)];
                if insensitive {
                    expected.push((41, 23));
                }
                expected.push((95, 31));
                assert_eq!(hits, expected);
                let mut calls = 0;
                assert!(engine.scan(&data, &mut |_, _| {
                    calls += 1;
                    true
                }));
                assert_eq!(calls, 1);
            }
        }
    }

    #[test]
    fn padded_keys_preserve_overlaps_without_a_rolling_table() {
        let words: Vec<_> = (0..48).map(|i| format!("{i:016}")).collect();
        let refs: Vec<_> = words.iter().map(String::as_bytes).collect();
        let fdr = super::Fdr::new(&refs, false);
        assert!(fdr.table.is_empty());
        let matcher = Matcher::new(&refs);
        let data = b"00000000000000000007";
        let mut hits = Vec::new();
        assert!(!matcher.scan(data, |id, end| {
            hits.push((id, end));
            false
        }));
        assert_eq!(hits, [(0, 16), (0, 17), (0, 18), (0, 19), (7, 20)]);
    }

    #[test]
    fn class_runs_preserve_overlaps_and_unaligned_tails() {
        use super::{Engine, Fdr};
        for width in 16..=32 {
            // Sixteen independent nibble rows also exercise Truffle.
            // Exercise all three rolling strides after a dense run.
            let count = match width {
                24 => 1024,
                32 => 5000,
                _ => 512,
            };
            let mut words: Vec<Vec<u8>> = (0..count)
                .map(|id| (0..width).map(|i| (17 * ((id + i) % 16)) as u8).collect())
                .collect();
            words[0].fill(0xff);
            words[1].fill(0xff);
            words[2].fill(0xff);
            words[2][width - 9] = 0x11;
            let refs: Vec<_> = words.iter().map(Vec::as_slice).collect();
            assert!(matches!(
                Fdr::new(&refs, false).engine,
                Engine::ClassRuns { .. }
            ));
            let matcher = Matcher::new(&refs);
            for pad in 0..16 {
                let mut data = vec![0x0a; pad];
                data.extend(std::iter::repeat_n(0xff, width + 96));
                let mut actual = vec![];
                assert!(!matcher.scan(&data, |id, end| {
                    actual.push((end, id));
                    false
                }));
                actual.sort_unstable();
                let expected: Vec<_> = (pad + width..=data.len())
                    .flat_map(|end| [(end, 0), (end, 1)])
                    .collect();
                assert_eq!(actual, expected);
            }
            for end in 0..width {
                assert!(!matcher.scan(&words[0][..end], |_, _| true));
            }
            for bad in 0..width {
                let mut data = words[0].clone();
                data[bad] = 0x0a;
                assert!(!matcher.scan(&data, |_, _| true));
            }
        }
    }

    #[test]
    fn class_lane_bits_match_scalar_membership() {
        for set in [
            [true; 256],
            [false; 256],
            std::array::from_fn(|i| i % 17 == 0),
            std::array::from_fn(|i| (i as u8).is_ascii_hexdigit()),
        ] {
            let class = super::Shufti::new(&set);
            for start in 0..=255u8 {
                let lanes = std::array::from_fn(|i| start.wrapping_add((i * 11) as u8));
                let expected = lanes.iter().enumerate().fold(0u16, |mask, (i, &b)| {
                    mask | (u16::from(set[b as usize]) << i)
                });
                assert_eq!(class.mask16(&lanes), expected);
            }
        }
    }

    #[test]
    fn fixed_width_filters_verify_candidates_and_crossings() {
        for (width, count, shared) in [
            (8, 32, true),
            (19, 523, true),
            (16, 512, false),
            (17, 512, false),
            (22, 521, false),
            (48, 512, false),
            (80, 512, false),
        ] {
            let mut seed = 719u32;
            let mut next = || {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                b"a0F87\x00\xff\xb1"[(seed >> 29) as usize]
            };
            let mut words: Vec<Vec<u8>> = (0..count)
                .map(|_| {
                    let mut bytes: Vec<_> = (0..width).map(|_| next()).collect();
                    if shared {
                        bytes[..2].copy_from_slice(b"ke");
                    }
                    bytes
                })
                .collect();
            // Exercise duplicates and collisions of the full suffix word.
            words[0] = words[2].clone();
            if width > 8 {
                words[1] = words[0].clone();
                words[1][3] ^= 1;
            }
            let literals: Vec<_> = words.iter().map(Vec::as_slice).collect();
            let matcher = Matcher::new(&literals);
            let mut data: Vec<_> = (0..257).map(|_| next()).collect();
            for i in [0, 1, 3, 17, 31, count - 1] {
                data.extend_from_slice(literals[i]);
                data.push(b'!');
            }
            for offset in 0..16 {
                let input = &data[offset..];
                let mut expected = vec![];
                for (i, piece) in input.windows(width).enumerate() {
                    for (id, &literal) in literals.iter().enumerate() {
                        if piece == literal {
                            expected.push((i + width, id));
                        }
                    }
                }
                let mut found = vec![];
                assert!(!matcher.scan(input, |id, end| {
                    found.push((end, id));
                    false
                }));
                assert!(found.windows(2).all(|pair| pair[0].0 <= pair[1].0));
                found.sort_unstable();
                assert_eq!(found, expected);
                let mut calls = 0;
                assert!(matcher.scan(input, |_, end| {
                    assert_eq!(end, expected[0].0);
                    calls += 1;
                    true
                }));
                assert_eq!(calls, 1);
            }
        }
    }
}
