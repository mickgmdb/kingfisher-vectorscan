//! Block and streaming acceleration following Vectorscan's McClellan-16 transition
//! table (src/nfa/mcclellan_common_impl.h). Rows are built on demand
//! from LimEx successors. The cache belongs to scratch, so a database
//! remains immutable and a cold scan has the same results as a warm one.
//!
//! Copyright (c) 2015-2018, Intel Corporation. See LICENSE-VECTORSCAN
//! (BSD-3-Clause) for the redistribution conditions and disclaimer.

mod eager;
mod static16;
use super::{
    accel::Accel, assertions, bytes, Active, Limex, State, Step, ACCEPT, FINAL_LF, REPORT_BACK,
    UNICODE, UTF8_BOUNDARY,
};
use eager::Eager;
pub(super) use static16::McClellan16;
use std::{collections::HashMap, mem::size_of_val};

const UNKNOWN: u16 = u16::MAX;
// An ordinary row can cache transitions carrying its core report (bit 15)
// or an override lookup for secondary / multi-event reports (bit 14).
const ACCEPTING: u16 = 1 << 15;
const OVERRIDE: u16 = 1 << 14;
const ROW_MASK: u16 = OVERRIDE - 1;
const NO_CORE: u8 = 128;
const FLAT_MAX_CELLS: usize = 32_768;
const EOD_UNKNOWN: u32 = u32::MAX;
const EOD_NONE: u32 = u32::MAX - 1;
const EOD_UNCACHEABLE: u32 = u32::MAX - 2;
const _: () = assert!(ROW_LIMIT <= OVERRIDE as usize);
// The first row for each possible left context represents an empty NFA
// subset. Acceleration can resume at any of these rows without hashing.
const EMPTY_ROWS: usize = 7;

#[inline]
pub(super) fn context(byte: u8) -> u8 {
    match byte {
        b'\r' => 1,
        b'\n' => 2,
        _ if regex_syntax::is_word_byte(byte) => 3,
        0x80..=0xbf => 5,
        // A non-ASCII lead can satisfy both sides of a UCP prefilter.
        0xc0..=0xff => 6,
        _ => 4,
    }
}

// McClellan remap table. Every position and every supported assertion
// must treat two bytes identically before they can share a column.
#[derive(Clone, Debug)]
pub(super) struct Alphabet {
    eager: Option<std::sync::Arc<Eager>>,
    remap: Box<[u8; 256]>,
    width: usize,
}

impl Default for Alphabet {
    fn default() -> Self {
        Self {
            remap: Box::new([0; 256]),
            eager: None,
            width: 0,
        }
    }
}

impl Alphabet {
    pub(super) fn column(&self, byte: u8) -> u8 {
        self.remap[byte as usize]
    }

    pub(super) fn build(words: &[[u64; 256]]) -> Self {
        Self::partition(words.iter(), &[1; 256])
    }

    // Equal class codes within a packed LimEx word imply equal reach
    // masks. Repartition the checked tables on load, so the archive need
    // not contain (or be trusted to supply) a second alphabet map.
    pub(super) fn from_packed(maps: &[[u8; 256]]) -> Self {
        // Equal adjacent columns with the same context can reuse a
        // class without another full traversal of the map table.
        let mut differs = [0u8; 256];
        for map in maps {
            for i in 1..256 {
                differs[i] |= map[i] ^ map[i - 1];
            }
        }
        Self::partition(maps.iter(), &differs)
    }

    fn partition<'a, T: Copy + Into<u64> + Eq + 'a>(
        words: impl Clone + Iterator<Item = &'a [T; 256]>,
        differs: &[u8; 256],
    ) -> Self {
        let mut fingerprints = [0u64; 256];
        for word in words.clone() {
            for (hash, reach) in fingerprints.iter_mut().zip(word) {
                *hash = hash
                    .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                    .wrapping_add((*reach).into());
            }
        }
        let mut representatives = Vec::new();
        let mut table = Self::default();
        for byte in 0u8..=255 {
            let b = byte as usize;
            if b != 0 && differs[b] == 0 && context(byte) == context(byte - 1) {
                table.remap[b] = table.remap[b - 1];
                continue;
            }
            let col = representatives
                .iter()
                .position(|&other| {
                    let a = other as usize;
                    fingerprints[b] == fingerprints[a]
                        && context(byte) == context(other)
                        && words.clone().all(|w| w[a] == w[b])
                })
                .unwrap_or_else(|| {
                    representatives.push(byte);
                    representatives.len() - 1
                });
            table.remap[b] = col as u8;
        }
        table.width = representatives.len();
        table
    }
}

// At most 4 MiB of transition rows and 4 MiB of sparse NFA snapshots
// per scanner, plus state descriptors and the lookup index.
// Compressed alphabets fit more rows in the same space. Bound the
// number of descriptors independently when the alphabet is very small.
const ROW_LIMIT: usize = 16_384;
const TABLE_LIMIT: usize = 4 << 20;
const SPARSE_WORD_LIMIT: usize = 1 << 20;

// A wide transition carries up to eight bytes inline. Split stream
// transitions can retain further input in the unused dense row storage.
// A hit requires exact equality of input, byte count and starting state.
// In a seeded bank the final transition can deliver one report. In that
// case we stop the window at that byte so callback termination is exact.
const WIDE_COUNT: usize = 4096;
// The shared rows already cover most transitions for a seeded bank.
// Retaining more dynamic subsets than wide transitions only increases
// the per-worker cost of cycling through dissimilar inputs.
const SEEDED_COUNT: usize = 1024;
// Bounded caches keep the core hint, clock and rolling fingerprints
// when the mutable transition table is cleared. Split streams use the
// remaining rows as a bounded index of residual subsets. Keeping
// HINT_ROWS + SEEDED_COUNT/2 <= 1020 u32s keeps `rows` within a single 4 KiB page.
const HINT_ROWS: usize = 2 + 256;
const SEEDED_WORDS: usize = 12 * SEEDED_COUNT;

// Small selected and class banks keep private transition tables below 2.5 KiB.
// The sparse budget must fit at least one uncompressed subset.
const COMPACT_ROWS: usize = 64;
const COMPACT_WORDS: usize = 128;
const COMPACT_WIDE: usize = 8;
const _: () = assert!(COMPACT_ROWS <= 64);

#[derive(Clone, Copy, Debug)]
struct Wide {
    input: u64,
    from: u16,
    to: u16,
    span: u8,
    used: u8,
    event: u16,
}

/// Load `0..=8` bytes into a zero-padded native-endian `u64` without emitting
/// a libc `memcpy` call for dynamic short lengths.
#[inline(always)]
pub(super) fn load_short_word(bytes: &[u8]) -> u64 {
    let n = bytes.len();
    debug_assert!(n <= 8);
    if n == 8 {
        return u64::from_ne_bytes(bytes.try_into().unwrap());
    }
    #[cfg(target_endian = "little")]
    {
        if n == 0 {
            return 0;
        }
        let p = bytes.as_ptr();
        // SAFETY: `1 <= n < 8`, so all reads stay within `bytes[..n]`.
        unsafe {
            if n >= 4 {
                let lo = u64::from(p.cast::<u32>().read_unaligned());
                let hi = u64::from(p.add(n - 4).cast::<u32>().read_unaligned());
                lo | (hi << ((n - 4) * 8))
            } else if n >= 2 {
                let lo = u64::from(p.cast::<u16>().read_unaligned());
                let hi = u64::from(*p.add(n - 1));
                lo | (hi << ((n - 1) * 8))
            } else {
                u64::from(*p)
            }
        }
    }
    #[cfg(not(target_endian = "little"))]
    {
        let mut padded = [0u8; 8];
        padded[..n].copy_from_slice(bytes);
        u64::from_ne_bytes(padded)
    }
}

impl Wide {
    const EMPTY: Self = Self {
        input: 0,
        from: UNKNOWN,
        to: UNKNOWN,
        span: 0,
        used: 0,
        event: UNKNOWN,
    };

    #[inline(always)]
    fn new(bytes: &[u8], state: usize) -> Self {
        let input = load_short_word(bytes);
        Self {
            input,
            from: state as u16,
            span: bytes.len() as u8,
            used: bytes.len() as u8,
            ..Self::EMPTY
        }
    }

    #[inline]
    fn matches(self, other: Self) -> bool {
        self.input == other.input && self.span == other.span && self.from == other.from
    }
}

// Each cache owns one array of compressed words. Indices survive growth
// and avoid allocating a separate buffer at every cold transition.
#[derive(Clone, Copy, Debug)]
struct Subset {
    // A split stream caches only the residual words. Its shared DFA
    // row carries the left context. In an ordinary, unseeded table
    // this field instead names the report on tagged outgoing arcs.
    // It is not part of the ordinary subset key.
    core: u16,
    context: u8,
    live: u16,
    // Bits 0..=1: accepts (0 = None, 1 = Some(false), 2 = Some(true));
    // bit 2: row has accept overrides.
    flags: u8,
    offset: u32,
    len: u16,
}

impl Subset {
    // The position graph is limited to 500,000 positions (7,813 words).
    // Store a 13-bit word index, 6-bit shift and 13-bit reach mask.
    // A zero mask introduces a pair of uncompressed 32-bit halves.
    // Even the largest subset thus uses fewer than 2^16 u32s.
    fn encode(state: &Active, context: u8, words: &mut Vec<u32>) -> Self {
        Self::encode_words(state, context, words, false)
    }

    fn encode_words(state: &Active, context: u8, words: &mut Vec<u32>, local: bool) -> Self {
        assert!(state.bits.len() <= 1 << 13);
        let offset = words.len();
        let mut skip = 0;
        for (idx, &w) in state.live.iter().enumerate() {
            if skip != 0 {
                skip -= 1;
                continue;
            }
            let bits = state.bits[w];
            let shift = bits.trailing_zeros();
            let small = bits >> shift;
            let header = (w as u32) << 19;
            if small < 1 << 13 {
                words.push(header | (shift << 13) | small as u32);
            } else {
                // Banks of equal-width expressions often activate the
                // same positions every eight bits. An ordinary nonzero
                // shifted mask is odd. Reserve even masks for a run of
                // identical bytes in worker-local subsets only. Bits
                // 1..9 hold the byte, 9..13 the number of identical
                // following words. Shift stores the first lane in its
                // top three bits and the number of trimmed lanes in
                // its bottom three. Never combine out-of-order words.
                if local {
                    let first = shift & !7;
                    let trim = (first + bits.leading_zeros()) / 8;
                    let byte = (bits >> first) as u8;
                    let run = (u64::from(byte) * 0x0101_0101_0101_0101) >> (trim * 8);
                    if run << first == bits {
                        for (i, &pos) in state.live[idx + 1..].iter().take(15).enumerate() {
                            if pos != w + i + 1 || state.bits[pos] != bits {
                                break;
                            }
                            skip += 1;
                        }
                        words.push(
                            header | ((first | trim) << 13) | (u32::from(byte) << 1) | (skip << 9),
                        );
                        continue;
                    }
                }
                words.extend_from_slice(&[header, bits as u32, (bits >> 32) as u32]);
            }
        }
        Self {
            core: UNKNOWN,
            context,
            live: state.live.len() as u16,
            flags: 0,
            offset: offset as u32,
            len: (words.len() - offset) as u16,
        }
    }

    #[inline]
    fn data<'a>(&self, words: &'a [u32]) -> &'a [u32] {
        &words[self.offset as usize..self.offset as usize + self.len as usize]
    }

    #[inline]
    fn iter<'a>(&self, words: &'a [u32]) -> impl Iterator<Item = (usize, u64)> + 'a {
        Self::decode(self.data(words))
    }

    #[inline]
    fn decode(words: &[u32]) -> impl Iterator<Item = (usize, u64)> + '_ {
        let mut words = words.iter();
        let mut left = 0;
        let mut last = (0, 0);
        std::iter::from_fn(move || {
            if left != 0 {
                left -= 1;
                last.0 += 1;
                return Some(last);
            }
            let &header = words.next()?;
            let mask = header & 0x1fff;
            let shift = (header >> 13) & 63;
            let bits = if mask & 1 != 0 {
                u64::from(mask) << shift
            } else if mask == 0 {
                u64::from(*words.next().unwrap()) | (u64::from(*words.next().unwrap()) << 32)
            } else {
                let run = u64::from((mask >> 1) as u8) * 0x0101_0101_0101_0101;
                let bits = (run >> ((shift & 7) * 8)) << (shift & !7);
                left = mask >> 9;
                last = ((header >> 19) as usize, bits);
                bits
            };
            Some(((header >> 19) as usize, bits))
        })
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct Cache {
    // A block fragment can have no autonomous starts at all. Save only
    // full-window transitions and reserve rows for the reuse predictor.
    residual: bool,
    compact_block: bool,
    compact: bool,
    compact_can_grow: bool,
    compact_overflowed: bool,
    has_accepting: bool,
    eager: Option<std::sync::Arc<Eager>>,
    base: usize,
    rows: Vec<u32>,
    // A split stream has no worker-local transition rows. Width zero
    // marks dense as a parallel array of wide-window input suffixes.
    dense: Vec<u16>,
    width: usize,
    wide: Vec<Wide>,
    subsets: Vec<Subset>,
    index: Index,
    sparse: Vec<u32>,
    accept_overrides: HashMap<u32, u32, std::hash::BuildHasherDefault<MixHasher>>,
    overrides_small: Vec<(u32, u32)>,
    accept_events: Vec<u16>,
    flat: Vec<u16>,
    cores: Vec<u8>,
    eod_cache: Vec<u32>,
    flat_shift: u8,
    flat_disabled: bool,
    expanded_rows: u16,
}

impl State {
    // Apply the same space limit to unselected class blocks as to
    // selected ones. Cache initialization still checks the graph width
    // and excludes seeded and residual workers.
    pub(in crate::rust) fn prefer_compact_cache(&mut self) {
        self.cache.compact_block = true;
    }
}

// Fingerprint keys are already Fibonacci-mixed `u64` hashes. A single
// multiply suffices for SwissTable bucket and control-byte distribution
// without paying SipHash on every streaming state lookup.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct MixHasher(u64);

impl std::hash::Hasher for MixHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ u64::from(b);
        }
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.0 = u64::from(i).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = i.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

pub(super) type KeyMap = HashMap<u64, u16, std::hash::BuildHasherDefault<MixHasher>>;

// Compiling a shared DFA requires every full fingerprint. A worker
// may instead evict cold entries and recover a row from the NFA.
// Pack a short hash and a nonzero row ID together for that case.
#[derive(Clone, Debug)]
enum Index {
    Full(KeyMap),
    Local(Vec<u32>),
}

impl Default for Index {
    fn default() -> Self {
        Self::Full(KeyMap::default())
    }
}

impl Index {
    #[inline]
    fn hash(key: u64) -> u16 {
        (key.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 48) as u16
    }

    // Triangular offsets visit each bucket of a power-of-two table
    // once before repeating. Cap work on a miss even for pathological
    // fingerprints. Replacing an entry never invalidates its row.
    #[inline]
    fn probes(hash: u16, size: usize) -> impl Iterator<Item = usize> {
        (0..16).map(move |i| (usize::from(hash) + i * (i + 1) / 2) & (size - 1))
    }

    #[inline]
    fn find(&self, key: u64, matches: impl Fn(u16) -> bool) -> Option<u16> {
        match self {
            Self::Full(map) => map.get(&key).copied().filter(|&id| matches(id)),
            Self::Local(entries) => {
                let hash = Self::hash(key);
                for pos in Self::probes(hash, entries.len()) {
                    let entry = entries[pos];
                    if entry == 0 {
                        break;
                    }
                    if (entry >> 16) as u16 == hash && matches(entry as u16) {
                        return Some(entry as u16);
                    }
                }
                None
            }
        }
    }

    fn place(entries: &mut [u32], entry: u32) {
        let hash = (entry >> 16) as u16;
        let row = Self::probes(hash, entries.len())
            .find(|&i| entries[i] == 0)
            .unwrap_or_else(|| usize::from(hash) & (entries.len() - 1));
        entries[row] = entry;
    }

    fn insert(&mut self, key: u64, id: u16) {
        match self {
            Self::Full(map) => {
                map.insert(key, id);
            }
            Self::Local(entries) => {
                if (usize::from(id) - EMPTY_ROWS + 1) * 4 > entries.len() * 3 {
                    let new_len = entries.len() * 2;
                    for entry in std::mem::replace(entries, vec![0; new_len]) {
                        if entry != 0 {
                            Self::place(entries, entry);
                        }
                    }
                }
                Self::place(entries, (u32::from(Self::hash(key)) << 16) | u32::from(id));
            }
        }
    }
}

// The first edge of a row fits directly into one word. Allocate a full
// remapped alphabet only on the second outgoing transition. Rare states
// can otherwise dominate worker memory on large streaming databases.
const EXPANDED: u32 = 1 << 31;

// Estimate the allocation behind std's hash table. These indices only
// insert and clear, so the next power of two above usable capacity gives
// the bucket count. Each bucket has a control byte plus a mirrored group
// after the last bucket. No lookup depends on this storage estimate.
fn index_bytes(index: &KeyMap) -> usize {
    let capacity = index.capacity();
    if capacity == 0 {
        return 0;
    }
    let buckets = (capacity + 1).next_power_of_two();
    let group = if cfg!(all(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature = "sse2"
    )) {
        16
    } else {
        std::mem::size_of::<usize>()
    };
    buckets * (std::mem::size_of::<(u64, u16)>() + 1) + group
}

#[inline]
fn fingerprint(mut key: u64, w: usize, bits: u64) -> u64 {
    let word = bits.wrapping_add((w as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
    key ^= word
        .wrapping_mul(0xbf58_476d_1ce4_e5b9)
        .rotate_left(w as u32);
    key
}

impl Cache {
    fn bounded(&self) -> bool {
        self.residual || self.eager.is_some()
    }

    #[inline]
    fn slot(&self, key: Wide) -> usize {
        let hash = (key.input ^ u64::from(key.span).wrapping_mul(0xbf58_476d_1ce4_e5b9))
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            >> 52;
        let mask = self.wide.len() - 1;
        let mut slot = (hash as usize ^ key.from as usize) & mask;
        // Keep small unseeded tables compact even if the same input
        // collides at several states. Seeded caches probe farther to
        // avoid replaying expensive NFA transitions on a miss.
        let probes = if self.bounded() { 8 } else { 3 };
        for _ in 0..probes {
            let candidate = self.wide[slot];
            if candidate.from == UNKNOWN || candidate.matches(key) {
                break;
            }
            slot = (slot + 1) & mask;
        }
        slot
    }

    // Grow only after exhausting the probe sequence on a collision.
    // As with normal replacement, any entry lost during a rehash can be
    // recomputed from its complete subset.
    #[inline]
    fn learn(&mut self, slot: usize, key: Wide) {
        self.learn_span(slot, key, []);
    }

    #[inline]
    fn learn_span<const N: usize>(&mut self, mut slot: usize, key: Wide, extra: [u16; N]) {
        // Cap extended windows by their total input storage, 16 KiB.
        let limit = if self.compact {
            COMPACT_WIDE
        } else if N != 0 {
            SEEDED_COUNT * 16 / (8 + 2 * N)
        } else if self.bounded() {
            SEEDED_COUNT
        } else {
            WIDE_COUNT
        };
        if self.wide.len() < limit && self.wide[slot].from != UNKNOWN {
            let size = self.wide.len() * 2;
            let old = std::mem::replace(&mut self.wide, vec![Wide::EMPTY; size]);
            let old_bytes = if N != 0 {
                std::mem::replace(&mut self.dense, vec![0; size * N])
            } else {
                Vec::new()
            };
            for (i, entry) in old
                .into_iter()
                .enumerate()
                .filter(|(_, w)| w.from != UNKNOWN)
            {
                let dest = self.slot(entry);
                self.wide[dest] = entry;
                if N != 0 && entry.span > 8 {
                    self.dense[dest * N..][..N].copy_from_slice(&old_bytes[i * N..][..N]);
                }
            }
            slot = self.slot(key);
        }
        self.wide[slot] = key;
        if N != 0 && key.span > 8 {
            if self.dense.is_empty() {
                self.dense.resize(self.wide.len() * N, 0);
            }
            self.dense[slot * N..][..N].copy_from_slice(&extra);
        }
    }

    // A fixed state permutes all 256 columns. Matching the full source
    // byte therefore verifies both parts of the key, even after eviction.
    #[inline]
    fn compact_slot(state: usize, col: u8) -> usize {
        ((state * 37) ^ usize::from(col)) & 255
    }

    #[inline]
    fn next(&self, state: usize, col: u8) -> u16 {
        if !self.flat.is_empty() {
            return self.flat[(state << self.flat_shift) + col as usize];
        }
        if self.compact {
            let entry = self.dense[Self::compact_slot(state, col)];
            return if usize::from(entry >> 8) == state {
                let raw = entry & 255;
                ((raw & 1) << 15) | ((raw & 2) << 13) | (raw >> 2)
            } else {
                UNKNOWN
            };
        }
        if let Some(e) = &self.eager {
            return if state < self.base {
                let dest = e.dense[state * e.width + col as usize];
                if dest < eager::SPLIT {
                    dest
                } else {
                    UNKNOWN
                }
            } else {
                UNKNOWN
            };
        }
        let row = self.rows[state];
        if row & EXPANDED != 0 {
            self.dense[(row & !EXPANDED) as usize + col as usize]
        } else if row >> 16 == u32::from(col) {
            row as u16
        } else {
            UNKNOWN
        }
    }

    fn store(&mut self, state: usize, col: u8, to: u16) {
        if !self.flat.is_empty() {
            self.flat[(state << self.flat_shift) + col as usize] = to;
            return;
        }
        if self.compact {
            debug_assert!(state < COMPACT_ROWS && usize::from(to & ROW_MASK) < COMPACT_ROWS);
            let encoded =
                ((to & ROW_MASK) << 2) | ((to & OVERRIDE) >> 13) | ((to & ACCEPTING) >> 15);
            self.dense[Self::compact_slot(state, col)] = ((state as u16) << 8) | encoded;
            return;
        }
        let row = &mut self.rows[state];
        if *row == u32::from(UNKNOWN) {
            *row = (u32::from(col) << 16) | u32::from(to);
            return;
        }
        if *row & EXPANDED == 0 {
            let base = self.dense.len();
            if base + self.width > TABLE_LIMIT / 2 {
                return;
            }
            self.dense.resize(base + self.width, UNKNOWN);
            self.dense[base + (*row >> 16) as usize] = *row as u16;
            *row = EXPANDED | base as u32;
            self.expanded_rows = self.expanded_rows.saturating_add(1);
            if self.expanded_rows >= 4
                && self.subsets.len() <= 4 * usize::from(self.expanded_rows)
                && !self.flat_disabled
                && !self.residual
                && self.base == 0
                && self.width > 0
            {
                let stride = self.width.next_power_of_two();
                if self.subsets.len().saturating_mul(stride) <= FLAT_MAX_CELLS {
                    self.promote_flat(stride);
                    self.flat[(state << self.flat_shift) + col as usize] = to;
                    return;
                }
            }
        }
        self.dense[(*row & !EXPANDED) as usize + col as usize] = to;
    }

    fn promote_flat(&mut self, stride: usize) {
        let shift = stride.trailing_zeros() as u8;
        let rows = self.subsets.len();
        let mut flat = vec![UNKNOWN; rows << shift];
        for (id, &row) in self.rows.iter().enumerate() {
            let base = id << shift;
            if row & EXPANDED != 0 {
                let src = (row & !EXPANDED) as usize;
                flat[base..base + self.width].copy_from_slice(&self.dense[src..src + self.width]);
            } else if row != u32::from(UNKNOWN) {
                let c = (row >> 16) as usize;
                flat[base + c] = row as u16;
            }
        }
        self.cores = self
            .subsets
            .iter()
            .map(|s| if s.core < 128 { s.core as u8 } else { NO_CORE })
            .collect();
        self.flat = flat;
        self.flat_shift = shift;
        self.rows.clear();
        self.dense.clear();
    }

    fn demote_flat(&mut self) {
        let rows = self.subsets.len();
        let stride = 1usize << self.flat_shift;
        self.rows.clear();
        self.rows.reserve(rows);
        self.dense.clear();
        for id in 0..rows {
            let src = &self.flat[id * stride..id * stride + self.width];
            let mut single: Option<(usize, u16)> = None;
            let mut multi = false;
            for (c, &v) in src.iter().enumerate() {
                if v != UNKNOWN {
                    if single.is_some() {
                        multi = true;
                        break;
                    }
                    single = Some((c, v));
                }
            }
            if multi {
                let base = self.dense.len();
                if base + self.width <= TABLE_LIMIT / 2 {
                    self.dense.extend_from_slice(src);
                    self.rows.push(EXPANDED | base as u32);
                } else {
                    self.rows.push(u32::from(UNKNOWN));
                }
            } else if let Some((c, v)) = single {
                self.rows.push(((c as u32) << 16) | u32::from(v));
            } else {
                self.rows.push(u32::from(UNKNOWN));
            }
        }
        self.flat.clear();
        self.cores.clear();
        self.flat_disabled = true;
    }

    #[inline]
    fn get_override(&self, state: usize, col: u8) -> Option<u32> {
        let key = ((state as u32) << 8) | u32::from(col);
        if self.accept_overrides.is_empty() {
            for &(k, v) in &self.overrides_small {
                if k == key {
                    return Some(v);
                }
            }
            None
        } else {
            self.accept_overrides.get(&key).copied()
        }
    }

    fn set_override(&mut self, state: usize, col: u8, val: u32) {
        let key = ((state as u32) << 8) | u32::from(col);
        if self.accept_overrides.is_empty() {
            for (k, v) in &mut self.overrides_small {
                if *k == key {
                    *v = val;
                    return;
                }
            }
            if self.overrides_small.len() < 16 {
                self.overrides_small.push((key, val));
                return;
            }
            for (k, v) in self.overrides_small.drain(..) {
                self.accept_overrides.insert(k, v);
            }
        }
        self.accept_overrides.insert(key, val);
    }

    pub(super) fn seeded(large: bool) -> Self {
        let mut rows = Vec::with_capacity(HINT_ROWS + SEEDED_COUNT / 2);
        // Fault the backing 4 KiB page during worker creation so the
        // first streaming write does not pay an mmap + zero-page fault.
        rows.push(0);
        rows.clear();
        if !large {
            return Self {
                rows,
                ..Self::default()
            };
        }
        // Pre-allocate the initial speculative wide-cache tables for large
        // seeded workers so the first streaming write does not fault fresh
        // allocator slabs inside the hot loop.
        let mut wide = Vec::with_capacity(64);
        wide.push(Wide::EMPTY);
        wide.clear();
        let mut subsets = Vec::with_capacity(64);
        subsets.push(Subset {
            core: UNKNOWN,
            context: 0,
            live: 0,
            flags: 0,
            offset: 0,
            len: 0,
        });
        subsets.clear();
        let mut sparse = Vec::with_capacity(256);
        sparse.push(0);
        sparse.clear();
        let mut dense = Vec::with_capacity(64 * eager::EXTRA);
        dense.push(0);
        dense.clear();
        Self {
            rows,
            wide,
            subsets,
            sparse,
            dense,
            ..Self::default()
        }
    }

    pub(super) fn heap_bytes(&self) -> usize {
        let override_bytes = if self.accept_overrides.capacity() == 0 {
            0
        } else {
            (self.accept_overrides.capacity() + 1).next_power_of_two()
                * (std::mem::size_of::<(u32, u32)>() + 1)
        };
        bytes(&self.rows)
            + bytes(&self.dense)
            + bytes(&self.subsets)
            + bytes(&self.wide)
            + bytes(&self.sparse)
            + bytes(&self.flat)
            + bytes(&self.cores)
            + bytes(&self.eod_cache)
            + bytes(&self.overrides_small)
            + bytes(&self.accept_events)
            + override_bytes
            + match &self.index {
                Index::Full(map) => index_bytes(map),
                Index::Local(entries) => bytes(entries),
            }
    }

    // Only preserve small warm tables with accepting arcs. Searching
    // large caches on every block can cost more than a new selection.
    pub(super) fn has_accepting_rows(&self) -> bool {
        !self.bounded() && self.subsets.len() <= 128 && self.has_accepting
    }

    pub(super) fn invalidate(&mut self) {
        self.compact_overflowed = false;
        self.rows.clear();
        self.clear_transitions();
    }

    fn clear_transitions(&mut self) {
        self.rows.truncate(HINT_ROWS);
        if self.width != 0 && !self.bounded() {
            match &mut self.index {
                Index::Local(entries) => entries.fill(0),
                Index::Full(_) => self.index = Index::Local(vec![0; 8]),
            }
        } else {
            match &mut self.index {
                Index::Full(map) => map.clear(),
                Index::Local(_) => self.index = Index::default(),
            }
        }
        self.subsets.clear();
        self.dense.clear();
        self.wide.clear();
        self.sparse.clear();
        self.accept_overrides.clear();
        self.overrides_small.clear();
        self.accept_events.clear();
        self.flat.clear();
        self.cores.clear();
        self.eod_cache.clear();
        self.flat_disabled = false;
        self.expanded_rows = 0;
        self.has_accepting = false;
    }

    fn initialize(&mut self) {
        // Bounded workers use rows for reuse predictions, independent
        // of IDs in the mutable cache. Keep those hints when learning a
        // first transition or recycling the worker's temporary subsets.
        if self.bounded() {
            self.clear_transitions();
        } else {
            self.invalidate();
        }
        self.wide.resize(
            if self.compact {
                COMPACT_WIDE
            } else if self.bounded() {
                self.wide
                    .capacity()
                    .clamp(
                        64,
                        if self.eager.is_some() && self.width == 0 {
                            SEEDED_COUNT * 16 / eager::SPAN
                        } else {
                            SEEDED_COUNT
                        },
                    )
                    .next_power_of_two()
            } else {
                self.wide
                    .capacity()
                    .clamp(32, WIDE_COUNT)
                    .next_power_of_two()
            },
            Wide::EMPTY,
        );
        if let Some(e) = &self.eager {
            self.base = e.subsets.len();
            return;
        }
        self.base = 0;
        if self.compact {
            self.dense.resize(256, UNKNOWN);
        } else if !self.residual {
            self.rows.resize(EMPTY_ROWS, u32::from(UNKNOWN));
        }
        for context in 0..EMPTY_ROWS as u8 {
            self.subsets.push(Subset {
                core: UNKNOWN,
                context,
                live: 0,
                flags: 0,
                offset: 0,
                len: 0,
            });
        }
    }

    fn restore(&self, id: usize, active: &mut Active) {
        active.clear();
        let (subset, words) = if id < self.base {
            let e = self.eager.as_ref().unwrap();
            (&e.subsets[id], &e.sparse)
        } else {
            (&self.subsets[id - self.base], &self.sparse)
        };
        for (w, bits) in subset.iter(words) {
            active.insert(w, bits);
        }
    }

    // Only exception arcs and guarded roots can reach reports directly.
    // Compute this once per boundary state. An unguarded false result
    // rules out both the right-edge probe and a suppressed callback at
    // the start of the next write.
    fn may_report(&mut self, id: usize, nfa: &Limex) -> bool {
        if id < self.base {
            return self.eager.as_ref().unwrap().subsets[id].flags & 3 == 2;
        }
        let subset = &mut self.subsets[id - self.base];
        match subset.flags & 3 {
            1 => return false,
            2 => return true,
            _ => {}
        }
        let accept = |edge: &super::Edge| edge.dest & ACCEPT != 0;
        let yes = nfa.guarded.iter().any(accept)
            || subset.iter(&self.sparse).any(|(w, bits)| {
                let mut special = bits & nfa.words[w].exception;
                while special != 0 {
                    let pos = w * 64 + special.trailing_zeros() as usize;
                    if nfa.outgoing(pos).iter().any(accept) {
                        return true;
                    }
                    special &= special - 1;
                }
                false
            });
        subset.flags = (subset.flags & !3) | if yes { 2 } else { 1 };
        yes
    }

    fn intern(&mut self, state: &Active, byte: u8) -> (u16, bool) {
        // Left context is part of the key. In particular, an empty
        // subset after a newline differs from an empty subset at BOF.
        self.intern_with(state, context(byte), UNKNOWN)
    }

    fn intern_with(&mut self, state: &Active, context: u8, core: u16) -> (u16, bool) {
        let split = core != UNKNOWN;
        if state.live.is_empty() {
            return (if split { core } else { u16::from(context) }, false);
        }
        let mut key = if split {
            (u64::from(core) + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15)
        } else {
            context as u64
        };
        // Split residuals deliver simultaneous reports in live-word
        // order. An XOR alone gives every permutation the same key.
        for &w in &state.live {
            if split && state.live.len() > 1 {
                key = key.rotate_left(7);
            }
            key = fingerprint(key, w, state.bits[w]);
        }
        if let Some(e) = self.eager.as_ref().filter(|_| !split) {
            if let Some(&id) = e.index.get(&key) {
                let subset = &e.subsets[id as usize];
                if subset.context == context
                    && usize::from(subset.live) == state.live.len()
                    && subset.iter(&e.sparse).all(|(w, b)| state.bits[w] == b)
                {
                    return (id, false);
                }
            }
        }
        let mut slot = if split { self.split_slot(key) } else { 0 };
        // The tag only filters candidates. Verify the complete
        // subset, including the order of split residuals.
        let matches = |id: u16| {
            let subset = &self.subsets[id as usize - self.base];
            subset.context == context
                && (!split || subset.core == core)
                && usize::from(subset.live) == state.live.len()
                && subset
                    .iter(&self.sparse)
                    .enumerate()
                    .all(|(i, (w, b))| (!split || state.live[i] == w) && state.bits[w] == b)
        };
        let candidate = if split {
            let id = self.rows[slot] as u16;
            (id != 0 && matches(id)).then_some(id)
        } else {
            self.index.find(key, matches)
        };
        if let Some(id) = candidate {
            return (id, false);
        }
        // Reserve room for the uncompressed case before encoding once.
        let max_words = 3 * state.live.len();
        let compact_overflow = self.compact
            && (self.subsets.len() >= COMPACT_ROWS
                || self.sparse.len() + max_words > COMPACT_WORDS);
        let flushed = compact_overflow
            || (self.bounded()
                && (self.subsets.len() >= SEEDED_COUNT
                    || self.sparse.len() + max_words > SEEDED_WORDS))
            || self.base + self.subsets.len() >= ROW_LIMIT
            || size_of_val(self.dense.as_slice()) >= TABLE_LIMIT
            || self.sparse.len() + max_words > SPARSE_WORD_LIMIT;
        if flushed {
            let graduate = compact_overflow && self.compact_can_grow;
            if graduate {
                self.compact = false;
            }
            self.initialize();
            if graduate {
                self.compact_overflowed = true;
            }
        }
        // Grow large bounded snapshots in 4 KiB steps. Reserve enough
        // for the full uncompressed subset even for unusually wide graphs.
        if self.bounded()
            && self.sparse.len() + max_words > self.sparse.capacity()
            && self.sparse.capacity() >= 2 * SEEDED_COUNT
        {
            self.sparse.reserve_exact(
                SEEDED_WORDS
                    .min(self.sparse.capacity() + SEEDED_COUNT)
                    .saturating_sub(self.sparse.len())
                    .max(max_words),
            );
        }
        let id = (self.base + self.subsets.len()) as u16;
        if split {
            if flushed {
                slot = self.split_slot(key);
            }
            self.rows[slot] = (key as u32 & 0xffff_0000) | u32::from(id);
        } else {
            self.index.insert(key, id);
        }
        if self.base == 0 && !self.residual && !self.compact {
            if !self.flat.is_empty() {
                let next_rows = self.subsets.len() + 1;
                let next_cells = next_rows << self.flat_shift;
                if next_rows <= ROW_LIMIT && next_cells <= FLAT_MAX_CELLS {
                    self.flat.resize(next_cells, UNKNOWN);
                    self.cores.push(NO_CORE);
                } else {
                    self.demote_flat();
                    self.rows.push(u32::from(UNKNOWN));
                }
            } else {
                self.rows.push(u32::from(UNKNOWN));
            }
        }
        let local = matches!(self.index, Index::Local(_));
        self.subsets.push(Subset {
            core,
            // Shared DFA construction uses width zero and must keep
            // the canonical V3 encoding. Only pack private rows.
            ..Subset::encode_words(state, context, &mut self.sparse, local)
        });
        (id, flushed)
    }
}

impl Limex {
    // Return None when the ordinary right-edge assertion probe is needed.
    #[inline(never)]
    pub(super) fn determinized<const RESIDUAL: bool>(
        &self,
        state: &mut State,
        data: &[u8],
        eod: bool,
        single_eligible: u128,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> Option<bool> {
        let cache = &mut state.cache;
        let alphabet = self.alphabet.as_ref().expect("compiled block alphabet");
        // The seeded map already goes straight from an input byte to the
        // root DFA column. Learned rows use the full graph alphabet.
        let columns = alphabet
            .eager
            .as_ref()
            .map_or(alphabet.remap.as_ref(), |e| &e.remap);
        if cache.wide.is_empty() || cache.width == 0 {
            cache.residual = RESIDUAL;
            cache.width = alphabet.width;
            cache.eager = alphabet.eager.clone();
            cache.compact_can_grow = self.words.len() > COMPACT_WORDS / 3
                && self.reports < 128
                && state.selection.is_some();
            cache.compact = !RESIDUAL
                && !cache.compact_overflowed
                && cache.eager.is_none()
                && cache.compact_block
                && (self.words.len() <= COMPACT_WORDS / 3
                    || (self.reports < 128
                        && state
                            .selection
                            .as_ref()
                            .is_some_and(|s| s.fits_words(COMPACT_WORDS / 3))));
            cache.initialize();
        }
        debug_assert_eq!(cache.residual, RESIDUAL);
        let direct_emit = !RESIDUAL
            && eod
            && state.previous.is_none()
            && !self.som
            && self.looks & REPORT_BACK == 0
            && !self.direct_ties()
            && self.fuzzy_replay.is_empty()
            && !matches!(state.reports.prior, super::selection::Prior::ClassPair(..));
        let mut claimed = 0u128;
        let single_mask = if direct_emit { single_eligible } else { 0 };
        // For block fragments eod marks the last fragment for queue
        // ordering. The caller handles final LF and EOD assertions.
        // A final LF has different assertions from an internal LF and
        // therefore bypasses its ordinary transition table entry.
        let final_lf = !RESIDUAL
            && (self.looks & FINAL_LF != 0 || !self.multiline.is_empty())
            && data.last() == Some(&b'\n');
        let len = data.len() - usize::from(final_lf);
        // Rows are worker-local. A resumed or interleaved stream carries
        // its own full subset and the byte needed for the left context.
        let base = state.offset;
        let mut id = state
            .previous
            .map_or(0, |b| cache.intern(&state.current, b).0 as usize);
        let mut materialized = id;
        let mut i = 0;
        if RESIDUAL {
            state.next.clear();
        }
        let accel = self.acceleration(state.selection.as_ref());
        let mut accel_at = 1;
        while i < len {
            if RESIDUAL && id < EMPTY_ROWS {
                break;
            }
            if !RESIDUAL && id < EMPTY_ROWS && i >= accel_at && len - i >= super::accel::MIN_LEN {
                if let Some(accel) = accel {
                    let skipped = accel.skip(&data[..len], i, &mut accel_at);
                    if skipped > 0 {
                        i += skipped;
                        id = context(data[i - 1]) as usize;
                        continue;
                    }
                }
            }
            if !RESIDUAL && !cache.flat.is_empty() && (claimed != 0 || len - i < 256) {
                debug_assert!(
                    cache.flat.len() == cache.subsets.len() << cache.flat_shift
                        && cache.cores.len() == cache.subsets.len()
                );
                let shift = cache.flat_shift as usize;
                let flat_ptr = cache.flat.as_ptr();
                let cores_ptr = cache.cores.as_ptr();
                let col_ptr = columns.as_ptr();
                let data_ptr = data.as_ptr();
                let tight_end = if accel.is_some() && len - i >= 128 {
                    i + 128
                } else {
                    len
                };
                let claimed_words = [claimed as u64, (claimed >> 64) as u64, 0u64];
                let mut cur = id;
                let mut pos = i;
                let mut broke = UNKNOWN;
                unsafe {
                    while pos < tight_end {
                        let col = *col_ptr.add(*data_ptr.add(pos) as usize) as usize;
                        let edge = *flat_ptr.add((cur << shift) + col);
                        if edge < OVERRIDE {
                            cur = edge as usize;
                            pos += 1;
                            continue;
                        }
                        let core = *cores_ptr.add(cur) as usize;
                        let hit = (claimed_words[core >> 6] >> (core & 63)) & 1;
                        let mask = (ACCEPTING | OVERRIDE) ^ ((hit as u16) << 15);
                        if (edge & mask) == 0 {
                            cur = (edge & ROW_MASK) as usize;
                            pos += 1;
                            continue;
                        }
                        broke = edge;
                        break;
                    }
                }
                id = cur;
                i = pos;
                if i == tight_end {
                    continue;
                }
                if broke != UNKNOWN && (direct_emit || i != 0) {
                    if broke & OVERRIDE == 0 {
                        let event = cache.subsets[id].core as usize;
                        if direct_emit {
                            let bit = if event < 128 { 1u128 << event } else { 0 };
                            if claimed & bit == 0 {
                                claimed |= bit & single_mask;
                                if report(event, 0, base + i as u64) {
                                    return Some(true);
                                }
                            }
                        } else {
                            let offset = base + i as u64;
                            state.reports.queue(event, 0, offset, false);
                            if self.direct_ties() {
                                self.order_first(&mut state.reports, offset, 0);
                            }
                            if state.reports.emit(self, None, offset, report) {
                                return Some(true);
                            }
                        }
                        id = (broke & ROW_MASK) as usize;
                        i += 1;
                        continue;
                    } else if let Some(ov) = cache.get_override(id, columns[data[i] as usize]) {
                        let offset = base + i as u64;
                        if ov & (1u32 << 31) == 0 {
                            let event = ov as usize;
                            if direct_emit {
                                let bit = if event < 128 { 1u128 << event } else { 0 };
                                if claimed & bit == 0 {
                                    claimed |= bit & single_mask;
                                    if report(event, 0, offset) {
                                        return Some(true);
                                    }
                                }
                            } else {
                                state.reports.queue(event, 0, offset, false);
                                if self.direct_ties() {
                                    self.order_first(&mut state.reports, offset, 0);
                                }
                                if state.reports.emit(self, None, offset, report) {
                                    return Some(true);
                                }
                            }
                        } else {
                            let start = ((ov >> 8) & 0x007f_ffff) as usize;
                            let count = (ov & 0xff) as usize;
                            if direct_emit {
                                for k in start..start + count {
                                    let event = cache.accept_events[k] as usize;
                                    let bit = if event < 128 { 1u128 << event } else { 0 };
                                    if claimed & bit == 0 {
                                        claimed |= bit & single_mask;
                                        if report(event, 0, offset) {
                                            return Some(true);
                                        }
                                    }
                                }
                            } else {
                                for k in start..start + count {
                                    state.reports.queue(
                                        cache.accept_events[k] as usize,
                                        0,
                                        offset,
                                        false,
                                    );
                                }
                                if self.direct_ties() {
                                    self.order_first(&mut state.reports, offset, 0);
                                }
                                if state.reports.emit(self, None, offset, report) {
                                    return Some(true);
                                }
                            }
                        }
                        id = (broke & ROW_MASK) as usize;
                        i += 1;
                        continue;
                    }
                }
            }
            let begin = i;
            let mut record = None;
            let mut edge = UNKNOWN;
            if RESIDUAL || (len - i >= 8 && cache.flat.is_empty()) || cache.base != 0 {
                let end = (i + 8).min(len);
                let mut key = Wide::new(&data[i..end], id);
                let slot = cache.slot(key);
                let wide = cache.wide[slot];
                // At the first byte of a write, the previous probe may
                // have already delivered an unguarded endpoint. Run that
                // transition normally to apply the boundary replay rules.
                if wide.matches(key)
                    && (RESIDUAL || wide.event == UNKNOWN || direct_emit || i != 0 || wide.used > 1)
                {
                    i += wide.used as usize;
                    if wide.event != UNKNOWN {
                        let event = wide.event as usize;
                        let offset = base + i as u64 - 1;
                        if direct_emit {
                            let bit = if event < 128 { 1u128 << event } else { 0 };
                            if claimed & bit == 0 {
                                claimed |= bit & single_mask;
                                if report(event, 0, offset) {
                                    return Some(true);
                                }
                            }
                        } else {
                            state.reports.queue(event, 0, offset, false);
                            if RESIDUAL {
                                state.reports.prior.observe(wide.event as u32);
                            } else if self.direct_ties() {
                                self.order_first(&mut state.reports, offset, 0);
                            }
                            if state.reports.emit(self, None, offset, report) {
                                return Some(true);
                            }
                        }
                    } else if wide.span == 8
                        && wide.from == wide.to
                        && len - i >= 64
                        && data[i..i + 8] == wide.input.to_ne_bytes()
                    {
                        i += super::flood::span(&data[i..len], wide.input.to_ne_bytes());
                    }
                    id = wide.to as usize;
                    continue;
                }
                while !RESIDUAL && i < end {
                    edge = cache.next(id, columns[data[i] as usize]);
                    if edge >= OVERRIDE {
                        break;
                    }
                    id = edge as usize;
                    i += 1;
                }
                if i == end {
                    key.to = id as u16;
                    cache.learn(slot, key);
                    continue;
                }
                if RESIDUAL || cache.base != 0 {
                    record = Some((slot, key));
                }
            } else {
                edge = cache.next(id, columns[data[i] as usize]);
                if edge < OVERRIDE {
                    id = edge as usize;
                    i += 1;
                    continue;
                }
            }
            // Leave the first byte to the NFA if a preceding probe could
            // have claimed this report. Never learn a silent wide jump
            // across a tagged transition.
            if edge != UNKNOWN && (direct_emit || i != 0) {
                let offset = base + i as u64;
                if edge & OVERRIDE == 0 {
                    let event = cache.subsets[id].core as usize;
                    if direct_emit {
                        let bit = if event < 128 { 1u128 << event } else { 0 };
                        if claimed & bit == 0 {
                            claimed |= bit & single_mask;
                            if report(event, 0, offset) {
                                return Some(true);
                            }
                        }
                    } else {
                        state.reports.queue(event, 0, offset, false);
                        if self.direct_ties() {
                            self.order_first(&mut state.reports, offset, 0);
                        }
                        if state.reports.emit(self, None, offset, report) {
                            return Some(true);
                        }
                    }
                    id = (edge & ROW_MASK) as usize;
                    i += 1;
                    continue;
                } else if let Some(ov) = cache.get_override(id, columns[data[i] as usize]) {
                    if ov & (1u32 << 31) == 0 {
                        let event = ov as usize;
                        if direct_emit {
                            let bit = if event < 128 { 1u128 << event } else { 0 };
                            if claimed & bit == 0 {
                                claimed |= bit & single_mask;
                                if report(event, 0, offset) {
                                    return Some(true);
                                }
                            }
                        } else {
                            state.reports.queue(event, 0, offset, false);
                            if self.direct_ties() {
                                self.order_first(&mut state.reports, offset, 0);
                            }
                            if state.reports.emit(self, None, offset, report) {
                                return Some(true);
                            }
                        }
                    } else {
                        let start = ((ov >> 8) & 0x007f_ffff) as usize;
                        let count = (ov & 0xff) as usize;
                        if direct_emit {
                            for k in start..start + count {
                                let event = cache.accept_events[k] as usize;
                                let bit = if event < 128 { 1u128 << event } else { 0 };
                                if claimed & bit == 0 {
                                    claimed |= bit & single_mask;
                                    if report(event, 0, offset) {
                                        return Some(true);
                                    }
                                }
                            }
                        } else {
                            for k in start..start + count {
                                state.reports.queue(
                                    cache.accept_events[k] as usize,
                                    0,
                                    offset,
                                    false,
                                );
                            }
                            if self.direct_ties() {
                                self.order_first(&mut state.reports, offset, 0);
                            }
                            if state.reports.emit(self, None, offset, report) {
                                return Some(true);
                            }
                        }
                    }
                    id = (edge & ROW_MASK) as usize;
                    i += 1;
                    continue;
                }
            }
            if materialized != id {
                cache.restore(id, &mut state.current);
            }
            // A seeded DFA already contains the common rows. For rare
            // activations retain only the last subset of a wide window,
            // instead of interning every intermediate position vector.
            let first = i;
            let stop = if record.is_some() {
                (begin + 8).min(len)
            } else {
                i + 1
            };
            let mut event = UNKNOWN;
            let mut multi_events: Option<(usize, usize)> = None;
            let emitted = loop {
                let byte = data[i];
                let mut delayed = 0;
                if RESIDUAL {
                    let prev = i.checked_sub(1).map(|j| data[j]).or(state.previous);
                    delayed = self.advance_words::<true, true>(
                        &mut state.current,
                        &mut state.next,
                        &mut state.reports,
                        byte,
                        prev,
                        base + i as u64,
                    );
                } else {
                    let mask = if self.looks == 0 {
                        0
                    } else {
                        assertions(
                            i.checked_sub(1).map(|prev| data[prev]).or(state.previous),
                            Some(byte),
                            false,
                            false,
                            None,
                        )
                    };
                    self.advance(
                        &state.current,
                        Step {
                            selection: state.selection.as_ref(),
                            next: &mut state.next,
                            reports: &mut state.reports,
                            byte: Some(byte),
                            mask,
                            offset: base + i as u64,
                            final_lf_only: false,
                        },
                    );
                }
                let emitted = !state.reports.ready.is_empty();
                if emitted {
                    // Multiple, adjusted and large IDs use the ordinary
                    // position graph on every visit.
                    if let [key] = state.reports.ready[..] {
                        // A guarded report can also need the consuming
                        // positions at the destination. A cached event
                        // contains the report ID alone.
                        if key & 1 == 0 && !self.projects_guard(key >> 1) {
                            event = u16::try_from(key >> 1).unwrap_or(UNKNOWN);
                        }
                    } else if !RESIDUAL
                        && cache.eager.is_none()
                        && !self.som
                        && !self.direct_ties()
                        && !matches!(state.reports.prior, super::selection::Prior::ClassPair(..))
                        && state.reports.ready.len() <= 255
                        && state.reports.ready.iter().all(|&key| {
                            key & 1 == 0
                                && !self.projects_guard(key >> 1)
                                && u16::try_from(key >> 1).is_ok()
                        })
                    {
                        let start = cache.accept_events.len();
                        let count = state.reports.ready.len();
                        if start < 0x0080_0000 {
                            cache
                                .accept_events
                                .extend(state.reports.ready.iter().map(|&key| (key >> 1) as u16));
                            multi_events = Some((start, count));
                        }
                    }
                    if RESIDUAL {
                        self.order_accepts(&mut state.reports, eod, delayed);
                    } else if self.direct_ties() {
                        self.order_first(&mut state.reports, base + i as u64, delayed);
                    }
                    if direct_emit {
                        let offset = base + i as u64;
                        let mut stopped = false;
                        for key in state.reports.ready.drain(..) {
                            let ev = key >> 1;
                            let adjusted = key & 1;
                            let bit = if adjusted == 0 && ev < 128 {
                                1u128 << ev
                            } else {
                                0
                            };
                            if claimed & bit == 0 {
                                claimed |= bit & single_mask;
                                if report(ev, 0, offset - adjusted as u64) {
                                    stopped = true;
                                    break;
                                }
                            }
                        }
                        state.reports.ready.clear();
                        if stopped {
                            return Some(true);
                        }
                    } else if state
                        .reports
                        .emit(self, Some(&state.next), base + i as u64, report)
                    {
                        return Some(true);
                    }
                }
                std::mem::swap(&mut state.current, &mut state.next);
                i += 1;
                if emitted || i == stop {
                    break emitted;
                }
            };
            let byte = data[i - 1];
            let (next, flushed) = cache.intern(&state.current, byte);
            // A suppressed report at a chunk boundary does not imply
            // that the same transition is silent at an interior offset.
            if !flushed && (RESIDUAL || first != 0 || !cache.may_report(id, self)) {
                if let Some((slot, mut wide)) = record {
                    if !emitted || event != UNKNOWN {
                        wide.to = next;
                        wide.used = (i - begin) as u8;
                        wide.event = event;
                        cache.learn(slot, wide);
                    }
                } else if !emitted {
                    cache.store(id, columns[byte as usize], next);
                } else if !RESIDUAL && cache.eager.is_none() {
                    let col = columns[byte as usize];
                    if event != UNKNOWN {
                        let prior = &mut cache.subsets[id].core;
                        if *prior == UNKNOWN || *prior == event {
                            *prior = event;
                            if !cache.cores.is_empty() && event < 128 {
                                cache.cores[id] = event as u8;
                            }
                            cache.has_accepting = true;
                            cache.store(id, col, next | ACCEPTING);
                        } else {
                            cache.subsets[id].flags |= 4;
                            cache.has_accepting = true;
                            cache.set_override(id, col, u32::from(event));
                            cache.store(id, col, next | OVERRIDE);
                        }
                    } else if let Some((start, count)) = multi_events {
                        cache.subsets[id].flags |= 4;
                        cache.has_accepting = true;
                        let packed = (1u32 << 31) | ((start as u32) << 8) | (count as u32);
                        cache.set_override(id, col, packed);
                        cache.store(id, col, next | OVERRIDE);
                    }
                }
            }
            id = next as usize;
            materialized = id;
        }
        state.previous = len.checked_sub(1).map(|i| data[i]).or(state.previous);
        state.offset = base + len as u64;
        if RESIDUAL {
            if materialized != id {
                cache.restore(id, &mut state.current);
            }
            Some(false)
        } else if final_lf {
            if materialized != id {
                cache.restore(id, &mut state.current);
            }
            self.consume(state, b'\n', None, true, eod, report)
                .then_some(true)
        } else if !eod && !cache.may_report(id, self) {
            if materialized != id {
                cache.restore(id, &mut state.current);
            }
            Some(false)
        } else if direct_emit
            && cache.eager.is_none()
            && self.looks & (UNICODE | UTF8_BOUNDARY) == 0
            && !cache.may_report(id, self)
        {
            Some(false)
        } else if direct_emit
            && cache.eager.is_none()
            && self.looks & (UNICODE | UTF8_BOUNDARY) == 0
        {
            if cache.eod_cache.len() <= id {
                cache.eod_cache.resize(cache.subsets.len(), EOD_UNKNOWN);
            }
            let cached = cache.eod_cache[id];
            if cached == EOD_NONE {
                return Some(false);
            }
            let end_offset = state.offset;
            if cached == EOD_UNCACHEABLE {
                if materialized != id {
                    cache.restore(id, &mut state.current);
                }
                return None;
            }
            if cached == EOD_UNKNOWN {
                if materialized != id {
                    state.cache.restore(id, &mut state.current);
                }
                let mut collected = Vec::<(usize, u64)>::new();
                let mut cacheable = true;
                self.right_edge::<false>(state, true, false, false, &mut |ev, _from, to| {
                    if to != end_offset || u16::try_from(ev).is_err() {
                        cacheable = false;
                    }
                    collected.push((ev, to));
                    false
                });
                let cache = &mut state.cache;
                let entry = if collected.is_empty() {
                    EOD_NONE
                } else if cacheable && collected.len() == 1 {
                    collected[0].0 as u32
                } else if cacheable && collected.len() <= 255 {
                    let start = cache.accept_events.len();
                    if start < 0x007f_fffe {
                        cache
                            .accept_events
                            .extend(collected.iter().map(|&(ev, _)| ev as u16));
                        (1u32 << 31) | ((start as u32) << 8) | (collected.len() as u32)
                    } else {
                        EOD_UNCACHEABLE
                    }
                } else {
                    EOD_UNCACHEABLE
                };
                cache.eod_cache[id] = entry;
                for (ev, to) in collected {
                    let bit = if to == end_offset && ev < 128 {
                        1u128 << ev
                    } else {
                        0
                    };
                    if claimed & bit == 0 {
                        claimed |= bit & single_mask;
                        if report(ev, 0, to) {
                            return Some(true);
                        }
                    }
                }
                return Some(false);
            }
            if cached & (1u32 << 31) == 0 {
                let event = cached as usize;
                let bit = if event < 128 { 1u128 << event } else { 0 };
                if claimed & bit == 0 && report(event, 0, end_offset) {
                    return Some(true);
                }
            } else {
                let start = ((cached >> 8) & 0x007f_ffff) as usize;
                let count = (cached & 0xff) as usize;
                for k in start..start + count {
                    let event = cache.accept_events[k] as usize;
                    let bit = if event < 128 { 1u128 << event } else { 0 };
                    if claimed & bit == 0 {
                        claimed |= bit & single_mask;
                        if report(event, 0, end_offset) {
                            return Some(true);
                        }
                    }
                }
            }
            Some(false)
        } else {
            if materialized != id {
                cache.restore(id, &mut state.current);
            }
            None
        }
    }
}

// The McClellan-8 path uses an eager table with byte-sized state IDs.
// allocateFSN8 orders states so simple thresholds distinguish ordinary,
// accelerated and accepting states. Each row occupies 2^alpha_shift bytes.
#[derive(Clone, Debug)]
pub(in crate::rust) struct McClellan8 {
    plans: Box<[Accel]>,
    remap: Box<[u8; 256]>,
    alpha_shift: u32,
    rows: Box<[u8]>,
    reports: Box<[u16]>,
    pub(in crate::rust) start: u8,
    small_write: u8,
    accel_limit: usize,
    accept_limit: usize,
}

impl McClellan8 {
    pub(super) fn order_step(&mut self, id: u8, b: u8, delayed: bool, short: u8) -> u8 {
        let (next, accept) = self.imported_edge(usize::from(id), b);
        if delayed && accept {
            let mask = &mut self.reports[next - self.accept_limit];
            if *mask == 3 {
                // Every accepting row has at least one report, so zero
                // is available to mark the reordered two-report case.
                *mask = 0;
                self.small_write = short;
            }
        }
        next as u8
    }

    pub(super) fn compile(nfa: &Limex) -> Option<Self> {
        // LimEx models run up to 512 positions. Each column is identified
        // by the complete set of matching bits, including across word edges.
        let mut roots = [0u64; 8];
        roots[0] = nfa.first;
        for &(word, bits) in nfa.starts.iter().flatten() {
            roots[word] |= bits;
        }
        let mut columns = Vec::new();
        let mut remap = Box::new([0u8; 256]);
        for byte in 0..=255u8 {
            let mut reach = [0u64; 8];
            for (w, mask) in reach[..nfa.words.len()].iter_mut().enumerate() {
                *mask = nfa.reach(w, byte);
            }
            let column = columns.iter().position(|c| *c == reach).unwrap_or_else(|| {
                columns.push(reach);
                columns.len() - 1
            });
            remap[byte as usize] = column as u8;
        }
        let stride = columns.len().next_power_of_two();
        let mut ids = HashMap::from([([0u64; 8], 0u8)]);
        let mut subsets = vec![[0u64; 8]];
        let mut rows = Vec::new();
        let mut reports = Vec::new();
        let mut work = 256_000usize;
        while reports.len() < subsets.len() {
            // Bound both storage and visits to exceptional arcs. Fall back
            // to the original graph if a subset construction grows too large.
            if subsets.len() * stride > 8192 {
                return None;
            }
            let current = subsets[reports.len()];
            let mut next = roots;
            let mut accepts = 0u16;
            for (w, word) in nfa.words.iter().enumerate() {
                let live = current[w];
                let shift = live & word.shift;
                next[w] |= (shift << 1) | (live & word.stay);
                if shift >> 63 != 0 {
                    next[w + 1] |= 1;
                }
                let mut special = live & word.exception;
                while special != 0 {
                    let p = w * 64 + special.trailing_zeros() as usize;
                    special &= special - 1;
                    let edges = nfa.outgoing(p);
                    work = work.checked_sub(edges.len())?;
                    for edge in edges {
                        if edge.dest & ACCEPT != 0 {
                            accepts |= 1 << (edge.dest & !ACCEPT);
                        } else {
                            let pos = edge.dest as usize;
                            next[pos / 64] |= 1 << (pos % 64);
                        }
                    }
                }
            }
            reports.push(accepts);
            let start = rows.len();
            rows.resize(start + stride, 0);
            for (dest, reach) in rows[start..].iter_mut().zip(&columns) {
                let live = std::array::from_fn(|i| reach[i] & next[i]);
                *dest = if let Some(&id) = ids.get(&live) {
                    id
                } else {
                    let id = u8::try_from(subsets.len()).ok()?;
                    ids.insert(live, id);
                    subsets.push(live);
                    id
                };
            }
        }

        // An interior dot-star can have a small exit set even when the
        // initial state cannot be accelerated. A byte outside the exit
        // set returns to the very same silent state.
        let mut plans = Vec::new();
        let mut accelerated = [false; 256];
        if let Some(root) = &nfa.accel {
            plans.push(root.clone());
            accelerated[0] = true;
        }
        let mut stops = Vec::with_capacity(33);
        for state in 1..subsets.len() {
            if reports[state] != 0 || plans.len() >= 8 {
                continue;
            }
            stops.clear();
            for byte in 0..=255u8 {
                if rows[state * stride + remap[byte as usize] as usize] as usize != state {
                    stops.push(byte);
                    if stops.len() > 32 {
                        break;
                    }
                }
            }
            if stops.len() <= 32 {
                plans.push(Accel::single(&stops));
                accelerated[state] = true;
            }
        }
        let mut order: Vec<_> = (0..subsets.len()).collect();
        order.sort_unstable_by_key(|&id| (reports[id] != 0, accelerated[id], id));
        let mut new_id = [0; 256];
        for (i, &old) in order.iter().enumerate() {
            new_id[old] = i as u8;
        }
        let start = new_id[0];
        let accept_limit = reports.iter().filter(|&&r| r == 0).count();
        let table = order
            .iter()
            .flat_map(|&old| {
                rows[old * stride..][..stride]
                    .iter()
                    .map(|&dest| new_id[dest as usize])
            })
            .collect();
        Some(Self {
            remap,
            alpha_shift: stride.trailing_zeros(),
            start,
            small_write: 0,
            accept_limit,
            rows: table,
            accel_limit: accept_limit - plans.len(),
            plans: plans.into_boxed_slice(),
            reports: order[accept_limit..]
                .iter()
                .map(|&old| reports[old])
                .collect(),
        })
    }

    // Imported McSheng and McClellan8 tables already number accepting
    // states last. Keep the byte alphabet compressed. Skip native accel
    // pointers and use the ordinary Rust transition loop.
    pub(in crate::rust) fn standalone(
        remap: &[u8; 256],
        shift: u8,
        rows: &[u8],
        start: u8,
        accept: usize,
        at_end: bool,
    ) -> Option<Self> {
        if !(1..=8).contains(&shift) || start == 0 || usize::from(start) >= accept {
            return None;
        }
        let stride = 1usize << shift;
        let count = rows.len() / stride;
        let limit = accept;
        if count < limit
            || (!at_end && count == limit)
            || count > 256
            || rows.len() != count * stride
            || rows[..stride].iter().any(|&q| q != 0)
            || remap.iter().any(|&col| usize::from(col) >= stride)
            || rows.iter().any(|&dst| usize::from(dst) >= count)
        {
            return None;
        }
        // Standalone state numbers also identify positions in archived
        // streams. Keep their row order and use the start ID directly.
        let start_row = &rows[usize::from(start) * stride..];
        let plan = Accel::silent_start(|b| start_row[remap[b as usize] as usize] != start);
        Some(Self {
            plans: plan.into_iter().collect(),
            remap: Box::new(*remap),
            alpha_shift: shift.into(),
            rows: rows.into(),
            reports: vec![1; count - limit].into_boxed_slice(),
            start,
            small_write: 0,
            accel_limit: limit,
            accept_limit: limit,
        })
    }

    // Rebuild a standalone table with n silent, all-byte transitions.
    // Keep dead state zero fixed and shift each live state by n. Thus
    // a checkpoint inside the prefix needs no extra progress counter.
    pub(in crate::rust) fn prepend_any(self, n: usize) -> Option<Self> {
        if n == 0 {
            return Some(self);
        }
        let count = self.states().checked_add(n)?;
        if count > 256 {
            return None;
        }
        let stride = 1usize << self.alpha_shift;
        let mut rows = vec![0; count * stride];
        for q in 1..=n {
            let next = if q == n {
                n + usize::from(self.start)
            } else {
                q + 1
            };
            rows[q * stride..(q + 1) * stride].fill(next as u8);
        }
        for (dst, &old) in rows[(n + 1) * stride..]
            .iter_mut()
            .zip(&self.rows[stride..])
        {
            if old != 0 {
                *dst = old + n as u8;
            }
        }
        // The new start advances on every input byte, so drop the old
        // start probe. Report masks stay relative to the accept limit.
        Some(Self {
            plans: Box::default(),
            rows: rows.into_boxed_slice(),
            start: 1,
            accel_limit: self.accel_limit + n,
            accept_limit: self.accept_limit + n,
            ..self
        })
    }

    pub(in crate::rust) fn imported_edge(&self, q: usize, b: u8) -> (usize, bool) {
        let col = self.remap[b as usize] as usize;
        let dest = self.rows[(q << self.alpha_shift) + col] as usize;
        (dest, dest >= self.accept_limit)
    }

    pub(in crate::rust) fn standalone_size(&self) -> usize {
        2 + 256 + self.rows.len()
    }

    pub(in crate::rust) fn write_standalone(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&[self.alpha_shift as u8, self.accept_limit as u8]);
        out.extend_from_slice(self.remap.as_ref());
        out.extend_from_slice(&self.rows);
    }

    pub(in crate::rust) fn states(&self) -> usize {
        self.accept_limit + self.reports.len()
    }

    pub(in crate::rust) fn heap_bytes(&self) -> usize {
        size_of_val(&*self.rows)
            + size_of_val(&*self.remap)
            + size_of_val(&*self.plans)
            + size_of_val(&*self.reports)
    }

    pub(in crate::rust) fn execute<const STANDALONE: bool>(
        &self,
        id: &mut u8,
        data: &[u8],
        mut report: impl FnMut(u32, usize) -> bool,
    ) -> (usize, bool) {
        let mut i = 0;
        let mut accel_at = 0;
        while i < data.len() {
            let mut threshold = self.accept_limit;
            if i >= accel_at && data.len() - i >= super::accel::MIN_LEN {
                let state = *id as usize;
                let plan = if STANDALONE {
                    // Standalone imports require state zero to be a silent
                    // sink. No later byte can restart an anchored DFA.
                    if *id == 0 {
                        return (data.len(), false);
                    }
                    // Probe every eight transitions. Imported start IDs
                    // need not be adjacent to the accepting states.
                    if *id == self.start {
                        self.plans.first()
                    } else {
                        None
                    }
                } else {
                    threshold = self.accel_limit;
                    (state >= self.accel_limit && state < self.accept_limit)
                        .then(|| &self.plans[state - self.accel_limit])
                };
                if let Some(plan) = plan {
                    let skip = plan.skip(data, i, &mut accel_at);
                    if skip != 0 {
                        i += skip;
                        continue;
                    }
                    threshold = self.accept_limit;
                }
            }
            let first = i;
            let from = *id;
            let end = data.len().min(i + 8);
            while i < end {
                let row = (*id as usize) << self.alpha_shift;
                *id = self.rows[row + self.remap[data[i] as usize] as usize];
                i += 1;
                if *id as usize >= threshold {
                    break;
                }
            }
            if *id as usize >= self.accept_limit {
                let mut mask = self.reports[*id as usize - self.accept_limit];
                if !STANDALONE && mask == 0 {
                    let first = u32::from(data.len() >= usize::from(self.small_write));
                    if report(first, i) || report(first ^ 1, i) {
                        return (i, true);
                    }
                }
                while mask != 0 {
                    if report(mask.trailing_zeros(), i) {
                        return (i, true);
                    }
                    mask &= mask - 1;
                }
            } else if *id == from
                && i == first + 8
                && data.len() - i >= 64
                && data[first..i] == data[i..i + 8]
            {
                i += super::flood::span(&data[i..], data[first..i].try_into().unwrap());
            }
        }
        (i, false)
    }
}

#[cfg(test)]
mod lazy_tests {
    use super::*;
    use crate::rust::limex::origins::Origins;

    #[test]
    fn unselected_class_blocks_bound_cache_across_evictions() {
        use crate::rust::BlockDatabase;
        use crate::{Flag, Pattern, Scan};
        let rules = [r"[A-Z]", r"v\B", r"q{512}z"]
            .iter()
            .enumerate()
            .map(|(i, s)| Pattern::new(s.as_bytes().to_vec(), Flag::empty(), Some(i as u32)))
            .collect();
        let db = BlockDatabase::new(rules).unwrap();
        let stored = BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
        let mut input = vec![b'q'; 512];
        input.extend_from_slice(b"zvK");
        for db in [&db, &stored] {
            let mut worker = db.create_scanner().unwrap();
            for stop in [1, 2, 3, 4, 4] {
                let mut hits = Vec::new();
                let status = worker
                    .scan(&input, |id, _, to, _| {
                        hits.push((id, to));
                        if hits.len() == stop {
                            Scan::Terminate
                        } else {
                            Scan::Continue
                        }
                    })
                    .unwrap();
                let expected = [(2, 513), (0, 515), (1, 514)];
                assert_eq!(hits, expected[..stop.min(expected.len())]);
                assert_eq!(matches!(status, Scan::Terminate), stop <= expected.len());
                let cache = &worker.scratch.state.as_ref().unwrap().cache;
                assert!(cache.compact && cache.heap_bytes() <= 2560);
            }
        }
    }

    #[test]
    fn unselected_quiet_blocks_bound_cache_after_early_stops() {
        use crate::rust::BlockDatabase;
        use crate::{Flag, Pattern, Scan};
        let rules = [
            Pattern::new(br"[A-Z]".to_vec(), Flag::QUIET, Some(0)),
            Pattern::new(br"v\B".to_vec(), Flag::empty(), Some(1)),
            Pattern::new(br"q{512}z".to_vec(), Flag::empty(), Some(2)),
        ];
        let db = BlockDatabase::new(rules.to_vec()).unwrap();
        let restored = BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
        let mut input = vec![b'q'; 512];
        input.extend_from_slice(b"zvK");
        for db in [&db, &restored] {
            let mut worker = db.create_scanner().unwrap();
            for stop in [true, false, true, false] {
                let mut hits = Vec::new();
                let status = worker
                    .scan(&input, |id, _, to, _| {
                        hits.push((id, to));
                        if stop {
                            Scan::Terminate
                        } else {
                            Scan::Continue
                        }
                    })
                    .unwrap();
                assert_eq!(matches!(status, Scan::Terminate), stop);
                let expected = [(2, 513), (1, 514)];
                assert_eq!(hits, expected[..if stop { 1 } else { 2 }]);
                let cache = &worker.scratch.state.as_ref().unwrap().cache;
                assert!(cache.compact && cache.heap_bytes() <= 2560);
            }
        }
    }

    #[test]
    fn cached_ends_respect_previous_adjusted_matches() {
        let exprs = [r"(?m:x$)|\Aabx", r"\n", r"\xFF{512}z"];
        let hirs: Vec<_> = exprs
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
        let engine = Limex::compile_ext(&patterns, &[(0, 1), (0, 0), (0, 0)]).unwrap();
        assert_ne!(engine.looks & super::super::REPORT_BACK, 0);
        let mut cached = engine.start();
        let scan = |nfa: &Limex, state: &mut State, data: &[u8]| {
            state.reset();
            let mut events = Vec::new();
            nfa.scan(state, data, true, |id, from, to| {
                events.push((id, from, to));
                false
            });
            events
        };
        for data in [b"abx\nk", b"zzx\nk", b"abx\nk", b"zzx\nk"] {
            let expected = scan(&engine, &mut engine.start(), data);
            if data.starts_with(b"zz") {
                assert_eq!(expected, [(0, 0, 3), (1, 0, 4), (0, 0, 5)]);
            }
            assert_eq!(scan(&engine, &mut cached, data), expected);
        }
    }

    #[test]
    fn anchored_prefix_must_fit_byte_state_ids() {
        let mut rows = [0; 254 * 2];
        rows[10..12].copy_from_slice(&[5, 253]);
        let mut remap = [0; 256];
        remap[0] = 1;
        let table = McClellan8::standalone(&remap, 1, &rows, 5, 253, false).unwrap();
        assert_eq!(table.plans.len(), 1);
        assert!(table.clone().prepend_any(3).is_none());
        let dfa = table.prepend_any(2).unwrap();
        assert!(dfa.plans.is_empty());
        assert_eq!(dfa.states(), 256);
        assert_eq!(dfa.imported_edge(1, 0), (2, false));
        assert_eq!(dfa.imported_edge(2, 255), (7, false));
        assert_eq!(dfa.imported_edge(7, 255), (7, false));
        assert_eq!(dfa.imported_edge(7, 0), (255, true));
        assert_eq!(dfa.imported_edge(255, 0), (0, false));
        assert_eq!(dfa.imported_edge(0, 0), (0, false));
    }

    #[test]
    fn standalone_start_probes_use_input_bytes_and_preserve_state_ids() {
        // The start is deliberately not adjacent to the accepting state.
        // All stop bytes share one column, but each counts towards the cap.
        let mut rows = vec![0; 256 * 2];
        rows[10..12].copy_from_slice(&[5, 255]);
        rows[510..].copy_from_slice(&[5, 255]);
        for exits in [0, 1, 2, 32, 33, 256] {
            let remap = std::array::from_fn(|i| u8::from(i < exits));
            let table = McClellan8::standalone(&remap, 1, &rows, 5, 255, false).unwrap();
            assert_eq!(table.plans.len(), usize::from(exits <= 32));
            assert_eq!(table.start, 5);
            let mut raw = Vec::new();
            table.write_standalone(&mut raw);
            assert_eq!(&raw[258..], rows);
            let mut data = vec![255; 511];
            data.extend(0..=255);
            let mut hits = Vec::new();
            let mut q = table.start;
            table.execute::<true>(&mut q, &data, |_, to| {
                hits.push(to);
                false
            });
            let expected: Vec<_> = data
                .iter()
                .enumerate()
                .filter_map(|(i, &b)| (usize::from(b) < exits).then_some(i + 1))
                .collect();
            assert_eq!(hits, expected);
            assert_eq!(q, if exits == 256 { 255 } else { 5 });
        }
    }

    #[test]
    fn adjacent_packed_columns_match_full_alphabet_partition() {
        let mut maps = vec![[0u8; 256]; 73];
        maps[0] = std::array::from_fn(|i| (i / 64) as u8);
        maps[31] = std::array::from_fn(|i| (i % 3 == 0) as u8);
        maps[72][b'Y' as usize] = 255;
        for end in [0, 1, 31, 32, 72, 73] {
            let actual = Alphabet::from_packed(&maps[..end]);
            let plain: Vec<_> = maps[..end].iter().map(|row| row.map(u64::from)).collect();
            let expected = Alphabet::build(&plain);
            assert_eq!(actual.width, expected.width);
            assert_eq!(actual.remap, expected.remap);
        }
    }

    #[test]
    fn wide_worker_grows_on_collisions_and_reuses_capacity() {
        let mut cache = Cache::default();
        cache.initialize();
        assert_eq!(cache.wide.len(), 32);
        for index in 0..WIDE_COUNT {
            let mut key = Wide::new(b"abcdefgh", index);
            key.to = (index + 1) as u16;
            cache.learn(cache.slot(key), key);
            assert!(cache.wide[cache.slot(key)].matches(key));
            if index == 31 {
                assert_eq!(cache.wide.len(), 32);
            }
        }
        assert_eq!(cache.wide.len(), WIDE_COUNT);
        for index in 0..WIDE_COUNT {
            let key = Wide::new(b"abcdefgh", index);
            let hit = cache.wide[cache.slot(key)];
            assert!(hit.matches(key));
            assert_eq!(hit.to as usize, index + 1);
        }
        cache.invalidate();
        cache.initialize();
        assert_eq!(cache.wide.len(), WIDE_COUNT);
        assert!(cache.wide.iter().all(|entry| entry.from == UNKNOWN));
    }

    #[test]
    fn accepting_columns_leave_other_events_and_early_stops_intact() {
        // The next column after x can have a word boundary, a non-boundary,
        // two simultaneous accepts or a delayed final-LF report. A cached
        // event on one arc must not change any of the others.
        let exprs = [
            r"[a-v]",
            r"[A-Z]",
            r"[0-9]",
            r"x\b",
            r"x\B",
            r"x\s",
            r"X[0-9]",
            r"x(?P<__kfv_eod>\z)",
            r"\xFF{512}z",
        ];
        let hirs: Vec<_> = exprs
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
        let engine = Limex::compile(&patterns).unwrap();
        let mut plain = engine.clone();
        plain.alphabet = None;
        let mut cached = engine.start();
        let scan = |nfa: &Limex, state: &mut State, data: &[u8], stop: usize| {
            state.reset();
            let mut events = Vec::new();
            let stopped = nfa.scan(state, data, true, |id, from, to| {
                events.push((id, from, to));
                events.len() == stop
            });
            assert_eq!(stopped, events.len() == stop);
            events
        };
        for n in 1..=31 {
            let mut data = b"abC5x-xyx X1x\n".repeat(3);
            data.truncate(n);
            let expected = scan(&plain, &mut plain.start(), &data, usize::MAX);
            for _ in 0..3 {
                assert_eq!(scan(&engine, &mut cached, &data, usize::MAX), expected);
            }
            for stop in 1..=expected.len() {
                assert_eq!(scan(&engine, &mut cached, &data, stop), expected[..stop]);
            }
        }
        assert!(cached.cache.subsets.iter().any(|s| s.core != UNKNOWN));
    }

    #[test]
    fn block_windows_check_every_byte_and_survive_early_stop() {
        use crate::{BlockDatabase, Flag, Pattern, Scan};
        let mut rules: Vec<_> = (0..160)
            .map(|i| {
                let pattern = format!(r"\b(?:user{i:03}|name{i:03})=[0-9]{{3,15}}(?:!|x+|$)");
                Pattern::new(pattern.into_bytes(), Flag::empty(), Some(i))
            })
            .collect();
        rules.push(Pattern::new(
            br"\bname001=[0-9]+!".to_vec(),
            Flag::empty(),
            Some(200),
        ));
        // Include an unbounded prefix to exercise the full group
        // compiler even when every other pattern has a fixed prefix.
        rules.push(Pattern::new(
            br"[A-Z][a-z]+needle[0-9]{4}".to_vec(),
            Flag::empty(),
            Some(201),
        ));
        let db = BlockDatabase::new(rules).unwrap();
        let stored = BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
        let mut input = b"name001=123456789! user073=12345x ".repeat(24);
        input.extend_from_slice(b"user003=12345\n");
        let scan = |scanner: &mut crate::rust::BlockScanner<'_>, data: &[u8], limit: usize| {
            let mut events = vec![];
            let exit = scanner
                .scan(data, |id, from, to, flags| {
                    events.push((id, from, to, flags));
                    if limit == events.len() {
                        Scan::Terminate
                    } else {
                        Scan::Continue
                    }
                })
                .unwrap();
            assert_eq!(matches!(exit, Scan::Terminate), limit == events.len());
            events
        };
        let mut worker = stored.create_scanner().unwrap();
        let expected = scan(&mut db.create_scanner().unwrap(), &input, usize::MAX);
        assert!(expected.len() > 48);
        assert_eq!(expected.last().unwrap().2, input.len() as u64 - 1);
        for _ in 0..5 {
            assert_eq!(scan(&mut worker, &input, usize::MAX), expected);
        }
        let cache = &worker.scratch.state.as_ref().unwrap().cache;
        assert!(cache.residual && cache.wide.iter().any(|w| w.from != UNKNOWN));
        assert!(cache.dense.is_empty());
        for stop in 1..=expected.len() {
            assert_eq!(scan(&mut worker, &input, stop), expected[..stop]);
        }
        // Hold every byte sampled by the strategy predictor constant.
        // An interior change may kill or create a match, change the left
        // context, or make a once-cached window reach a different subset.
        for i in 24..100 {
            let saved = input[i];
            for b in *b"!_7\n" {
                input[i] = b;
                let cold = scan(&mut db.create_scanner().unwrap(), &input, usize::MAX);
                assert_eq!(scan(&mut worker, &input, usize::MAX), cold);
            }
            input[i] = saved;
        }
        assert_eq!(scan(&mut worker, &input, usize::MAX), expected);
    }

    #[test]
    fn packed_subsets_preserve_sparse_and_full_masks() {
        let mut active = Active {
            bits: vec![0; 8192],
            live: vec![],
            origins: Origins::new(0, false),
        };
        for (word, bits) in [
            (0, u64::MAX),
            (4, 1),
            (7, 0x1001 << 51),
            (3, 1 << 63),
            (114, 0x2001 << 34),
            (8191, 1 | (1 << 63)),
        ] {
            active.insert(word, bits);
        }
        let mut encoded = vec![];
        let packed = Subset::encode(&active, 2, &mut encoded);
        assert!(encoded.len() < 3 * active.live.len());
        assert!(packed
            .iter(&encoded)
            .eq(active.live.iter().map(|&w| (w, active.bits[w]))));
    }

    #[test]
    fn worker_runs_preserve_lane_ranges_and_live_order() {
        let mut state = Active {
            bits: vec![0; 8192],
            live: (0..35).chain([7812, 35, 38, 37, 8191]).collect(),
            origins: Origins::new(0, false),
        };
        let mut encoded = vec![u32::MAX];
        for byte in 1..=255u64 {
            for start in 0..8 {
                for end in start + 1..=8 {
                    let bits = (start..end).fold(0, |acc, i| acc | byte << (8 * i));
                    for &w in &state.live {
                        state.bits[w] = bits;
                    }
                    state.bits[37] = 0x8000_0000_0000_0001;
                    encoded.truncate(1);
                    let packed = Subset::encode_words(&state, 2, &mut encoded, true);
                    assert!(packed
                        .iter(&encoded)
                        .eq(state.live.iter().map(|&w| (w, state.bits[w]))));
                    if end - start >= 3 {
                        assert_eq!(packed.len, 10);
                    }
                }
            }
        }
        state.bits.fill(u64::MAX);
        encoded.clear();
        let canonical = Subset::encode(&state, 3, &mut encoded);
        assert_eq!(canonical.len as usize, 3 * state.live.len());
        assert!(encoded
            .as_chunks::<3>()
            .0
            .iter()
            .zip(&state.live)
            .all(|(t, &w)| *t == [(w as u32) << 19, u32::MAX, u32::MAX]));
    }

    #[test]
    fn compact_columns_evict_without_aliasing_accepting_transitions() {
        let mut cache = Cache {
            compact: true,
            width: 256,
            ..Cache::default()
        };
        cache.initialize();
        for from in 0..COMPACT_ROWS {
            let edge = |col: u8| {
                (usize::from(col) % COMPACT_ROWS) as u16
                    | if col & 128 != 0 { ACCEPTING } else { 0 }
            };
            for col in 0..=255 {
                cache.store(from, col, edge(col));
            }
            for col in 0..=255 {
                assert_eq!(cache.next(from, col), edge(col));
                assert_eq!(cache.next((from + 1) % COMPACT_ROWS, col), UNKNOWN);
            }
        }
        cache.initialize();
        assert_eq!(cache.next(COMPACT_ROWS - 1, 255), UNKNOWN);
        let mut active = Active {
            bits: vec![1],
            live: vec![0],
            origins: Origins::new(0, false),
        };
        for i in 1..=256 {
            active.bits[0] = i;
            let (id, flushed) = cache.intern(&active, b'a');
            assert_eq!(
                flushed,
                i > 1 && (i - 1) % (COMPACT_ROWS - EMPTY_ROWS) as u64 == 0
            );
            assert!(usize::from(id) < COMPACT_ROWS);
            if flushed {
                assert_eq!(cache.next(0, 0), UNKNOWN);
            }
            cache.store(0, 0, id | ACCEPTING);
            cache.restore(id as usize, &mut active);
            assert_eq!(active.bits, [i]);
        }
    }

    #[test]
    fn local_index_verifies_equal_tags_after_growth_and_replacement() {
        let mut index = Index::Local(vec![0; 8]);
        for id in EMPTY_ROWS as u16..100 {
            index.insert(12, id);
            assert_eq!(index.find(12, |x| x == id), Some(id));
            assert_eq!(index.find(12, |_| false), None);
        }
        let mut cache = Cache {
            width: 2,
            ..Cache::default()
        };
        cache.initialize();
        let mut state = Active {
            bits: vec![1],
            live: vec![0],
            origins: Origins::new(0, false),
        };
        let id = cache.intern(&state, b'x').0;
        state.bits[0] = 2;
        let hash = fingerprint(u64::from(context(b'x')), 0, 2);
        cache.index.insert(hash, id);
        let next = cache.intern(&state, b'x').0;
        assert_ne!(next, id);
        assert_eq!(cache.intern(&state, b'x').0, next);
        cache.restore(id as usize, &mut state);
        assert_eq!(state.bits, [1]);
        cache.initialize();
        assert_eq!(cache.index.find(hash, |_| true), None);
    }

    #[test]
    fn packed_subset_storage_resets_at_the_word_limit() {
        let mut cache = Cache::default();
        cache.initialize();
        let mut active = Active {
            bits: vec![u64::MAX; 8192],
            live: (0..8192).collect(),
            origins: Origins::new(0, false),
        };
        let rows = SPARSE_WORD_LIMIT / (3 * active.live.len());
        for i in 0..=rows {
            active.bits[0] = u64::MAX - i as u64;
            let (id, flushed) = cache.intern(&active, b'a');
            assert_eq!(flushed, i == rows);
            assert!(cache.sparse.len() <= SPARSE_WORD_LIMIT);
            if flushed {
                assert_eq!(id as usize, EMPTY_ROWS);
                assert_eq!(cache.subsets[id as usize].offset, 0);
            }
            let expected = active.bits.clone();
            cache.restore(id as usize, &mut active);
            assert_eq!(active.bits, expected);
            assert_eq!(cache.intern(&active, b'a'), (id, false));
        }
    }

    #[test]
    fn lazy_stream_rows_preserve_probes_replay_and_left_context() {
        let expressions = [
            r"a",
            r"ab|a\b",
            r"(?m:^a[bx]*$)",
            r"(?:ab|\xFF){1,4}x",
            r"a(?P<__kfv_eod>\z)",
            r"\b[ax]{2,7}\B",
            r"a[\x00-\xff]{0,19}b",
            r"\xFF{512}z",
        ];
        let hirs: Vec<_> = expressions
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
        assert!(engine.alphabet.is_some());
        let mut reference = engine.clone();
        reference.alphabet = None;
        let mut ordinary = reference.start();
        let mut seed = 719u32;
        let mut input = b"aaaaaaaaaaaaaaaa".repeat(3);
        for _ in 0..2048 {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            input.push(b"aabbxxx\n\r \xff\x80"[(seed >> 24) as usize % 12]);
        }
        input.extend_from_slice(b"\na\n");
        for seeded in [false, true] {
            if seeded {
                engine.build_roots(&[true; 8]);
                assert!(engine.alphabet.as_ref().unwrap().seeded());
            }
            let mut optimized = engine.start();
            for width in [16, 17, 1, 15, 64, 257, 511, 1024, input.len(), 64, 1, 16] {
                optimized.reset();
                ordinary.reset();
                for part in input.chunks(width).chain([&[][..]]) {
                    let scan = |nfa: &Limex, state: &mut State| {
                        nfa.begin_write(state);
                        if part.is_empty() {
                            nfa.begin_close(state);
                        }
                        let mut hits = vec![];
                        assert!(!nfa.scan(state, part, part.is_empty(), |id, from, to| {
                            hits.push((id, from, to));
                            false
                        }));
                        hits.sort_unstable();
                        hits
                    };
                    assert_eq!(
                        scan(&engine, &mut optimized),
                        scan(&reference, &mut ordinary),
                        "write size {width}, offset {}",
                        ordinary.offset
                    );
                    assert_eq!(optimized.current.bits, ordinary.current.bits);
                }
            }
            assert!(!optimized.cache.wide.is_empty());
            assert_eq!(
                optimized.cache.rows.is_empty() && optimized.cache.flat.is_empty(),
                seeded
            );
        }
    }
}
