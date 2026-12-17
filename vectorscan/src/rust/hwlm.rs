// Copyright (c) 2015-2020, Intel Corporation
// Copyright (c) 2020-2021, 2024, VectorCamp PC
// Copyright (c) 2021, Arm Limited
// SPDX-License-Identifier: BSD-3-Clause
// See LICENSE-VECTORSCAN for the full notice, conditions and disclaimer.

//! Literal scanning paths from Vectorscan 5.4.13. These correspond
//! to hwlm/noodle_build.cpp, hwlm/noodle_engine_simd.hpp, fdr/teddy.cpp,
//! fdr/teddy_compile.cpp and the FDR sources in the fdr submodule. Each
//! selects candidates in parallel and confirms against the input. Here
//! the confirmation uses the entire literal, so it can exceed eight bytes.

mod fdr;
pub(super) mod literal;
pub(super) mod noodle;
#[cfg(any(test, feature = "internal-tests"))]
pub mod table;

use std::mem::size_of_val;

#[derive(Clone, Debug)]
pub(super) struct Matcher {
    // Packed and ShortPairs own flat confirmation tables instead of separate literals.
    literals: Box<[Box<[u8]>]>,
    filter: Filter,
}

#[derive(Clone, Debug)]
enum Filter {
    Noodle {
        key: usize,
    },
    Shared {
        key: usize,
    },
    Pairs(Box<Pairs>),
    ShortPairs {
        pairs: Box<Pairs>,
        words: Box<[u64]>,
        width: usize,
    },
    Multiple(Triggers),
    Packed(Box<Packed>),
}

// Two loads, one vector and one word, cover a literal 16..=24 bytes
// long. Keeping the records contiguous saves an allocation and a pointer
// chase per literal, including on the first scan of a large database.
#[derive(Clone, Debug)]
struct Packed {
    matcher: Triggers,
    width: usize,
    words: Box<[[u8; 24]]>,
}

// A small unpacked Teddy table can use a two-byte key for each literal.
// Scan all pairs at one common distance from the end so hits stay ordered
// even if the literal lengths differ. Full confirmation covers collisions.
#[derive(Clone, Debug)]
struct Pairs {
    mask: super::shufti::DoubleShufti,
    candidates: [u8; 16],
    delay: usize,
}

impl Pairs {
    // Two overlapping halfword or word loads cover the entire literal.
    // All entries have the same width, so no length tag is needed.
    #[inline]
    fn pack(text: &[u8]) -> u64 {
        let n = text.len();
        if n <= 4 {
            let a = u16::from_ne_bytes(text[..2].try_into().unwrap());
            let b = u16::from_ne_bytes(text[n - 2..].try_into().unwrap());
            u64::from(a) | u64::from(b) << 16
        } else {
            let a = u32::from_ne_bytes(text[..4].try_into().unwrap());
            let b = u32::from_ne_bytes(text[n - 4..].try_into().unwrap());
            u64::from(a) | u64::from(b) << 32
        }
    }

    #[inline]
    fn scan(&self, data: &[u8], mut confirm: impl FnMut(usize, usize) -> bool) -> bool {
        let Some(limit) = data.len().checked_sub(self.delay) else {
            return false;
        };
        self.mask.scan_pairs(&data[..limit], |i| {
            let end = i + 2 + self.delay;
            let mut mask = self.candidates[usize::from(data[i] & 15)];
            while mask != 0 {
                let id = mask.trailing_zeros() as usize;
                if confirm(id, end) {
                    return true;
                }
                mask &= mask - 1;
            }
            false
        })
    }

    fn new(literals: &[&[u8]]) -> Option<Box<Self>> {
        if !(2..=8).contains(&literals.len()) {
            return None;
        }
        let max_delay = literals.iter().map(|s| s.len()).min()?.checked_sub(2)?;
        let pair = |s: &[u8], delay: usize| {
            let i = s.len() - delay - 2;
            [s[i], s[i + 1]]
        };
        // Prefer dissimilar key bytes and distinct confirmation buckets.
        let delay = (0..=max_delay.min(6)).max_by_key(|&delay| {
            let mut buckets = 0u16;
            let mut quality = 0u32;
            let mut separators = 0u32;
            for literal in literals {
                let [a, b] = pair(literal, delay);
                buckets |= 1 << (a & 15);
                quality += u32::from(a != b);
                // A punctuation byte in a token key can reject an entire
                // run of letters without full literal confirmation.
                separators += u32::from(a.is_ascii_punctuation() || b.is_ascii_punctuation());
            }
            (quality, buckets.count_ones(), separators, delay)
        })?;
        let mut candidates = [0; 16];
        let mut keys = [[0; 2]; 8];
        for (i, literal) in literals.iter().enumerate() {
            keys[i] = pair(literal, delay);
            candidates[usize::from(keys[i][0] & 15)] |= 1 << i;
        }
        Some(Box::new(Self {
            mask: super::shufti::DoubleShufti::new(&[], &keys[..literals.len()])?,
            candidates,
            delay,
        }))
    }
}

// Double Shufti for independent Rose triggers. A surviving low nibble
// identifies a single literal, so no candidate bit scan is required.
// Return the pair offset within the first literal. The caller checks
// the full literal and its following range together.
pub(super) fn independent_pairs(
    literals: &[&[u8]],
) -> Option<(super::shufti::DoubleShufti, [u8; 16], usize)> {
    let p = Pairs::new(literals)?;
    let mut ids = [0u8; 16];
    for (id, bits) in ids.iter_mut().zip(p.candidates) {
        if bits.count_ones() > 1 {
            return None;
        }
        if bits != 0 {
            *id = bits.trailing_zeros() as u8;
        }
    }
    Some((p.mask, ids, literals[0].len() - p.delay - 2))
}

/// The candidate stage of Teddy and FDR. Roles in a prefix bank can
/// reject a candidate using assertions and the next byte before doing
/// the full literal comparison on the original (possibly mixed-case) data.
#[derive(Clone, Debug)]
pub(super) struct Triggers(Buckets);

#[derive(Clone, Debug)]
enum Buckets {
    Teddy(Box<[Mask]>),
    Fdr(fdr::Fdr),
}

// Each *clear* bit represents a bucket that can match that nibble. We use
// unpacked Teddy, so each bucket contains exactly one literal.
#[derive(Clone, Debug)]
struct Mask {
    lo: [u8; 16],
    hi: [u8; 16],
}

// Both exact literals contain this pair at the same distance from
// the end. One Noodle scan keeps endpoints ordered even when the
// literal lengths differ. Verify both full spellings at each hit.
fn shared_pair(literals: &[&[u8]]) -> Option<usize> {
    let [a, b] = literals else {
        return None;
    };
    (0..=a.len().min(b.len()).checked_sub(2)?.min(6)).find_map(|delay| {
        let i = a.len() - delay - 2;
        let j = b.len() - delay - 2;
        (a[i] != a[i + 1] && a[i..i + 2] == b[j..j + 2]).then_some(i)
    })
}
impl Matcher {
    /// A suffix-free bank has at most one hit at each offset, so the
    /// candidate table need not sort its entries for same-end callbacks.
    pub(super) fn disjoint(words: Vec<Vec<u8>>) -> Option<Self> {
        let literals: Box<[_]> = words.into_iter().map(Vec::into_boxed_slice).collect();
        let keys: Vec<&[u8]> = literals.iter().map(Box::as_ref).collect();
        let engine = fdr::Fdr::disjoint(&keys)?;
        Some(Self {
            literals,
            filter: Filter::Multiple(Triggers(Buckets::Fdr(engine))),
        })
    }

    #[inline]
    pub(super) fn single(word: &[u8]) -> Self {
        Self {
            literals: Box::new([Box::from(word)]),
            filter: Filter::Noodle {
                key: noodle_key(word),
            },
        }
    }

    /// Disjoint Rose triggers have at most eight bytes and at most
    /// one match per end. Use FDR's small table on these short banks.
    pub(super) fn short_disjoint(literals: &[&[u8]]) -> Self {
        if literals.len() <= 8 {
            return Self::new(literals);
        }
        let fdr = fdr::Fdr::short_disjoint(literals);
        Self {
            literals: literals.iter().map(|&s| Box::from(s)).collect(),
            filter: Filter::Multiple(Triggers(Buckets::Fdr(fdr))),
        }
    }

    pub(super) fn new(literals: &[&[u8]]) -> Self {
        assert!(!literals.is_empty());
        assert!(literals.iter().all(|s| !s.is_empty()));
        let width = literals[0].len();
        if literals.len() > 8
            && (16..=24).contains(&width)
            && literals.iter().all(|s| s.len() == width)
        {
            let words = literals
                .iter()
                .map(|s| {
                    let mut word = [0; 24];
                    word[..16].copy_from_slice(&s[..16]);
                    word[16..].copy_from_slice(&s[width - 8..]);
                    word
                })
                .collect();
            return Self {
                literals: Box::new([]),
                filter: Filter::Packed(Box::new(Packed {
                    matcher: Triggers::new(literals, false),
                    width,
                    words,
                })),
            };
        }
        let filter = if let [s] = literals {
            return Self::single(s);
        } else if let Some(key) = shared_pair(literals) {
            Filter::Shared { key }
        } else if let Some(pairs) = Pairs::new(literals) {
            // Pairs requires at least two bytes per literal. A single word
            // per spelling replaces the pointer, length and byte allocation.
            if width <= 8 && literals.iter().all(|s| s.len() == width) {
                let words = literals.iter().map(|s| Pairs::pack(s)).collect();
                return Self {
                    literals: Box::new([]),
                    filter: Filter::ShortPairs {
                        pairs,
                        words,
                        width,
                    },
                };
            }
            Filter::Pairs(pairs)
        } else {
            Filter::Multiple(Triggers::new(literals, false))
        };
        Self {
            literals: literals.iter().map(|&s| Box::from(s)).collect(),
            filter,
        }
    }

    pub(super) fn len(&self) -> usize {
        match &self.filter {
            Filter::Packed(packed) => packed.words.len(),
            Filter::ShortPairs { words, .. } => words.len(),
            _ => self.literals.len(),
        }
    }

    pub(super) fn heap_bytes(&self) -> usize {
        size_of_val(&*self.literals)
            + self.literals.iter().map(|s| s.len()).sum::<usize>()
            + match &self.filter {
                Filter::Multiple(triggers) => triggers.heap_bytes(),
                Filter::Packed(p) => {
                    size_of_val(&**p) + p.matcher.heap_bytes() + size_of_val(&*p.words)
                }
                Filter::Pairs(pairs) => size_of_val(&**pairs),
                Filter::ShortPairs { pairs, words, .. } => {
                    size_of_val(&**pairs) + size_of_val(&**words)
                }
                Filter::Noodle { .. } | Filter::Shared { .. } => 0,
            }
    }

    /// Return true as soon as the caller terminates. Ends are exclusive.
    #[inline]
    pub(super) fn scan(&self, data: &[u8], mut on_match: impl FnMut(usize, usize) -> bool) -> bool {
        self.scan_dyn(data, &mut on_match)
    }

    fn scan_dyn(&self, data: &[u8], on_match: &mut dyn FnMut(usize, usize) -> bool) -> bool {
        match &self.filter {
            Filter::Noodle { key } => {
                let literal = &self.literals[0];
                let mut report = |id, end| on_match(id, end);
                if literal.len() == 1 {
                    noodle::<false, false>(data, literal, *key, &[], &mut report)
                } else {
                    noodle::<true, false>(data, literal, *key, &[], &mut report)
                }
            }
            Filter::Shared { key } => {
                let a = &self.literals[0];
                let b = &self.literals[1];
                let delay = a.len() - key - 2;
                let Some(limit) = data.len().checked_sub(delay) else {
                    return false;
                };
                noodle::<true, false>(&data[..limit], &a[*key..*key + 2], 0, &[], &mut |_, end| {
                    let end = end + delay;
                    (data[..end].ends_with(a) && on_match(0, end))
                        || (data[..end].ends_with(b) && on_match(1, end))
                })
            }
            Filter::Pairs(pairs) => pairs.scan(data, |id, end| {
                data[..end].ends_with(&self.literals[id]) && on_match(id, end)
            }),
            Filter::ShortPairs {
                pairs,
                words,
                width,
            } => pairs.scan(data, |id, end| {
                end >= *width
                    && Pairs::pack(&data[end - width..end]) == words[id]
                    && on_match(id, end)
            }),
            Filter::Packed(p) => p.matcher.candidates(data, |id, end| {
                if end < p.width {
                    return false;
                }
                let word = &p.words[id];
                let start = end - p.width;
                data[end - 8..end] == word[16..]
                    && data[start..start + 16] == word[..16]
                    && on_match(id, end)
            }),
            Filter::Multiple(triggers) => triggers.candidates(data, |id, end| {
                data[..end].ends_with(&self.literals[id]) && on_match(id, end)
            }),
        }
    }
}

impl Triggers {
    pub(super) fn restrict_case(
        &mut self,
        literals: &[&[u8]],
        masks: impl Fn(usize) -> (u16, u16),
    ) {
        if let Buckets::Fdr(fdr) = &mut self.0 {
            fdr.restrict_case(literals, masks);
        }
    }

    pub(super) fn restrict_singletons(
        &mut self,
        count: usize,
        width: u8,
        allowed: impl Fn(u8) -> bool,
    ) {
        if let Buckets::Fdr(fdr) = &mut self.0 {
            fdr.restrict_singletons(count, width, allowed);
        }
    }

    pub(super) fn partition_size(&self) -> usize {
        match &self.0 {
            Buckets::Teddy(_) => 0,
            Buckets::Fdr(fdr) => 1 + 4 * fdr.partition().len(),
        }
    }

    // Only case-folded block group triggers participate in this layout.
    pub(super) fn write_partition(&self, out: &mut Vec<u8>) {
        if let Buckets::Fdr(fdr) = &self.0 {
            let partition = fdr.partition();
            out.push(partition.len() as u8);
            for size in partition {
                out.extend_from_slice(&size.to_le_bytes());
            }
        }
    }

    pub(super) fn from_partition(
        literals: &[&[u8]],
        r: &mut super::checkpoint::Reader<'_>,
    ) -> Option<Self> {
        if literals.len() <= 8 {
            return Some(Self::new(literals, true));
        }
        let mut partition = [0; 8];
        let counts = partition.get_mut(..r.u8()? as usize)?;
        for count in counts.iter_mut() {
            *count = r.u32()?;
        }
        Some(Self(Buckets::Fdr(fdr::Fdr::from_partition(
            literals, counts,
        )?)))
    }

    pub(super) fn new(literals: &[&[u8]], caseless: bool) -> Self {
        debug_assert!(!literals.is_empty() && literals.iter().all(|s| !s.is_empty()));
        Self(if literals.len() <= 8 {
            Buckets::Teddy(teddy_masks(literals, caseless))
        } else {
            Buckets::Fdr(fdr::Fdr::new(literals, caseless))
        })
    }

    pub(super) fn heap_bytes(&self) -> usize {
        match &self.0 {
            Buckets::Teddy(masks) => size_of_val(&**masks),
            Buckets::Fdr(fdr) => fdr.heap_bytes(),
        }
    }

    /// Each tentative end is exclusive. The caller must confirm both
    /// the length and contents before reporting a match.
    pub(super) fn candidates(
        &self,
        data: &[u8],
        mut on_candidate: impl FnMut(usize, usize) -> bool,
    ) -> bool {
        match &self.0 {
            Buckets::Fdr(fdr) => fdr.scan(data, &mut on_candidate),
            Buckets::Teddy(masks) => {
                #[cfg(any(
                    target_arch = "x86_64",
                    all(target_arch = "x86", target_feature = "sse2"),
                    all(
                        target_arch = "aarch64",
                        target_feature = "neon",
                        target_endian = "little"
                    )
                ))]
                if simd::has_shuffle() {
                    // SAFETY: has_shuffle checks SSSE3 on x86 and NEON is
                    // enabled at compile time for the AArch64 implementation.
                    unsafe {
                        return match masks.len() {
                            1 => self.teddy::<1>(masks, data, &mut on_candidate),
                            2 => self.teddy::<2>(masks, data, &mut on_candidate),
                            3 => self.teddy::<3>(masks, data, &mut on_candidate),
                            4 => self.teddy::<4>(masks, data, &mut on_candidate),
                            _ => unreachable!(),
                        };
                    }
                }
                self.scalar_teddy(&masks[0], data, 0, &mut on_candidate)
            }
        }
    }

    #[cfg(any(
        target_arch = "x86_64",
        all(target_arch = "x86", target_feature = "sse2"),
        all(
            target_arch = "aarch64",
            target_feature = "neon",
            target_endian = "little"
        )
    ))]
    #[cfg_attr(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature(enable = "ssse3")
    )]
    unsafe fn teddy<const N: usize>(
        &self,
        masks: &[Mask],
        data: &[u8],
        on_candidate: &mut impl FnMut(usize, usize) -> bool,
    ) -> bool {
        let masks: &[Mask; N] = masks.try_into().unwrap();
        #[cfg(any(
            target_arch = "x86_64",
            all(target_arch = "x86", target_feature = "sse2")
        ))]
        let start = if data.len() >= 32 && std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 is available. Complete 32-byte chunks are
            // consumed here and any final 16-byte block is handled below.
            if unsafe { simd::teddy_avx2(masks, data, on_candidate) } {
                return true;
            }
            data.len() / 32 * 32
        } else {
            0
        };
        #[cfg(target_arch = "aarch64")]
        let start = 0;
        let tail = data.len() / 16 * 16;
        for base in (start..tail).step_by(16) {
            let block = &data[base..base + 16];
            // SAFETY: caller checked SIMD capabilities. Each step gives
            // the filter a full vector, even on unaligned input.
            let mut hits = unsafe { simd::buckets(masks, block.try_into().unwrap()) };
            // conf_chunk: the low bits represent earlier ends. Shifting in
            // zero rejection bits can admit extra candidates at a block
            // boundary. The caller's confirmation covers the previous block.
            while hits != 0 {
                let bit = hits.trailing_zeros() as usize;
                let id = bit % 8;
                let end = base + bit / 8 + 1;
                if on_candidate(id, end) {
                    return true;
                }
                hits &= hits - 1;
            }
        }
        self.scalar_teddy(&masks[0], data, tail, on_candidate)
    }

    fn scalar_teddy(
        &self,
        mask: &Mask,
        data: &[u8],
        start: usize,
        on_candidate: &mut impl FnMut(usize, usize) -> bool,
    ) -> bool {
        for (i, &byte) in data[start..].iter().enumerate() {
            let end = start + i + 1;
            let mut hits = !(mask.lo[usize::from(byte & 15)] | mask.hi[usize::from(byte >> 4)]);
            while hits != 0 {
                let id = hits.trailing_zeros() as usize;
                if on_candidate(id, end) {
                    return true;
                }
                hits &= hits - 1;
            }
        }
        false
    }
}

// chooseTeddyEngine favors three masks for lightly loaded buckets. When
// the longest run of identical trailing bytes is three, a fourth mask
// distinguishes that suffix from an input full of the repeated byte.
fn teddy_masks(literals: &[&[u8]], caseless: bool) -> Box<[Mask]> {
    let max_len = literals.iter().map(|s| s.len()).max().unwrap();
    let max_run = literals
        .iter()
        .map(|s| s.iter().rev().take_while(|&&b| b == s[s.len() - 1]).count())
        .max()
        .unwrap();
    let width = max_len.min(if max_run == 3 { 4 } else { 3 });
    let mut masks = vec![
        Mask {
            lo: [0xff; 16],
            hi: [0xff; 16]
        };
        width
    ];
    // fillNibbleMasks indexes bytes backwards from the end of each literal.
    for (id, s) in literals.iter().enumerate() {
        let keep = !(1 << id);
        for (offset, mask) in masks.iter_mut().enumerate() {
            if offset < s.len() {
                let b = s[s.len() - 1 - offset];
                mask.lo[usize::from(b & 15)] &= keep;
                mask.hi[usize::from(b >> 4)] &= keep;
                if caseless && b.is_ascii_alphabetic() {
                    mask.hi[usize::from((b ^ 0x20) >> 4)] &= keep;
                }
            } else {
                for m in mask.lo.iter_mut().chain(&mut mask.hi) {
                    *m &= keep;
                }
            }
        }
    }
    masks.into_boxed_slice()
}

// findNoodFragOffset prefers the first pair of different canonical bytes.
pub(super) fn noodle_key(s: &[u8]) -> usize {
    s.windows(2)
        .position(|p| p[0] != p[1])
        .unwrap_or_else(|| s.len().saturating_sub(2))
}

#[inline(always)]
fn eq_long(a: &[u8], b: &[u8]) -> bool {
    debug_assert_eq!(a.len(), b.len());
    let len = a.len();
    debug_assert!(len >= 8);
    let ap = a.as_ptr();
    let bp = b.as_ptr();
    let mut i = 0;
    // SAFETY: `a.len() == b.len() == len >= 8`, so every `i + 8 <= len` and `len - 8` is in bounds.
    unsafe {
        while i + 8 <= len {
            if ap.add(i).cast::<u64>().read_unaligned() != bp.add(i).cast::<u64>().read_unaligned()
            {
                return false;
            }
            i += 8;
        }
        if i < len {
            let tail = len - 8;
            return ap.add(tail).cast::<u64>().read_unaligned()
                == bp.add(tail).cast::<u64>().read_unaligned();
        }
    }
    true
}

pub(super) fn noodle<const PAIR: bool, const MASKED: bool>(
    data: &[u8],
    literal: &[u8],
    key: usize,
    masks: &[u8],
    on_match: &mut impl FnMut(usize, usize) -> bool,
) -> bool {
    if data.len() < literal.len() {
        return false;
    }
    let count = data.len() - literal.len() + 1;
    let second = key + usize::from(PAIR);
    let pair = [literal[key], literal[second]];
    let mask = if MASKED {
        [masks[key], masks[second]]
    } else {
        [0xff; 2]
    };
    // A frequent key (e.g. a shared prefix) can leave many candidate
    // lanes. Reject an unmatched far byte in parallel before confirming
    // the full spelling. Unrelated data pays only for the original key.
    let probe = if second + 1 < literal.len() {
        literal.len() - 1
    } else {
        0
    };
    let test = literal[probe];
    let test_mask = if MASKED { masks[probe] } else { 0xff };
    // Two overlapping four-byte loads cover short candidates without
    // reading outside the slice, even at the end of a stream chunk.
    let pack = |bytes: &[u8]| {
        let head = u32::from_le_bytes(bytes[..4].try_into().unwrap());
        let tail = u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap());
        u64::from(head) | (u64::from(tail) << 32)
    };
    let packed = (4..=8).contains(&literal.len());
    let expected = if packed { pack(literal) } else { 0 };
    let check_mask = if packed && MASKED {
        pack(&masks[..literal.len()])
    } else {
        u64::MAX
    };
    let confirm = |candidate: &[u8]| {
        if packed {
            pack(candidate) & check_mask == expected
        } else if MASKED {
            candidate
                .iter()
                .zip(masks)
                .map(|(x, m)| x & m)
                .eq(literal.iter().copied())
        } else if literal.len() >= 8 {
            eq_long(candidate, literal)
        } else {
            candidate == literal
        }
    };
    #[cfg(any(
        target_arch = "x86",
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_os = "linux")
    ))]
    let report_key = |start: usize| {
        let end = start + literal.len();
        (literal.len() <= 2
            || (data[start + probe] & test_mask == test
                && (literal.len() == 3 || confirm(&data[start..end]))))
            && on_match(0, end)
    };
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    if let Some(stopped) = super::shufti::Vermicelli::scan_keys::<PAIR>(
        &data[key..count + second],
        pair,
        mask,
        report_key,
    ) {
        return stopped;
    }
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    let mut base = match super::shufti::Vermicelli::scan_sparse_keys::<PAIR>(
        &data[key..count + second],
        pair,
        mask,
        report_key,
    ) {
        std::ops::ControlFlow::Break(stopped) => return stopped,
        std::ops::ControlFlow::Continue(resume) => resume,
    };
    #[cfg(not(all(target_arch = "aarch64", target_os = "linux")))]
    let mut base = 0;
    // Each lane is a possible literal start. Offset the second load by
    // one byte to catch pairs straddling a vector boundary.
    let mut checked = 0;
    while count >= 16 && base < count {
        // The common no-match path tests four vectors with one branch.
        // Extract per-lane masks only in a group that contains a candidate.
        if base >= checked {
            #[cfg(target_arch = "powerpc64")]
            if count - base >= 64 {
                base += super::shufti::power::skip::<PAIR, false, false>(
                    &data[base + key..count + second],
                    pair,
                    mask,
                );
            }
            #[cfg(not(target_arch = "powerpc64"))]
            while count - base >= 64 && !simd::any_key::<PAIR>(&data[base + key..], pair, mask) {
                base += 64;
            }
            checked = base + 64;
            if base == count {
                break;
            }
        }
        // Re-read up to fifteen valid lanes in the final vector. Discard
        // every lane already processed so overlapping hits emit only once.
        let offset = base;
        base = base.min(count - 16);
        let mut hits = simd::key_mask::<PAIR>(&data[base + key..], pair, mask);
        if PAIR && hits != 0 && literal.len() > 2 {
            hits &= simd::key_mask::<false>(&data[base + probe..], [test; 2], [test_mask; 2]);
        }
        hits &= !0 << ((offset - base) * simd::BITS_PER_LANE);
        while hits != 0 {
            let start = base + (hits.trailing_zeros() as usize / simd::BITS_PER_LANE);
            let end = start + literal.len();
            // For three bytes the adjacent key and its opposite end
            // together confirm every lane, including per-byte masks.
            if (literal.len() <= 3 || confirm(&data[start..end])) && on_match(0, end) {
                return true;
            }
            hits &= hits - 1;
        }
        base += 16;
    }
    (base..count).any(|start| {
        let end = start + literal.len();
        data[start + key] & mask[0] == pair[0]
            && data[start + probe] & test_mask == test
            && confirm(&data[start..end])
            && on_match(0, end)
    })
}

#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse2")
))]
mod simd {
    use super::Mask;
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    pub(super) const BITS_PER_LANE: usize = 1;

    pub(super) fn has_shuffle() -> bool {
        is_x86_feature_detected!("ssse3")
    }

    #[inline]
    fn lanes<const PAIR: bool>(input: &[u8], [a, b]: [u8; 2], mask: [u8; 2]) -> __m128i {
        assert!(input.len() >= 16 + usize::from(PAIR));
        // SAFETY: SSE2 is enabled for this target and both loads fit in input.
        unsafe {
            let p = input.as_ptr();
            let mut hits = _mm_cmpeq_epi8(
                _mm_and_si128(_mm_loadu_si128(p.cast()), _mm_set1_epi8(mask[0] as i8)),
                _mm_set1_epi8(a as i8),
            );
            if PAIR {
                let next = _mm_cmpeq_epi8(
                    _mm_and_si128(
                        _mm_loadu_si128(p.add(1).cast()),
                        _mm_set1_epi8(mask[1] as i8),
                    ),
                    _mm_set1_epi8(b as i8),
                );
                hits = _mm_and_si128(hits, next);
            }
            hits
        }
    }

    #[inline]
    pub(super) fn key_mask<const PAIR: bool>(input: &[u8], pair: [u8; 2], mask: [u8; 2]) -> u32 {
        // SAFETY: SSE2 is enabled for this target.
        unsafe { _mm_movemask_epi8(lanes::<PAIR>(input, pair, mask)) as u32 }
    }

    #[inline]
    pub(super) fn any_key<const PAIR: bool>(input: &[u8], pair: [u8; 2], mask: [u8; 2]) -> bool {
        assert!(input.len() >= 64 + usize::from(PAIR));
        let hits = |i: usize| lanes::<PAIR>(&input[i..], pair, mask);
        // SAFETY: SSE2 is enabled for this target.
        unsafe {
            let low = _mm_or_si128(hits(0), hits(16));
            let high = _mm_or_si128(hits(32), hits(48));
            _mm_movemask_epi8(_mm_or_si128(low, high)) != 0
        }
    }

    #[target_feature(enable = "ssse3")]
    #[inline]
    pub(super) unsafe fn buckets<const N: usize>(masks: &[Mask; N], bytes: &[u8; 16]) -> u128 {
        // SAFETY: each load is exactly 16 bytes from an array of that
        // length, and the caller has checked for SSSE3.
        unsafe {
            let input = _mm_loadu_si128(bytes.as_ptr().cast());
            let low = _mm_and_si128(input, _mm_set1_epi8(15));
            let high = _mm_and_si128(_mm_srli_epi16::<4>(input), _mm_set1_epi8(15));
            let reject = |m: &Mask| {
                _mm_or_si128(
                    _mm_shuffle_epi8(_mm_loadu_si128(m.lo.as_ptr().cast()), low),
                    _mm_shuffle_epi8(_mm_loadu_si128(m.hi.as_ptr().cast()), high),
                )
            };
            let mut misses = reject(&masks[0]);
            if N >= 2 {
                misses = _mm_or_si128(misses, _mm_slli_si128::<1>(reject(&masks[1])));
            }
            if N >= 3 {
                misses = _mm_or_si128(misses, _mm_slli_si128::<2>(reject(&masks[2])));
            }
            if N >= 4 {
                misses = _mm_or_si128(misses, _mm_slli_si128::<3>(reject(&masks[3])));
            }
            !std::mem::transmute::<__m128i, u128>(misses)
        }
    }

    // Each 128-bit lane is an independent Teddy filter. Lane-local shifts
    // therefore admit the same boundary candidates as two SSSE3 blocks.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn teddy_avx2<const N: usize>(
        masks: &[Mask; N],
        data: &[u8],
        report: &mut impl FnMut(usize, usize) -> bool,
    ) -> bool {
        // SAFETY: the dispatch point checked AVX2. The masks contain two
        // 16-byte tables each, and as_chunks provides full input vectors.
        unsafe {
            let table =
                |t: &[u8; 16]| _mm256_broadcastsi128_si256(_mm_loadu_si128(t.as_ptr().cast()));
            let nibble = _mm256_set1_epi8(15);
            for (index, block) in data.as_chunks::<32>().0.iter().enumerate() {
                let input = _mm256_loadu_si256(block.as_ptr().cast());
                let low = _mm256_and_si256(input, nibble);
                let high = _mm256_and_si256(_mm256_srli_epi16::<4>(input), nibble);
                let reject = |m: &Mask| {
                    _mm256_or_si256(
                        _mm256_shuffle_epi8(table(&m.lo), low),
                        _mm256_shuffle_epi8(table(&m.hi), high),
                    )
                };
                let mut misses = reject(&masks[0]);
                if N >= 2 {
                    misses = _mm256_or_si256(misses, _mm256_slli_si256::<1>(reject(&masks[1])));
                }
                if N >= 3 {
                    misses = _mm256_or_si256(misses, _mm256_slli_si256::<2>(reject(&masks[2])));
                }
                if N >= 4 {
                    misses = _mm256_or_si256(misses, _mm256_slli_si256::<3>(reject(&masks[3])));
                }
                if _mm256_testc_si256(misses, _mm256_set1_epi8(-1)) != 0 {
                    continue;
                }
                let halves = std::mem::transmute::<__m256i, [u128; 2]>(misses);
                for (half, mask) in halves.into_iter().enumerate() {
                    let mut hits = !mask;
                    while hits != 0 {
                        let bit = hits.trailing_zeros() as usize;
                        if report(bit % 8, index * 32 + half * 16 + bit / 8 + 1) {
                            return true;
                        }
                        hits &= hits - 1;
                    }
                }
            }
        }
        false
    }
}

#[cfg(all(
    target_arch = "aarch64",
    target_feature = "neon",
    target_endian = "little"
))]
mod simd {
    use super::Mask;
    use std::arch::aarch64::*;

    pub(super) const BITS_PER_LANE: usize = 4;

    pub(super) fn has_shuffle() -> bool {
        true
    }

    #[inline]
    fn lanes<const PAIR: bool>(input: &[u8], [a, b]: [u8; 2], mask: [u8; 2]) -> uint8x16_t {
        assert!(input.len() >= 16 + usize::from(PAIR));
        // SAFETY: NEON is enabled and each load fits in input.
        unsafe {
            let p = input.as_ptr();
            let mut hits = vceqq_u8(vandq_u8(vld1q_u8(p), vdupq_n_u8(mask[0])), vdupq_n_u8(a));
            if PAIR {
                hits = vandq_u8(
                    hits,
                    vceqq_u8(
                        vandq_u8(vld1q_u8(p.add(1)), vdupq_n_u8(mask[1])),
                        vdupq_n_u8(b),
                    ),
                );
            }
            hits
        }
    }

    #[inline]
    pub(super) fn any_key<const PAIR: bool>(input: &[u8], pair: [u8; 2], mask: [u8; 2]) -> bool {
        assert!(input.len() >= 64 + usize::from(PAIR));
        let hits = |i: usize| lanes::<PAIR>(&input[i..], pair, mask);
        // SAFETY: NEON is enabled for this target.
        unsafe {
            let low = vorrq_u8(hits(0), hits(16));
            let high = vorrq_u8(hits(32), hits(48));
            vmaxvq_u8(vorrq_u8(low, high)) != 0
        }
    }

    #[inline]
    pub(super) fn key_mask<const PAIR: bool>(input: &[u8], pair: [u8; 2], mask: [u8; 2]) -> u64 {
        let hits = lanes::<PAIR>(input, pair, mask);
        // SAFETY: NEON is enabled for this target.
        unsafe {
            // Narrow every pair of bytes to two nibbles and retain one
            // bit per match, as in SuperVector::iteration_mask.
            let nibbles = vshrn_n_u16::<4>(vreinterpretq_u16_u8(hits));
            vget_lane_u64::<0>(vreinterpret_u64_u8(nibbles)) & 0x1111_1111_1111_1111
        }
    }

    #[inline]
    pub(super) unsafe fn buckets<const N: usize>(masks: &[Mask; N], bytes: &[u8; 16]) -> u128 {
        // SAFETY: each load is exactly 16 bytes from an array of that
        // length, and NEON is enabled for this target.
        unsafe {
            let input = vld1q_u8(bytes.as_ptr());
            let low = vandq_u8(input, vdupq_n_u8(15));
            let high = vshrq_n_u8::<4>(input);
            let reject = |m: &Mask| {
                vorrq_u8(
                    vqtbl1q_u8(vld1q_u8(m.lo.as_ptr()), low),
                    vqtbl1q_u8(vld1q_u8(m.hi.as_ptr()), high),
                )
            };
            let zero = vdupq_n_u8(0);
            let mut misses = reject(&masks[0]);
            if N >= 2 {
                misses = vorrq_u8(misses, vextq_u8::<15>(zero, reject(&masks[1])));
            }
            if N >= 3 {
                misses = vorrq_u8(misses, vextq_u8::<14>(zero, reject(&masks[2])));
            }
            if N >= 4 {
                misses = vorrq_u8(misses, vextq_u8::<13>(zero, reject(&masks[3])));
            }
            !std::mem::transmute::<uint8x16_t, u128>(misses)
        }
    }
}

#[cfg(not(any(
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse2"),
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    )
)))]
mod simd {
    pub(super) const BITS_PER_LANE: usize = 1;

    #[cfg(not(target_arch = "powerpc64"))]
    #[inline]
    pub(super) fn any_key<const PAIR: bool>(_: &[u8], _: [u8; 2], _: [u8; 2]) -> bool {
        true // scalar tail handles all candidates on this target
    }

    #[cfg(target_arch = "powerpc64")]
    pub(super) use super::super::shufti::power::key_mask;

    #[cfg(not(target_arch = "powerpc64"))]
    pub(super) fn key_mask<const PAIR: bool>(input: &[u8], [a, b]: [u8; 2], mask: [u8; 2]) -> u16 {
        let mut hits = 0;
        for i in 0..16 {
            if input[i] & mask[0] == a && (!PAIR || input[i + 1] & mask[1] == b) {
                hits |= 1 << i;
            }
        }
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_pair_keeps_end_order_and_stops_on_a_tie() {
        for literals in [
            [&b"abc"[..], &b"cabc"[..]],
            [b"aba", b"aba"],
            [b"abc", b"abd"],
            [b"x\0\xff!", b"Xx\0\xff?"],
        ] {
            let matcher = Matcher::new(&literals);
            assert!(matches!(matcher.filter, Filter::Shared { .. }));
            for prefix in 0..64 {
                let mut data = vec![0; prefix];
                data.extend_from_slice(b"cabcabcababaXx\0\xff?x\0\xff!abdab");
                compare(&literals, &data);
                let mut n = 0;
                assert!(matcher.scan(&data, |_, _| {
                    n += 1;
                    n == 2
                }));
                assert_eq!(n, 2);
            }
        }
    }

    fn compare(literals: &[&[u8]], data: &[u8]) {
        let matcher = Matcher::new(literals);
        assert!(matcher.heap_bytes() >= literals.iter().map(|s| s.len()).sum());
        let mut expected = Vec::new();
        for end in 1..=data.len() {
            for (id, needle) in literals.iter().enumerate() {
                if data[..end].ends_with(needle) {
                    expected.push((id, end));
                }
            }
        }
        let mut actual = Vec::new();
        assert!(!matcher.scan(data, |id, end| {
            actual.push((id, end));
            false
        }));
        assert_eq!(actual, expected);
        if let Filter::Multiple(t @ Triggers(Buckets::Teddy(masks))) = &matcher.filter {
            actual.clear();
            t.scalar_teddy(&masks[0], data, 0, &mut |id, end| {
                if data[..end].ends_with(literals[id]) {
                    actual.push((id, end));
                }
                false
            });
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn overlapping_keys_and_variable_length_buckets() {
        let data =
            b"\xFF\0\x11\xBB\xCCaaaaXbaaaaaaaaXaaa\0hello world!\xff\0hello world?baaa\xff\0";
        let needles: &[&[u8]] = &[
            b"a",
            b"aa",
            b"aaa",
            b"baaa",
            b"aaX",
            b"\xff\0",
            b"hello world!",
            b"world!",
        ];
        for start in 0..16 {
            for end in start..=data.len() {
                let input = &data[start..end];
                for literal in needles {
                    compare(&[literal], input);
                }
                compare(&[b"a", b"\xff"], input);
                compare(&[b"\xff\0", b"aa"], input);
                compare(&[b"\0", b"hello world!", b"world!"], input);
                compare(needles, input);
            }
        }
    }

    #[test]
    fn all_teddy_mask_widths_cross_vector_halves() {
        // A one-byte literal keeps these banks on the Teddy path. Repeated
        // suffixes exercise four masks and multiple callbacks at one end.
        let data = b"\xFF\0aaaabbaAaabbaaabbBAAaa".repeat(10);
        for (width, longest) in [b"b".as_slice(), b"ba", b"baa", b"baaa"]
            .into_iter()
            .enumerate()
        {
            let words = [b"a".as_slice(), longest, b"\xFF", longest];
            assert_eq!(teddy_masks(&words, false).len(), width + 1);
            for start in 0..32 {
                for len in [31, 32, 33, 47, 48, 63, 64, 65, 127, 128, 129, 159] {
                    compare(&words, &data[start..start + len]);
                }
            }
        }
    }

    #[test]
    fn short_pair_confirmations_check_every_byte_and_duplicate() {
        for width in 2..=9 {
            let first = &b"abcdefghi"[..width];
            let second = &b"qrstuvwxy"[..width];
            let needles = [first, second, first];
            for offset in 0..32 {
                let mut data = vec![0; offset];
                for i in 0..width {
                    let start = data.len();
                    data.extend_from_slice(first);
                    data[start + i] ^= 0x80;
                }
                data.extend_from_slice(second);
                data.extend_from_slice(first);
                compare(&needles, &data);
            }
        }
    }

    #[test]
    fn pair_keys_keep_duplicate_literals_and_mixed_widths_in_order() {
        let literals: &[&[u8]] = &[
            b"xfoo",
            b"foo",
            b"\x0f\0foo",
            b"\x1f\0foo",
            b"foo",
            b"zzbar",
            b"rfoo",
            b"aafoo",
        ];
        let input = b"xfoo aafoo rfoo \x0f\0foo zzbar \x1f\0foo".repeat(4);
        let matcher = Matcher::new(literals);
        assert!(matches!(matcher.filter, Filter::Pairs(_)));
        for shift in 0..=32 {
            for end in [0, 1, 2, 3, 15, 16, 17, 64, 65, input.len() - shift] {
                compare(literals, &input[shift..shift + end]);
            }
        }
        let mut first = Vec::new();
        assert!(matcher.scan(&input, |id, end| {
            first.push((id, end));
            first.len() == 2
        }));
        assert_eq!(first, [(0, 4), (1, 4)]);
    }

    #[test]
    fn fdr_strides_and_hash_collisions() {
        // Widths 1, 2, and 4, plus long needles sharing their last eight
        // bytes. Exercise each possible alignment of a confirmed literal.
        for min_len in [1, 2, 4, 5, 8, 12] {
            let mut words = (0u8..80)
                .map(|i| {
                    let mut s = vec![i];
                    s.resize(min_len + usize::from(i % 5), 0xac);
                    s
                })
                .collect::<Vec<_>>();
            words.extend([vec![0xac; min_len], vec![0xac; min_len + 1]]);
            let needles = words.iter().map(Vec::as_slice).collect::<Vec<_>>();
            let matcher = Matcher::new(&needles);
            let mut data = Vec::new();
            for word in &words {
                data.push(0xff);
                data.extend_from_slice(word);
            }
            for start in 0..8 {
                for end in [0, 1, 7, 8, 9, 15, 16, 17, data.len() - start] {
                    let input = &data[start..start + end];
                    let mut expected = Vec::new();
                    for pos in 1..=input.len() {
                        for (id, word) in needles.iter().enumerate() {
                            if input[..pos].ends_with(word) {
                                expected.push((id, pos));
                            }
                        }
                    }
                    expected.sort_by_key(|&(id, pos)| (pos, std::cmp::Reverse(needles[id].len())));
                    let mut actual = Vec::new();
                    assert!(!matcher.scan(input, |id, pos| {
                        actual.push((id, pos));
                        false
                    }));
                    assert_eq!(actual, expected);
                }
            }
            let mut hits = 0;
            assert!(matcher.scan(&data, |_, _| {
                hits += 1;
                hits == 7
            }));
            assert_eq!(hits, 7);
        }
    }

    #[test]
    fn fdr_binary_literals_and_single_bucket() {
        let binary = (0..=255).collect::<Vec<u8>>();
        let refs = binary.chunks(1).collect::<Vec<_>>();
        compare(&refs, &binary);
        let words = (0u16..520).map(u16::to_le_bytes).collect::<Vec<_>>();
        let refs = words.iter().map(|w| w.as_slice()).collect::<Vec<_>>();
        compare(&refs, &words.concat());
    }

    #[test]
    fn folded_candidates_preserve_case_pairs_and_punctuation() {
        // Include the widest FDR table where the case bit of the second
        // byte also affects the lookup. A narrow bank uses Teddy instead.
        for count in [1, 4, 8, 9, 128, 10_000] {
            let words = (0..count)
                .map(|i| format!("tag[{i:04}]aZ").into_bytes())
                .collect::<Vec<_>>();
            let needles = words.iter().map(Vec::as_slice).collect::<Vec<_>>();
            let filter = Triggers::new(&needles, true);
            let mut data = Vec::new();
            let mut expected = Vec::new();
            for i in 0..16 {
                let id = (count - 1) * i / 15;
                // Brackets and braces differ only in their ASCII case bit.
                data.extend_from_slice(format!("tag{{{id:04}}}aZ").as_bytes());
                data.extend_from_slice(&[0xff; 16][..i]);
                data.extend_from_slice(format!("TaG[{id:04}]Az").as_bytes());
                expected.push((id, data.len()));
            }
            let mut actual = Vec::new();
            assert!(!filter.candidates(&data, |id, end| {
                let word = needles[id];
                if end >= word.len() && data[end - word.len()..end].eq_ignore_ascii_case(word) {
                    actual.push((id, end));
                }
                false
            }));
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn stops_within_a_vector_and_between_same_end_matches() {
        let data = [b'a'; 48];
        for literals in [&[b"aaa".as_slice()][..], &[b"aa".as_slice(), b"a"][..]] {
            let matcher = Matcher::new(literals);
            for limit in [2, 15, 16, 17, 40] {
                let mut seen = 0;
                assert!(matcher.scan(&data, |_, _| {
                    seen += 1;
                    seen == limit
                }));
                assert_eq!(seen, limit);
            }
        }
    }
}
