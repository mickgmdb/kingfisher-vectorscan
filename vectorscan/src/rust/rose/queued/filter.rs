// Copyright (c) 2015-2020, Intel Corporation
// Copyright (c) 2020-2021, 2024, VectorCamp PC
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! A masked Noodle key can cover a bank of short Rose triggers when
//! two bytes at fixed distances from the end identify each role.

use crate::rust::{
    hwlm::{noodle, Matcher},
    shufti::Vermicelli,
};
use std::mem::size_of_val;

#[derive(Clone, Debug)]
pub(super) enum Filter {
    General { matcher: Matcher, first: Option<u8> },
    Shared(Shared),
}

#[derive(Clone, Debug)]
pub(super) struct Shared {
    key: [u8; 3],
    mask: [u8; 3],
    pair: u8,
    exact: u8,
    delay: u8,
    skip: u8,
    row: u8,
    col: u8,
    stride: u8,
    height: u8,
    left: u8,
    top: u8,
    slots: Box<[Slot]>,
}

#[derive(Clone, Debug, Default)]
struct Slot {
    id: u8,
    bytes: [u8; 8],
    len: u8,
}

impl Filter {
    pub(super) fn new(words: &[&[u8]]) -> Self {
        match Shared::build(words) {
            Some(shared) => Self::Shared(shared),
            None => Self::General {
                matcher: Matcher::short_disjoint(words),
                first: words
                    .iter()
                    .all(|s| s[0] == words[0][0])
                    .then_some(words[0][0]),
            },
        }
    }

    pub(super) fn heap_bytes(&self) -> usize {
        match self {
            Self::Shared(s) => size_of_val(&*s.slots),
            Self::General { matcher, .. } => matcher.heap_bytes(),
        }
    }

    // Earliest possible start of the minimum-width trigger window.
    // A longer trigger may start before it, so retain the whole input.
    #[inline]
    pub(super) fn first_window(&self, data: &[u8]) -> Option<usize> {
        if data.len() < 512 {
            return Some(0);
        }
        match self {
            Self::Shared(s) => {
                let pair = usize::from(s.pair);
                let (key, shift) = if s.mask[pair..pair + 2] == [255; 2] {
                    (
                        Vermicelli::pair([s.key[pair], s.key[pair + 1]], false),
                        pair,
                    )
                } else {
                    let at = usize::from(s.exact);
                    (Vermicelli::byte(s.key[at], false, false), at)
                };
                key.find(&data[usize::from(s.skip) + shift..])
            }
            // Unequal widths can rule out a common distance from
            // the end. A shared initial byte still excludes a long
            // negative prefix before running the normal filter.
            Self::General {
                first: Some(byte), ..
            } => Vermicelli::byte(*byte, false, false).find(data),
            Self::General { first: None, .. } => Some(0),
        }
    }

    #[inline]
    pub(super) fn scan(&self, data: &[u8], on_match: impl FnMut(usize, usize) -> bool) -> bool {
        self.first_window(data)
            .is_some_and(|start| self.scan_from(data, start, on_match))
    }

    #[inline]
    pub(super) fn scan_from(
        &self,
        data: &[u8],
        start: usize,
        mut on_match: impl FnMut(usize, usize) -> bool,
    ) -> bool {
        match self {
            Self::Shared(s) => s.scan_from(data, start, on_match),
            Self::General { matcher, .. } => {
                matcher.scan(&data[start..], |id, end| on_match(id, start + end))
            }
        }
    }
}

impl Shared {
    fn build(words: &[&[u8]]) -> Option<Self> {
        // Bank checks disjoint ASCII strings of length 3..=8.
        let width = words.iter().map(|w| w.len()).min()?;
        let byte = |word: &[u8], at: usize| word[word.len() - at];
        let mut masks = [u8::MAX; 8];
        for word in &words[1..] {
            for at in 1..=width {
                masks[at - 1] &= !(byte(words[0], at) ^ byte(word, at));
            }
        }
        // Require one common byte and a selective neighbor. Conflicting
        // common bits exclude every uniform fill, including the key itself.
        let at = (2..=width)
            .filter(|&i| {
                let (a, b) = (masks[i - 1], masks[i - 2]);
                (a == 255 || b == 255)
                    && (a & b).count_ones() >= 3
                    && (byte(words[0], i) ^ byte(words[0], i - 1)) & a & b != 0
            })
            .max_by_key(|&i| (masks[i - 1] & masks[i - 2]).count_ones())?;
        // Noodle tests the third byte in parallel only on positive
        // vectors. This catches dense near misses on a common prefix.
        let start = at.max(3);
        let mask = std::array::from_fn(|i| masks[start - i - 1]);
        let key = std::array::from_fn(|i| byte(words[0], start - i) & mask[i]);

        // Find a compact collision-free rectangle of byte values. Allow
        // one hole per two triggers. Each slot holds its own spelling.
        let range = |i| {
            let lo = words.iter().map(|w| byte(w, i)).min().unwrap();
            let hi = words.iter().map(|w| byte(w, i)).max().unwrap();
            (lo, hi - lo + 1)
        };
        for col in 1..=width {
            let (left, stride) = range(col);
            'row: for row in col + 1..=width {
                let (top, height) = range(row);
                let count = usize::from(stride) * usize::from(height);
                if count < words.len() || count > words.len() + words.len() / 2 {
                    continue;
                }
                let mut slots = vec![Slot::default(); count];
                for (id, word) in words.iter().enumerate() {
                    let index = usize::from(byte(word, row) - top) * usize::from(stride)
                        + usize::from(byte(word, col) - left);
                    let slot = &mut slots[index];
                    if slot.len != 0 {
                        continue 'row;
                    }
                    slot.id = id as u8;
                    slot.len = word.len() as u8;
                    slot.bytes[..word.len()].copy_from_slice(word);
                }
                return Some(Self {
                    key,
                    mask,
                    pair: (start - at) as u8,
                    exact: mask.iter().position(|&byte| byte == u8::MAX)? as u8,
                    delay: (start - 3) as u8,
                    skip: (width - start) as u8,
                    row: row as u8,
                    col: col as u8,
                    stride,
                    height,
                    left,
                    top,
                    slots: slots.into_boxed_slice(),
                });
            }
        }
        None
    }

    // Process four independent groups of 64 candidate ends at a time.
    // Only the exact word comparison can accept a candidate. A one-row
    // table needs just the common byte and the varying column here.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx512bw")]
    unsafe fn wide(
        &self,
        data: &[u8],
        mut end: usize,
        confirm: &mut impl FnMut(usize) -> bool,
    ) -> Option<usize> {
        use std::arch::x86_64::*;
        let at = usize::from(self.exact);
        let exact = usize::from(self.delay) + 3 - at;
        let row = usize::from(self.row);
        let col = usize::from(self.col);
        let blocks = |back: usize| {
            data[end - back..=data.len() - back]
                .as_chunks::<64>()
                .0
                .as_chunks::<4>()
                .0
        };
        let key = _mm512_set1_epi8(self.key[at] as i8);
        let top = _mm512_set1_epi8(self.top as i8);
        let height = _mm512_set1_epi8(self.height as i8);
        let left = _mm512_set1_epi8(self.left as i8);
        let width = _mm512_set1_epi8(self.stride as i8);
        // SAFETY: The input is always a full array of 64 readable bytes.
        // The caller checked AVX-512BW before entering this function.
        let load = |block: &[u8; 64]| unsafe { _mm512_loadu_si512(block.as_ptr().cast()) };
        for ((a, b), c) in blocks(exact).iter().zip(blocks(row)).zip(blocks(col)) {
            let masks: [u64; 4] = std::array::from_fn(|i| {
                let possible = _mm512_cmpeq_epi8_mask(load(&a[i]), key)
                    & _mm512_cmplt_epu8_mask(_mm512_sub_epi8(load(&c[i]), left), width);
                if self.height == 1 {
                    possible
                } else {
                    possible & _mm512_cmplt_epu8_mask(_mm512_sub_epi8(load(&b[i]), top), height)
                }
            });
            if masks.iter().fold(0, |a, b| a | b) != 0 {
                for (j, mut bits) in masks.into_iter().enumerate() {
                    while bits != 0 {
                        if confirm(end + j * 64 + bits.trailing_zeros() as usize) {
                            return None;
                        }
                        bits &= bits - 1;
                    }
                }
            }
            end += 256;
        }
        Some(end)
    }

    #[inline]
    fn scan_from(
        &self,
        data: &[u8],
        start: usize,
        mut on_match: impl FnMut(usize, usize) -> bool,
    ) -> bool {
        let mut confirm = |end: usize| {
            let col = data[end - usize::from(self.col)].wrapping_sub(self.left);
            if col >= self.stride {
                return false;
            }
            let row = data[end - usize::from(self.row)].wrapping_sub(self.top);
            let slot = usize::from(row) * usize::from(self.stride) + usize::from(col);
            // A unique slot among triggers can still collide with
            // unrelated input. Check the entire literal at this end.
            let Some(word) = self.slots.get(slot) else {
                return false;
            };
            word.len != 0
                && data[..end].ends_with(&word.bytes[..usize::from(word.len)])
                && on_match(usize::from(word.id), end)
        };
        let mut skip = start + usize::from(self.skip);
        let delay = usize::from(self.delay);
        let first_end = skip + delay + 3;
        if data.len() < first_end {
            return false;
        }
        let at = usize::from(self.exact);
        let first = self.key[at];
        // A short write can leave just a few possible trigger ends.
        // Check those directly without preparing the masked Noodle key.
        if data.len() < 16 {
            let exact = delay + 3 - at;
            return (first_end..=data.len()).any(|end| data[end - exact] == first && confirm(end));
        }
        if data.len() >= 64 {
            // Repeated near matches can pass every shared bit of a
            // masked key. Check both coordinates in parallel, including
            // any values between the high bound and the next power of two.
            let mut end = first_end;
            #[cfg(target_arch = "x86_64")]
            if data.len() - end >= 255 && std::arch::is_x86_feature_detected!("avx512bw") {
                // SAFETY: AVX-512BW is available. Consume complete groups
                // and leave the rest to the portable loop below.
                let Some(next) = (unsafe { self.wide(data, end, &mut confirm) }) else {
                    return true;
                };
                end = next;
            }
            let exact = delay + 3 - at;
            let row = usize::from(self.row);
            let col = usize::from(self.col);
            let blocks = |back: usize| data[end - back..=data.len() - back].as_chunks::<16>().0;
            for ((a, b), c) in blocks(exact).iter().zip(blocks(row)).zip(blocks(col)) {
                let hits: [u8; 16] = std::array::from_fn(|i| {
                    let hit = (a[i] == first)
                        & (b[i].wrapping_sub(self.top) < self.height)
                        & (c[i].wrapping_sub(self.left) < self.stride);
                    if hit {
                        255
                    } else {
                        0
                    }
                });
                if hits != [0; 16] {
                    for (i, &hit) in hits.iter().enumerate() {
                        if hit != 0 && confirm(end + i) {
                            return true;
                        }
                    }
                }
                end += 16;
            }
            skip = end - delay - 3;
        }
        let Some(input) = data.get(skip..data.len() - delay) else {
            return false;
        };
        noodle::<true, true>(
            input,
            &self.key,
            usize::from(self.pair),
            &self.mask,
            &mut |_, end| confirm(skip + end + delay),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(words: &[&[u8]], input: &[u8]) {
        let filter = Filter::new(words);
        assert!(matches!(filter, Filter::Shared(_)));
        check_scan(&filter, words, input);
    }

    fn check_scan(filter: &Filter, words: &[&[u8]], input: &[u8]) {
        for len in 0..=input.len() {
            let data = &input[..len];
            let mut expected = Vec::new();
            for end in 1..=data.len() {
                for (id, word) in words.iter().enumerate() {
                    if data[..end].ends_with(word) {
                        expected.push((id, end));
                    }
                }
            }
            let mut got = Vec::new();
            assert!(!filter.scan(data, |id, end| {
                got.push((id, end));
                false
            }));
            assert_eq!(got, expected);
            let mut first = Vec::new();
            assert_eq!(
                filter.scan(data, |id, end| {
                    first.push((id, end));
                    true
                }),
                !expected.is_empty()
            );
            assert_eq!(first, expected[..expected.len().min(1)]);
        }
    }

    #[test]
    fn compact_fdr_confirms_collisions_and_keeps_absolute_offsets() {
        let words: Vec<_> = (0..24)
            .map(|n| format!("x{n:02}{}", "Z".repeat(n % 6)))
            .collect();
        let keys: Vec<_> = words.iter().map(String::as_bytes).collect();
        for count in [9, 24] {
            let keys = &keys[..count];
            let filter = Filter::new(keys);
            assert!(matches!(filter, Filter::General { .. }));
            assert!(filter.heap_bytes() < Matcher::new(keys).heap_bytes());
            let mut data = vec![0; 511];
            data.extend_from_slice(b"x01!x09Zx02x24Zx00x99x13Z");
            for key in keys.iter().rev() {
                data.extend_from_slice(key);
            }
            check_scan(&filter, keys, &data);
        }
    }

    #[test]
    fn shared_key_checks_holes_and_vector_edges() {
        let words: Vec<_> = (0..64).map(|n| format!("z{n:02}")).collect();
        let keys: Vec<_> = words.iter().map(String::as_bytes).collect();
        let mut data = b"z0:z70z64z09-z00".to_vec();
        for key in keys.iter().rev() {
            data.extend_from_slice(key);
        }
        check(&keys[..2], &data);
        check(&keys[..4], &data[..40]);
        check(&keys, &data);
    }

    #[test]
    fn full_blocks_and_the_scalar_tail_agree_after_a_skip() {
        let words: Vec<_> = (0..64).map(|n| format!("z{n:02}")).collect();
        let keys: Vec<_> = words.iter().map(String::as_bytes).collect();
        let mut data = vec![0; 493];
        data.extend_from_slice(b"z70z0:z63z01z00z70z00z63z64z08z07z03z00z");
        check(&keys, &data);
        check(&keys[..2], &data);
        // A trailing byte of a possible pair does not imply that
        // the rest of the window is still in bounds.
        let mut tail = vec![0; 511];
        tail.extend_from_slice(b"z00z01z");
        check(&keys[..2], &tail);
    }

    #[test]
    fn candidate_groups_keep_end_order_across_lanes_and_short_tails() {
        let words: Vec<_> = (0..16).map(|n| format!("z{n:02}")).collect();
        let keys: Vec<_> = words.iter().map(String::as_bytes).collect();
        // Shift the first full group away from the start. Exercise
        // the final candidate in one lane and the first in another.
        let mut data = vec![b'.'; 552];
        for start in [7, 70, 135, 198, 262, 266, 327, 390, 457, 519, 549] {
            data[start..start + 3].copy_from_slice(b"z01");
        }
        data[12..18].copy_from_slice(b"z0:z70");
        data[509..515].copy_from_slice(b"z09z15");
        check(&keys[..4], &data);
        check(&keys, &data);
    }

    #[test]
    fn shared_key_checks_entire_words_and_mixed_lengths() {
        let words: &[&[u8]] = &[b"a0z!", b"bb1z!", b"ccc2z!", b"ddddd3z!"];
        let mut data = vec![0; 509];
        data.extend_from_slice(b"1z!bb1z!Ccc2z!a0z!-ddddd3z!xx2z!ccc2z!");
        check(words, &data);
        data.truncate(511);
        data.extend_from_slice(b"q!c2q!b2q!b1q!a0q!a2");
        check(&[b"q!a0", b"q!b1", b"q!c2"], &data);
        // No selective key or no unambiguous common-width index.
        assert!(Shared::build(&[b"abc", b"def", b"ghk"]).is_none());
        assert!(Shared::build(&[b"wa0z!", b"xa0z!", b"y1z!"]).is_none());
    }
}
