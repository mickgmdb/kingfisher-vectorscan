// Copyright (c) 2015-2020, Intel Corporation
// Copyright (c) 2020-2021, 2024, VectorCamp PC
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! The one- and two-byte key paths from hwlm/noodle_{build,engine}.cpp.

use super::{literal::Literal, noodle, noodle_key};

/// A single literal matcher for one through eight bytes. Scans report all
/// overlapping matches at exclusive byte offsets in increasing order.
#[derive(Clone, Debug)]
pub struct Noodle {
    bytes: [u8; 8],
    masks: [u8; 8],
    len: usize,
    key: usize,
    masked: bool,
}

impl Noodle {
    // Rose can mask out one arbitrary class for a separate confirmation.
    // Require a complete adjacent key, and retain exact masks elsewhere.
    pub(in super::super) fn with_mask(bytes: [u8; 8], masks: [u8; 8], len: usize) -> Option<Self> {
        if !(3..=8).contains(&len) {
            return None;
        }
        let key = (0..len - 1)
            .filter(|&i| masks[i] != 0 && masks[i + 1] != 0)
            .max_by_key(|&i| bytes[i] != bytes[i + 1])?;
        Some(Self {
            bytes,
            masks,
            len,
            key,
            masked: true,
        })
    }

    /// Build from a literal. Empty literals and lengths over eight return None.
    pub fn new(literal: &Literal) -> Option<Self> {
        Self::from_masks(literal.as_bytes(), literal.masks())
    }

    pub(in crate::rust) fn exact_bytes(&self) -> &[u8] {
        debug_assert!(!self.masked);
        &self.bytes[..self.len]
    }

    pub(in crate::rust) fn exact(bytes: &[u8]) -> Option<Self> {
        Self::from_masks(bytes, [u8::MAX; 8].get(..bytes.len())?)
    }

    fn from_masks(bytes: &[u8], masks: &[u8]) -> Option<Self> {
        let len = bytes.len();
        if !(1..=8).contains(&len) {
            return None;
        }
        let mut out = Self {
            bytes: [0; 8],
            masks: [0; 8],
            len,
            key: noodle_key(bytes),
            masked: masks.contains(&0xdf),
        };
        out.bytes[..len].copy_from_slice(bytes);
        out.masks[..len].copy_from_slice(masks);
        Some(out)
    }

    // Rose has already limited the possible starts to one vector.
    // Look up the key once and confirm the complete spelling in a
    // single masked load. A full window includes seven lookahead bytes
    // for a candidate in the last lane.
    #[inline]
    pub(in crate::rust) fn scan_window(
        &self,
        data: &[u8; 23],
        last: usize,
        mut callback: impl FnMut(usize) -> bool,
    ) -> bool {
        debug_assert!(last < 16);
        // Unused lanes have zero mask and zero expected value.
        let pair = [self.bytes[0], self.bytes[1]];
        let mask = [self.masks[0], self.masks[1]];
        let mut hits = super::simd::key_mask::<true>(data, pair, mask);
        let expected = u64::from_ne_bytes(self.bytes);
        let mask = u64::from_ne_bytes(self.masks);
        while hits != 0 {
            let lane = hits.trailing_zeros() as usize / super::simd::BITS_PER_LANE;
            if lane > last {
                break;
            }
            let candidate = u64::from_ne_bytes(data[lane..lane + 8].try_into().unwrap());
            if candidate & mask == expected && callback(lane + self.len) {
                return true;
            }
            hits &= hits - 1;
        }
        false
    }

    /// Scan from byte offset start. Return true if the callback stopped scanning.
    #[inline]
    pub fn scan(&self, data: &[u8], start: usize, mut callback: impl FnMut(usize) -> bool) -> bool {
        self.scan_dyn(data, start, &mut callback)
    }

    fn scan_dyn(&self, data: &[u8], start: usize, callback: &mut dyn FnMut(usize) -> bool) -> bool {
        let Some(data) = data.get(start..) else {
            return false;
        };
        let lit = &self.bytes[..self.len];
        let mut report = |_, end| callback(start + end);
        match (self.len > 1, self.masked) {
            (false, false) => noodle::<false, false>(data, lit, self.key, &self.masks, &mut report),
            (true, false) => noodle::<true, false>(data, lit, self.key, &self.masks, &mut report),
            (false, true) => noodle::<false, true>(data, lit, self.key, &self.masks, &mut report),
            (true, true) => noodle::<true, true>(data, lit, self.key, &self.masks, &mut report),
        }
    }

    /// Scan one chunk, reporting crossing matches before those entirely within
    /// the chunk. End offsets are relative to the current input. Only the last
    /// seven bytes of history can be needed.
    pub fn scan_stream(
        &self,
        history: &[u8],
        data: &[u8],
        mut callback: impl FnMut(usize) -> bool,
    ) -> bool {
        let prev = history.len().min(self.len - 1);
        let next = data.len().min(self.len - 1);
        if prev + next >= self.len {
            let mut buffer = [0u8; 14];
            buffer[..prev].copy_from_slice(&history[history.len() - prev..]);
            buffer[prev..prev + next].copy_from_slice(&data[..next]);
            if self.scan(&buffer[..prev + next], 0, |end| callback(end - prev)) {
                return true;
            }
        }
        self.scan(data, 0, callback)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_window_matches_every_width_limit_and_overlap() {
        for data in [*b"AbCaBCabcABCaBcAbcABcab", [b'q'; 23], [0xff; 23]] {
            for len in 1..=8 {
                for lane in 0..16 {
                    let mut literal = Literal::default();
                    for (offset, &byte) in data[lane..lane + len].iter().enumerate() {
                        literal.push(byte, offset % 3 != 0);
                    }
                    let m = Noodle::new(&literal).unwrap();
                    for last in 0..16 {
                        let want = data[..last + len]
                            .windows(len)
                            .enumerate()
                            .filter_map(|(i, window)| {
                                window
                                    .iter()
                                    .zip(literal.masks())
                                    .map(|(c, m)| c & m)
                                    .eq(literal.as_bytes().iter().copied())
                                    .then_some(i + len)
                            })
                            .collect::<Vec<_>>();
                        for limit in [1, 2, usize::MAX] {
                            let mut got = vec![];
                            let stopped = m.scan_window(&data, last, |end| {
                                got.push(end);
                                got.len() == limit
                            });
                            assert_eq!(stopped, want.len() >= limit);
                            assert_eq!(got, &want[..want.len().min(limit)]);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn all_lengths_and_stream_boundaries() {
        assert!(Noodle::new(&Literal::default()).is_none());
        assert!(Noodle::new(&Literal::new(b"123456789", true)).is_none());
        let data = b"zA0\x10AaAaabA0\x10AaAaabA0\x10AaAaabA0\x10AaAaabA0\x10Aaaa";
        for len in 1..=8 {
            for offset in 1..8 {
                let mut literal = Literal::default();
                for (i, &b) in data[offset..offset + len].iter().enumerate() {
                    literal.push(b, i % 3 != 0);
                }
                let matcher = Noodle::new(&literal).unwrap();
                let expected = |start: usize| {
                    data.windows(len)
                        .enumerate()
                        .filter(|&(pos, w)| {
                            pos + len > start
                                && w.iter()
                                    .zip(literal.masks())
                                    .map(|(b, m)| b & m)
                                    .eq(literal.as_bytes().iter().copied())
                        })
                        .map(|(pos, _)| pos + len - start)
                        .collect::<Vec<_>>()
                };
                for split in 0..=data.len() {
                    let mut ends = Vec::new();
                    assert!(!matcher.scan_stream(&data[..split], &data[split..], |end| {
                        ends.push(end);
                        false
                    }));
                    assert_eq!(ends, expected(split));
                    assert_eq!(
                        matcher.scan_stream(&data[..split], &data[split..], |_| true),
                        !ends.is_empty()
                    );
                }
                assert!(!matcher.scan(data, usize::MAX, |_| panic!()));
            }
        }
    }

    #[test]
    fn unrolled_key_search_preserves_lane_order_and_tail_matches() {
        for needle in [
            b"X".as_slice(),
            b"ab",
            b"aaa",
            b"aaaa",
            b"hello",
            b"A_____",
            b"aA_____".as_slice(),
            b"_______A",
            b"AaA_____",
        ] {
            for fold in [true, false] {
                let finder = Noodle::new(&Literal::new(needle, fold)).unwrap();
                let mut input = vec![b'_'; 400];
                for start in [0, 15, 31, 63, 80, 127, 240, 288, 316, 320, 392] {
                    input[start..start + needle.len()].copy_from_slice(needle);
                    if start & 1 != 0 {
                        input[start..start + needle.len()].make_ascii_lowercase();
                    }
                }
                for split in 0..65 {
                    let mut expected = Vec::new();
                    for (start, win) in input[split..].windows(needle.len()).enumerate() {
                        if win == needle || (fold && win.eq_ignore_ascii_case(needle)) {
                            expected.push(start + split + needle.len());
                        }
                    }
                    let mut actual = Vec::new();
                    finder.scan(&input, split, |end| {
                        actual.push(end);
                        false
                    });
                    assert_eq!(actual, expected);
                }
            }
        }
    }

    #[test]
    fn short_masked_confirmations_check_every_byte() {
        for width in 4..=8 {
            let text = &b"abcdefgh"[..width];
            let mut key = Literal::default();
            for (i, &b) in text.iter().enumerate() {
                key.push(b, i % 2 == 0);
            }
            let matcher = Noodle::new(&key).unwrap();
            let mut input = Vec::new();
            for wrong in 0..width {
                let mut data = text.to_vec();
                data[wrong] = b'x';
                input.extend(data);
            }
            for i in 0..width {
                let mut data = text.to_vec();
                data[i] = data[i].to_ascii_uppercase();
                input.extend(data);
            }
            let expected: Vec<_> = (0..width)
                .step_by(2)
                .map(|i| (width + i + 1) * width)
                .collect();
            for pad in 0..16 {
                let mut data = vec![0xff; pad];
                data.extend_from_slice(&input);
                let mut actual = Vec::new();
                assert!(!matcher.scan(&data, 0, |end| {
                    actual.push(end - pad);
                    false
                }));
                assert_eq!(actual, expected, "width {width} pad {pad}");
            }
        }
    }

    #[test]
    fn sparse_keys_then_dense_overlaps_and_partial_tails() {
        for text in [
            b"a".as_slice(),
            b"aa",
            b"aaa",
            b"aaax",
            b"aaaaaaax",
            b"abCdefg",
        ] {
            for fold in [false, true] {
                let matcher = Noodle::new(&Literal::new(text, fold)).unwrap();
                let mut data = vec![0xff; 1025];
                data[514..650].fill(b'a');
                for pos in [7, 127, 255, 511, 653, 657, 783, data.len() - text.len()] {
                    data[pos..pos + text.len()].copy_from_slice(text);
                }
                // A candidate can pass both the pair and the far probe
                // but fail the rest of a masked confirmation.
                if text.len() > 3 {
                    data[128] = b'!';
                }
                data[255..255 + text.len()].make_ascii_uppercase();
                for start in [0, 8, 31, 191, 256, 511, 784, 960, 962] {
                    let expected = data[start..]
                        .windows(text.len())
                        .enumerate()
                        .filter(|(_, w)| *w == text || fold && w.eq_ignore_ascii_case(text))
                        .map(|(i, _)| start + i + text.len())
                        .collect::<Vec<_>>();
                    for limit in [1, 2, 4, usize::MAX] {
                        let mut actual = Vec::new();
                        let stopped = matcher.scan(&data, start, |end| {
                            actual.push(end);
                            actual.len() == limit
                        });
                        assert_eq!(stopped, expected.len() >= limit);
                        assert_eq!(actual, expected[..limit.min(expected.len())]);
                    }
                }
            }
        }
    }

    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    #[test]
    fn sve_key_handoff_retains_the_first_unreported_pair() {
        use crate::rust::shufti::Vermicelli;
        use std::ops::ControlFlow::{Break, Continue};
        let mut data = [0; 640];
        data[127..129].copy_from_slice(b"aA");
        data[255..258].copy_from_slice(b"Aaa");
        let search = |n, stop| {
            let mut hits = Vec::new();
            let result =
                Vermicelli::scan_sparse_keys::<true>(&data[..n], *b"AA", [0xdf; 2], |pos| {
                    hits.push(pos);
                    stop
                });
            (result, hits)
        };
        assert_eq!(search(64, false), (Continue(0), vec![]));
        if std::arch::is_aarch64_feature_detected!("sve") {
            assert_eq!(search(128, false), (Break(false), vec![]));
            assert_eq!(search(data.len(), true), (Break(true), vec![127]));
            assert_eq!(search(data.len(), false), (Continue(256), vec![127, 255]));
        } else {
            assert_eq!(search(data.len(), false), (Continue(0), vec![]));
        }
    }
}
