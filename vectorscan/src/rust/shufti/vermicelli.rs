// Copyright (c) 2015-2017, Intel Corporation
// Copyright (c) 2020-2023, VectorCamp PC
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! The one- and two-byte accelerators from src/nfa/vermicelli_simd.cpp.

/// A one-byte or two-byte literal with optional bit masks.
#[derive(Clone, Copy, Debug)]
pub struct Vermicelli {
    value: [u8; 2],
    mask: [u8; 2],
    pair: bool,
    negate: bool,
}

impl Vermicelli {
    /// Search for a byte or, if negated, the first byte that differs.
    /// Caseless masks bit 5 in both operands, as in Vectorscan.
    pub fn byte(byte: u8, caseless: bool, negate: bool) -> Self {
        let mask = if caseless { 0xdf } else { 0xff };
        Self {
            value: [byte & mask, 0],
            mask: [mask, 0],
            pair: false,
            negate,
        }
    }

    /// Search for a pair of bytes, optionally ignoring bit 5.
    pub fn pair(bytes: [u8; 2], caseless: bool) -> Self {
        Self::masked(bytes, [if caseless { 0xdf } else { 0xff }; 2])
    }

    /// Search for two bytes with a separate comparison mask for each.
    pub fn masked(bytes: [u8; 2], mask: [u8; 2]) -> Self {
        Self {
            value: [bytes[0] & mask[0], bytes[1] & mask[1]],
            mask,
            pair: true,
            negate: false,
        }
    }

    /// Offset of the first candidate. For pairs, this can also be the
    /// final byte of the buffer if the first byte of the pair matches.
    pub fn find(&self, data: &[u8]) -> Option<usize> {
        self.search::<false>(data).or_else(|| {
            (self.pair && data.last().is_some_and(|&b| self.matches(b, 0))).then(|| data.len() - 1)
        })
    }

    /// A trailing partial pair cannot satisfy a closed search window.
    #[inline]
    pub(crate) fn contains_complete(&self, data: &[u8]) -> bool {
        self.search::<false>(data).is_some()
    }

    /// Last matching offset. For a pair this is the second byte of the
    /// last complete match, mirroring reverse double Vermicelli.
    pub fn rfind(&self, data: &[u8]) -> Option<usize> {
        self.search::<true>(data)
            .map(|pos| pos + usize::from(self.pair))
    }

    #[inline]
    fn matches(&self, byte: u8, idx: usize) -> bool {
        byte & self.mask[idx] == self.value[idx]
    }

    #[inline]
    fn search<const REVERSE: bool>(&self, data: &[u8]) -> Option<usize> {
        let count = data.len().saturating_sub(usize::from(self.pair));
        if count >= 16 {
            #[cfg(target_arch = "powerpc64")]
            if count >= 64 {
                return if self.pair {
                    super::power::search::<true, REVERSE, false>(data, self.value, self.mask)
                } else if self.negate {
                    super::power::search::<false, REVERSE, true>(data, self.value, self.mask)
                } else {
                    super::power::search::<false, REVERSE, false>(data, self.value, self.mask)
                };
            }
            #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
            if count >= 64 && std::arch::is_aarch64_feature_detected!("sve") {
                // SAFETY: SVE is available. The kernel bounds both loads
                // by the number of complete candidates.
                return unsafe {
                    super::sve::literal::<REVERSE>(
                        data,
                        self.value,
                        self.mask,
                        self.pair,
                        self.negate,
                    )
                };
            }
            #[cfg(target_arch = "aarch64")]
            if std::arch::is_aarch64_feature_detected!("neon") {
                // SAFETY: NEON is available and 16 candidates fit.
                return unsafe { self.simd::<REVERSE>(data, count - 16) };
            }
            #[cfg(target_arch = "x86_64")]
            if count >= 512 && std::arch::is_x86_feature_detected!("avx512bw") {
                // SAFETY: AVX-512BW is available with 64 complete candidates.
                return unsafe {
                    super::avx512::literal::<REVERSE>(
                        data,
                        self.value,
                        self.mask,
                        self.pair,
                        self.negate,
                        |_| true,
                    )
                };
            }
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            if count >= 32 && std::arch::is_x86_feature_detected!("avx2") {
                // SAFETY: AVX2 is available and 32 complete candidates fit.
                return unsafe {
                    super::avx2::literal::<REVERSE>(
                        data,
                        self.value,
                        self.mask,
                        self.pair,
                        self.negate,
                        |_| true,
                    )
                };
            }
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            if std::arch::is_x86_feature_detected!("sse2") {
                // SAFETY: SSE2 is available and 16 candidates fit.
                return unsafe { self.simd::<REVERSE>(data, count - 16) };
            }
        }
        let hit = |pos: usize| {
            let matched =
                self.matches(data[pos], 0) && (!self.pair || self.matches(data[pos + 1], 1));
            matched != self.negate
        };
        if REVERSE {
            (0..count).rposition(hit)
        } else {
            (0..count).position(hit)
        }
    }

    /// Search complete Noodle keys in address order. Continue gives the
    /// first unprocessed start for the regular multi-hit NEON loop.
    #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
    #[inline]
    pub(crate) fn scan_sparse_keys<const PAIR: bool>(
        data: &[u8],
        key: [u8; 2],
        mask: [u8; 2],
        mut report: impl FnMut(usize) -> bool,
    ) -> std::ops::ControlFlow<bool, usize> {
        use std::ops::ControlFlow::{Break, Continue};
        // One NEON iteration checks 64 starts. Avoid the SVE setup for
        // shorter slices, including a partial pair at the end.
        const GROUP: usize = 64;
        let minimum = GROUP + usize::from(PAIR);
        if data.len() < minimum || !std::arch::is_aarch64_feature_detected!("sve") {
            return Continue(0);
        }
        let mut base = 0;
        while data.len() - base >= minimum {
            // SAFETY: SVE is available. The predicated second load in
            // pair mode excludes the last byte as a potential start.
            let next =
                unsafe { super::sve::literal::<false>(&data[base..], key, mask, PAIR, false) };
            let Some(gap) = next else {
                return Break(false);
            };
            // Once two candidates are close, use the NEON lane mask to
            // visit the second and all subsequent hits in batches.
            if base != 0 && gap < GROUP {
                return Continue(base + gap);
            }
            base += gap;
            if report(base) {
                return Break(true);
            }
            base += 1; // Adjacent pairs may overlap.
        }
        Continue(base)
    }

    /// Scan a Noodle key with AVX2 or AVX-512BW when the target and candidate count allow it.
    /// Returning None leaves short buffers and baseline CPUs on the SSE2 loop.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[inline]
    pub(crate) fn scan_keys<const PAIR: bool>(
        data: &[u8],
        key: [u8; 2],
        mask: [u8; 2],
        report: impl FnMut(usize) -> bool,
    ) -> Option<bool> {
        #[cfg(target_arch = "x86_64")]
        if data.len() >= 512 + usize::from(PAIR) && std::arch::is_x86_feature_detected!("avx512bw")
        {
            // SAFETY: AVX-512BW is available with 512 complete candidates.
            let stop = unsafe {
                if PAIR && mask == [0xff; 2] {
                    super::avx512::exact_pairs(data, key, report)
                } else {
                    super::avx512::literal::<false>(data, key, mask, PAIR, false, report)
                }
            };
            return Some(stop.is_some());
        }
        if data.len() < 32 + usize::from(PAIR) || !std::arch::is_x86_feature_detected!("avx2") {
            return None;
        }
        // SAFETY: the slice holds at least 32 candidates and AVX2 was detected.
        let stop = unsafe {
            if PAIR && mask == [0xff; 2] {
                super::avx2::exact_pairs(data, key, report)
            } else {
                super::avx2::literal::<false>(data, key, mask, PAIR, false, report)
            }
        };
        Some(stop.is_some())
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "x86", target_arch = "x86_64"))]
    #[cfg_attr(target_arch = "aarch64", target_feature(enable = "neon"))]
    #[cfg_attr(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature(enable = "sse2")
    )]
    unsafe fn simd<const REVERSE: bool>(&self, data: &[u8], last: usize) -> Option<usize> {
        // SAFETY: last excludes a partial pair. Every block starts at
        // or before last, leaving a seventeenth byte when pair is true.
        #[cfg(target_arch = "aarch64")]
        let block = |pos: usize| unsafe {
            use std::arch::aarch64::*;
            let select = |i: usize| {
                let input = vld1q_u8(data.as_ptr().add(pos + i));
                vceqq_u8(
                    vandq_u8(input, vdupq_n_u8(self.mask[i])),
                    vdupq_n_u8(self.value[i]),
                )
            };
            let mut hits = select(0);
            if self.pair {
                hits = vandq_u8(hits, select(1));
            }
            hits
        };
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        let block = |pos: usize| unsafe {
            use super::x86::*;
            let select = |i: usize| {
                let input = _mm_loadu_si128(data.as_ptr().add(pos + i).cast());
                _mm_cmpeq_epi8(
                    _mm_and_si128(input, _mm_set1_epi8(self.mask[i] as i8)),
                    _mm_set1_epi8(self.value[i] as i8),
                )
            };
            let mut hits = select(0);
            if self.pair {
                hits = _mm_and_si128(hits, select(1));
            }
            hits
        };
        // SAFETY: the caller established SSE2 or NEON availability.
        let done = unsafe {
            if self.negate {
                super::skip_groups::<true, REVERSE>(last + 16, block)
            } else {
                super::skip_groups::<false, REVERSE>(last + 16, block)
            }
        };
        if done == last + 16 {
            return None;
        }
        let mut pos = if REVERSE {
            last.saturating_sub(done)
        } else {
            done.min(last)
        };

        loop {
            // SAFETY: pos is no greater than last. The second load occurs
            // only when a seventeenth byte is present.
            #[cfg(target_arch = "aarch64")]
            unsafe {
                use std::arch::aarch64::*;
                let mut hits = block(pos);
                if self.negate {
                    hits = vmvnq_u8(hits);
                }
                let lanes =
                    vld1q_u8([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16].as_ptr());
                if REVERSE {
                    let lane = vmaxvq_u8(vandq_u8(lanes, hits));
                    if lane != 0 {
                        return Some(pos + lane as usize - 1);
                    }
                } else {
                    let lane = vminvq_u8(vorrq_u8(lanes, vmvnq_u8(hits)));
                    if lane != 255 {
                        return Some(pos + lane as usize - 1);
                    }
                }
            }
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            {
                use super::x86::*;
                let hits = block(pos);
                let mut bits = _mm_movemask_epi8(hits) as u16;
                if self.negate {
                    bits = !bits;
                }
                if bits != 0 {
                    let lane = if REVERSE {
                        15 - bits.leading_zeros()
                    } else {
                        bits.trailing_zeros()
                    };
                    return Some(pos + lane as usize);
                }
            }
            if REVERSE {
                if pos == 0 {
                    return None;
                }
                pos = pos.saturating_sub(16);
            } else {
                if pos == last {
                    return None;
                }
                pos = (pos + 16).min(last);
            }
        }
    }
}
