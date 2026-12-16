// Copyright (c) 2015-2017, Intel Corporation
// Copyright (c) 2020-2023, VectorCamp PC
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

use std::collections::BTreeMap;

/// A Vectorscan double Shufti mask. Each of the eight bits in a table
/// entry rejects one bucket. A literal can match whenever a bit survives
/// the four nibble lookups for two adjacent bytes.
#[derive(Clone, Debug)]
pub struct DoubleShufti {
    pub(crate) tables: [[u8; 16]; 4],
}

impl DoubleShufti {
    /// Compile a mixture of one- and two-byte literals. Returns `None` if
    /// more than eight buckets remain after merging compatible nibbles.
    pub fn new(singles: &[u8], pairs: &[[u8; 2]]) -> Option<Self> {
        // shuftiBuildDoubleMasks in src/nfa/shufticompile.cpp. One-byte
        // patterns accept every value of both nibbles in byte two.
        let mut masks: Vec<[u16; 4]> = pairs
            .iter()
            .map(|&[a, b]| [1 << (a & 15), 1 << (a >> 4), 1 << (b & 15), 1 << (b >> 4)])
            .collect();
        masks.extend(
            singles
                .iter()
                .map(|&a| [1 << (a & 15), 1 << (a >> 4), !0, !0]),
        );
        for i in 0..4 {
            let mut merged = BTreeMap::new();
            for mask in masks {
                let mut key = mask;
                key[i] = 0;
                merged.entry(key).or_insert(key)[i] |= mask[i];
            }
            masks = merged.into_values().collect();
        }
        if masks.len() > 8 {
            return None;
        }
        let mut tables = [[u8::MAX; 16]; 4];
        for (bucket, mask) in masks.iter().enumerate() {
            for (table, &nibbles) in tables.iter_mut().zip(mask) {
                for (nibble, reject) in table.iter_mut().enumerate() {
                    if nibbles & (1 << nibble) != 0 {
                        *reject &= !(1 << bucket);
                    }
                }
            }
        }
        Some(Self { tables })
    }

    #[inline]
    fn reject(&self, b: u8, offset: usize) -> u8 {
        self.tables[offset][(b & 15) as usize] | self.tables[offset + 1][(b >> 4) as usize]
    }

    /// Return the start of the first candidate. A possible first byte at
    /// the end of a chunk counts as a candidate for the next chunk.
    pub fn find(&self, data: &[u8]) -> Option<usize> {
        self.complete::<false>(data, |_| true)
            .or_else(|| self.last(data))
    }

    /// Iterate complete adjacent pairs, including overlaps. A final lone
    /// byte can be the start of a candidate for find(), but is never a pair.
    pub(crate) fn scan_pairs(&self, data: &[u8], report: impl FnMut(usize) -> bool) -> bool {
        self.complete::<true>(data, report).is_some()
    }

    #[inline]
    fn complete<const ALL: bool>(
        &self,
        data: &[u8],
        mut report: impl FnMut(usize) -> bool,
    ) -> Option<usize> {
        if data.len() > 16 {
            #[cfg(target_arch = "aarch64")]
            if cfg!(target_endian = "little") && std::arch::is_aarch64_feature_detected!("neon") {
                // SAFETY: NEON available, at least 17 bytes are readable.
                return unsafe { self.simd::<ALL>(data, report) };
            }
            #[cfg(target_arch = "x86_64")]
            if data.len() > 128 && std::arch::is_x86_feature_detected!("avx512bw") {
                // SAFETY: AVX-512BW is available and 64 pairs fit.
                return unsafe { super::avx512::pairs(self, data, report) };
            }
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            if data.len() > 32 && std::arch::is_x86_feature_detected!("avx2") {
                // SAFETY: AVX2 is available and at least 32 full pairs fit.
                return unsafe { super::avx2::pairs(self, data, report) };
            }
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            if std::arch::is_x86_feature_detected!("ssse3") {
                // SAFETY: SSSE3 available, at least 17 bytes are readable.
                return unsafe { self.simd::<ALL>(data, report) };
            }
        }
        data.windows(2)
            .enumerate()
            .position(|(i, w)| (self.reject(w[0], 0) | self.reject(w[1], 2) != 255) && report(i))
    }

    fn last(&self, data: &[u8]) -> Option<usize> {
        let &b = data.last()?;
        (self.reject(b, 0) != 255).then(|| data.len() - 1)
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "x86", target_arch = "x86_64"))]
    #[cfg_attr(target_arch = "aarch64", target_feature(enable = "neon"))]
    #[cfg_attr(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature(enable = "ssse3")
    )]
    #[inline]
    #[allow(unused_unsafe)] // SIMD arithmetic was still unsafe on the MSRV.
    unsafe fn simd<const ALL: bool>(
        &self,
        data: &[u8],
        mut report: impl FnMut(usize) -> bool,
    ) -> Option<usize> {
        // The final vector overlaps its predecessor. The two loads below
        // differ by one byte and always cover precisely 17 in-bounds bytes.
        let last = data.len() - 17;
        let rejects = |pos: usize| {
            assert!(pos <= last);
            // SAFETY: pos <= last and all four tables are 16 bytes.
            #[cfg(target_arch = "aarch64")]
            unsafe {
                use std::arch::aarch64::*;
                let reject = |offset: usize| {
                    let x = vld1q_u8(data.as_ptr().add(pos + offset));
                    let lo = vld1q_u8(self.tables[2 * offset].as_ptr());
                    let hi = vld1q_u8(self.tables[2 * offset + 1].as_ptr());
                    vorrq_u8(
                        vqtbl1q_u8(lo, vandq_u8(x, vdupq_n_u8(15))),
                        vqtbl1q_u8(hi, vshrq_n_u8::<4>(x)),
                    )
                };
                vorrq_u8(reject(0), reject(1))
            }
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            unsafe {
                use super::x86::*;
                let reject = |offset: usize| {
                    let x = _mm_loadu_si128(data.as_ptr().add(pos + offset).cast());
                    let lo = _mm_loadu_si128(self.tables[2 * offset].as_ptr().cast());
                    let hi = _mm_loadu_si128(self.tables[2 * offset + 1].as_ptr().cast());
                    let nibble = _mm_set1_epi8(15);
                    _mm_or_si128(
                        _mm_shuffle_epi8(lo, _mm_and_si128(x, nibble)),
                        _mm_shuffle_epi8(hi, _mm_and_si128(_mm_srli_epi16::<4>(x), nibble)),
                    )
                };
                _mm_or_si128(reject(0), reject(1))
            }
        };
        // SAFETY: the active target feature is enabled for this function.
        #[cfg(target_arch = "aarch64")]
        let lanes = |reject| unsafe {
            use std::arch::aarch64::*;
            let misses = vceqq_u8(reject, vdupq_n_u8(255));
            // Retain one bit in each nibble to enumerate all hit lanes.
            let lanes = vshrn_n_u16::<4>(vreinterpretq_u16_u8(vmvnq_u8(misses)));
            let mask = u64::from_le(vget_lane_u64::<0>(vreinterpret_u64_u8(lanes)));
            mask & 0x1111_1111_1111_1111
        };
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        let lanes = |reject| unsafe {
            use super::x86::*;
            let misses = _mm_cmpeq_epi8(reject, _mm_set1_epi8(-1));
            u64::from(!(_mm_movemask_epi8(misses) as u16))
        };
        let step = if cfg!(target_arch = "aarch64") { 4 } else { 1 };
        let mut emit = |pos: usize, mut hits: u64| {
            while hits != 0 {
                let index = pos + hits.trailing_zeros() as usize / step;
                if report(index) {
                    return Some(index);
                }
                hits &= hits - 1;
            }
            None
        };
        let mut pos = 0;
        if ALL {
            // Four independent lookups keep the nibble shuffles in flight.
            // A single branch skips a group with no candidates.
            while data.len() - pos > 64 {
                let a = rejects(pos);
                let b = rejects(pos + 16);
                let c = rejects(pos + 32);
                let d = rejects(pos + 48);
                // A group can be skipped iff every rejection bit is set
                // in every vector. Only extract individual masks on a hit.
                #[cfg(target_arch = "aarch64")]
                let any = unsafe {
                    use std::arch::aarch64::*;
                    vminvq_u8(vandq_u8(vandq_u8(a, b), vandq_u8(c, d))) != 255
                };
                #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
                let any = unsafe {
                    use super::x86::*;
                    lanes(_mm_and_si128(_mm_and_si128(a, b), _mm_and_si128(c, d))) != 0
                };
                if any {
                    for (off, mask) in [(0, a), (16, b), (32, c), (48, d)] {
                        if let Some(hit) = emit(pos + off, lanes(mask)) {
                            return Some(hit);
                        }
                    }
                }
                pos += 64;
            }
        }
        while pos <= last {
            if let Some(hit) = emit(pos, lanes(rejects(pos))) {
                return Some(hit);
            }
            pos += 16;
        }
        if pos < data.len() - 1 {
            return emit(
                last,
                lanes(rejects(last)) & (!0u64 << ((pos - last) * step)),
            );
        }
        None
    }
}
