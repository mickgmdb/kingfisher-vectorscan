/*
 * Copyright (c) 2015-2017, Intel Corporation
 * Copyright (c) 2020-2023, VectorCamp PC
 * Copyright (c) 2021, 2023, Arm Limited
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 *  * Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *  * Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *  * Neither the name of Intel Corporation nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

//! Vectorscan byte class and literal acceleration, ported from
//! `src/nfa/{shufti,truffle}compile.cpp`, `shufti_simd.hpp` and the
//! corresponding x86 and Arm `blockSingleMask` implementations. See LICENSE-VECTORSCAN.
//!
//! Shufti maps both nibbles to bitsets. A byte is accepted when those sets
//! intersect. Truffle handles classes that need more than eight buckets.

#[cfg(target_arch = "x86")]
use std::arch::x86;
#[cfg(target_arch = "x86_64")]
use std::arch::x86_64 as x86;

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[path = "shufti/avx2.rs"]
mod avx2;

#[cfg(target_arch = "x86_64")]
#[path = "shufti/avx512.rs"]
mod avx512;

#[path = "shufti/bits.rs"]
pub mod bits;
#[path = "shufti/compare.rs"]
pub(crate) mod compare;
pub use compare::{uppercase32, uppercase64};
#[path = "shufti/double.rs"]
mod double;
#[cfg(any(target_arch = "powerpc64", test))]
#[path = "shufti/power.rs"]
pub(crate) mod power;
#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
#[path = "shufti/sve.rs"]
mod sve;
#[path = "shufti/vector.rs"]
mod vector;
pub use vector::ByteVector;
#[path = "shufti/vermicelli.rs"]
mod vermicelli;
pub use double::DoubleShufti;
pub use vermicelli::Vermicelli;
#[path = "shufti/wide.rs"]
mod wide;
pub use wide::{DoubleVermicelli16, Vermicelli16, WideTruffle};

#[cfg(target_arch = "aarch64")]
type Block = std::arch::aarch64::uint8x16_t;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
type Block = x86::__m128i;

/// Skip groups of four blocks with no selected lanes. The caller must check
/// NEON or SSE2 support and supply an in-bounds block matcher for positions
/// up to count - 16. A nonzero lane indicates membership.
#[cfg(any(target_arch = "aarch64", target_arch = "x86", target_arch = "x86_64"))]
#[inline(always)]
unsafe fn skip_groups<const VERIFY: bool, const REVERSE: bool>(
    count: usize,
    block: impl Fn(usize) -> Block,
) -> usize {
    // Check four independent vectors with a single reduction. A group
    // containing a possible result is resolved in scan order below.
    let mut done = 0;
    while count - done >= 64 {
        let at = if REVERSE { count - done - 64 } else { done };
        let a = block(at);
        let b = block(at + 16);
        let c = block(at + 32);
        let d = block(at + 48);
        #[cfg(target_arch = "aarch64")]
        let selected = unsafe {
            use std::arch::aarch64::*;
            if VERIFY {
                vminvq_u8(vminq_u8(vminq_u8(a, b), vminq_u8(c, d))) == 0
            } else {
                vmaxvq_u8(vorrq_u8(vorrq_u8(a, b), vorrq_u8(c, d))) != 0
            }
        };
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        let selected = unsafe {
            use self::x86::*;
            let hits = if VERIFY {
                _mm_min_epu8(_mm_min_epu8(a, b), _mm_min_epu8(c, d))
            } else {
                _mm_or_si128(_mm_or_si128(a, b), _mm_or_si128(c, d))
            };
            let empty = _mm_movemask_epi8(_mm_cmpeq_epi8(hits, _mm_setzero_si128()));
            if VERIFY {
                empty != 0
            } else {
                empty != 65535
            }
        };
        if selected {
            break;
        }
        done += 64;
    }
    done
}

/// Single-byte class using two 16-byte nibble lookup tables.
#[derive(Clone, Debug)]
pub struct Shufti {
    pub(crate) lo: [u8; 16],
    pub(crate) hi: [u8; 16],
    pub(crate) truffle: bool,
}

impl Shufti {
    /// Compile any byte set, switching to Truffle above eight distinct rows.
    pub fn new(accept: &[bool; 256]) -> Self {
        // shuftiBuildMasks: one bucket per distinct non-empty set of low nibbles.
        let rows: [u16; 16] = std::array::from_fn(|row| {
            u16::from_le_bytes(std::array::from_fn(|half| {
                let start = row * 16 + half * 8;
                bits::low_bits(std::array::from_fn(|i| u8::from(accept[start + i])))
            }))
        });

        let mut lo = [0; 16];
        let mut hi = [0; 16];
        let mut next_bit = 1u8;
        for (i, &row) in rows.iter().enumerate() {
            if row == 0 {
                continue;
            }
            if let Some(prev) = rows[..i].iter().position(|&other| row == other) {
                hi[i] = hi[prev];
                continue;
            }
            if next_bit == 0 {
                return Self::truffle(accept);
            }
            hi[i] = next_bit;
            for (j, bits) in lo.iter_mut().enumerate() {
                if row & (1 << j) != 0 {
                    *bits |= next_bit;
                }
            }
            next_bit <<= 1;
        }
        Self {
            lo,
            hi,
            truffle: false,
        }
    }

    // truffleBuildMasks: the high bit selects the table, bits 4..6 select
    // the bit within a bucket and the low nibble selects the bucket.
    pub(crate) fn truffle(accept: &[bool; 256]) -> Self {
        WideTruffle::new(accept).matcher()
    }

    /// Test membership for a single byte.
    #[inline]
    pub fn contains(&self, byte: u8) -> bool {
        let low = (byte & 15) as usize;
        let high = byte >> 4;
        if self.truffle {
            let table = if byte < 128 { &self.lo } else { &self.hi };
            table[low] & (1 << (high & 7)) != 0
        } else {
            self.lo[low] & self.hi[high as usize] != 0
        }
    }

    /// Return one bit per matching byte, with lane zero in the low bit.
    #[inline]
    pub(crate) fn mask16(&self, bytes: &[u8; 16]) -> u16 {
        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("neon") {
            // SAFETY: NEON is available and both loads cover 16 bytes.
            unsafe {
                use std::arch::aarch64::*;
                let misses = vceqzq_u8(self.block(bytes.as_ptr()));
                let lanes =
                    vld1q_u8([1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128].as_ptr());
                let selected = vbicq_u8(lanes, misses);
                return u16::from_le_bytes([
                    vaddv_u8(vget_low_u8(selected)),
                    vaddv_u8(vget_high_u8(selected)),
                ]);
            }
        }
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        if std::arch::is_x86_feature_detected!("ssse3") {
            // SAFETY: SSSE3 is available and the input is a full block.
            unsafe {
                use self::x86::*;
                let members = self.block(bytes.as_ptr());
                return !(_mm_movemask_epi8(_mm_cmpeq_epi8(members, _mm_setzero_si128())) as u16);
            }
        }
        bytes.iter().enumerate().fold(0u16, |bits, (i, &byte)| {
            bits | (u16::from(self.contains(byte)) << i)
        })
    }
}

/// Outcome of scanning for contiguous runs of a byte class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RunScan {
    Done,
    Stopped,
    Dense(usize),
}

impl Shufti {
    /// Scan `data` for every exclusive end offset preceded by at least `width`
    /// (`16..=32`) consecutive bytes in `self`. Returns `RunScan::Dense(resume)`
    /// if a dense 64-byte all-member run is encountered so callers can switch to
    /// a rolling filter.
    #[inline]
    pub(crate) fn scan_runs(
        &self,
        data: &[u8],
        width: usize,
        mut on_end: impl FnMut(usize) -> bool,
    ) -> RunScan {
        self.scan_runs_dyn(data, width, &mut on_end)
    }

    fn scan_runs_dyn(
        &self,
        data: &[u8],
        width: usize,
        on_end: &mut dyn FnMut(usize) -> bool,
    ) -> RunScan {
        debug_assert!(data.len() >= width && (16..=32).contains(&width));
        #[cfg(target_arch = "x86_64")]
        if data.len() >= 64 && std::arch::is_x86_feature_detected!("avx512bw") {
            // SAFETY: AVX-512BW was detected and `data.len() >= 64`.
            return unsafe { avx512::class_runs(self, data, width, on_end) };
        }
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        if data.len() >= 32 && std::arch::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 was detected and `data.len() >= 32`.
            return unsafe { avx2::class_runs(self, data, width, on_end) };
        }
        #[cfg(target_arch = "aarch64")]
        if data.len() >= 32 && std::arch::is_aarch64_feature_detected!("neon") {
            // SAFETY: NEON was detected and `data.len() >= 32`.
            return unsafe { self.neon_class_runs(data, width, on_end) };
        }
        let extra = width - 16;
        let mut active = 0u64;
        let mut base = 0;
        while base < data.len() {
            let at = base.min(data.len() - 16);
            let found = self.mask16(data[at..at + 16].try_into().unwrap()) >> (base - at);
            active = (active >> 16) | (u64::from(found) << 48);
            if active == u64::MAX && base >= 7 {
                return RunScan::Dense(base - 7);
            }
            if found != 0 {
                let mut runs = active;
                runs &= runs << 1;
                runs &= runs << 2;
                runs &= runs << 4;
                runs &= runs << 8;
                let mut hits = (runs & (runs << extra)) >> 48;
                while hits != 0 {
                    let end = base + hits.trailing_zeros() as usize + 1;
                    if on_end(end) {
                        return RunScan::Stopped;
                    }
                    hits &= hits - 1;
                }
            }
            base += 16;
        }
        RunScan::Done
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon")]
    unsafe fn neon_class_runs(
        &self,
        data: &[u8],
        width: usize,
        mut on_end: impl FnMut(usize) -> bool,
    ) -> RunScan {
        use std::arch::aarch64::*;
        debug_assert!(data.len() >= 32 && (16..=32).contains(&width));
        // SAFETY: NEON is enabled and `at + 32 <= data.len()` on every step.
        unsafe {
            let lo = vld1q_u8(self.lo.as_ptr());
            let hi = vld1q_u8(self.hi.as_ptr());
            let nibble = vdupq_n_u8(15);
            let lanes =
                vld1q_u8([1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128].as_ptr());
            let high_bit = vdupq_n_u8(128);
            let seven = vdupq_n_u8(7);
            let one = vdupq_n_u8(1);
            let extra = width - 16;

            macro_rules! block_mask {
                ($ptr:expr, $truffle:literal) => {{
                    let input = vld1q_u8($ptr);
                    let low = vandq_u8(input, nibble);
                    let high = vshrq_n_u8::<4>(input);
                    let buckets = vqtbl1q_u8(lo, low);
                    let members = if $truffle {
                        let select = vcgeq_u8(input, high_bit);
                        let table = vbslq_u8(select, vqtbl1q_u8(hi, low), buckets);
                        let bit = vandq_u8(high, seven);
                        vandq_u8(table, vshlq_u8(one, vreinterpretq_s8_u8(bit)))
                    } else {
                        vandq_u8(buckets, vqtbl1q_u8(hi, high))
                    };
                    let selected = vbicq_u8(lanes, vceqzq_u8(members));
                    u16::from_le_bytes([
                        vaddv_u8(vget_low_u8(selected)),
                        vaddv_u8(vget_high_u8(selected)),
                    ])
                }};
            }

            macro_rules! loop_body {
                ($truffle:literal) => {{
                    let mut prev = 0u32;
                    let mut base = 0usize;
                    while base < data.len() {
                        let at = base.min(data.len() - 32);
                        let ptr = data.as_ptr().add(at);
                        let m0 = block_mask!(ptr, $truffle);
                        let m1 = block_mask!(ptr.add(16), $truffle);
                        let raw = u32::from(m0) | (u32::from(m1) << 16);
                        let found = raw >> (base - at);
                        let w = (u64::from(found) << 32) | u64::from(prev);
                        if w == u64::MAX && base >= 7 {
                            return RunScan::Dense(base - 7);
                        }
                        if found != 0 {
                            let mut runs = w;
                            runs &= runs << 1;
                            runs &= runs << 2;
                            runs &= runs << 4;
                            runs &= runs << 8;
                            let mut hits = (runs & (runs << extra)) >> 32;
                            while hits != 0 {
                                let end = base + hits.trailing_zeros() as usize + 1;
                                if on_end(end) {
                                    return RunScan::Stopped;
                                }
                                hits &= hits - 1;
                            }
                        }
                        prev = found;
                        base += 32;
                    }
                    RunScan::Done
                }};
            }

            if self.truffle {
                loop_body!(true)
            } else {
                loop_body!(false)
            }
        }
    }

    /// Return true if every byte belongs to this class.
    #[inline]
    pub fn all(&self, bytes: &[u8]) -> bool {
        self.search::<true, false>(bytes).is_none()
    }

    /// Offset of the first byte outside this class, including the exact
    /// lane of a partial or overlapping final SIMD block.
    #[inline]
    pub(crate) fn find_nonmember(&self, bytes: &[u8]) -> Option<usize> {
        self.search::<true, false>(bytes)
    }

    /// Return the first matching offset.
    #[inline]
    pub fn find(&self, bytes: &[u8]) -> Option<usize> {
        self.search::<false, false>(bytes)
    }

    /// Return the last matching offset.
    #[inline]
    pub fn rfind(&self, bytes: &[u8]) -> Option<usize> {
        self.search::<false, true>(bytes)
    }

    /// Start of the first contiguous run of at least `min` accepted bytes.
    /// A rejection rules out every start up to and including that byte.
    #[inline]
    pub fn first_run(&self, data: &[u8], min: usize) -> Option<usize> {
        if min == 0 {
            return Some(0);
        }
        if min == 1 {
            return self.find(data);
        }
        let last = data.len().checked_sub(min)?;
        let mut pos = 0;
        // Any of the next min - 15 candidate windows contains this
        // complete vector. A single rejecting lane rules them all out,
        // without locating the rejection or testing intervening bytes.
        #[cfg(target_arch = "aarch64")]
        if min >= 64 {
            while pos <= last {
                let end = pos + min;
                if self.all(&data[end - 16..end]) {
                    break;
                }
                pos += min - 15;
            }
        }
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        if min >= 64 && std::arch::is_x86_feature_detected!("ssse3") {
            // SAFETY: SSSE3 is available, min >= 16 and min <= data.len().
            pos = unsafe { self.skip_short_runs(data, min) };
        }
        while pos <= last {
            if !self.contains(data[pos + min - 1]) {
                pos += min;
                continue;
            }
            let Some(miss) = self.search::<true, true>(&data[pos..pos + min - 1]) else {
                return Some(pos);
            };
            pos += miss + 1;
        }
        None
    }

    // Check CPU features once for the complete sequence of probes.
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[target_feature(enable = "ssse3")]
    unsafe fn skip_short_runs(&self, data: &[u8], min: usize) -> usize {
        use self::x86::*;
        let mut pos = 0;
        while pos <= data.len() - min {
            // SAFETY: min >= 16. Every block ends at or before data.len().
            let accepted = unsafe {
                let mask = self.block(data.as_ptr().add(pos + min - 16));
                _mm_movemask_epi8(_mm_cmpeq_epi8(mask, _mm_setzero_si128())) == 0
            };
            if accepted {
                break;
            }
            pos += min - 15;
        }
        pos
    }

    #[inline]
    fn search<const VERIFY: bool, const REVERSE: bool>(&self, bytes: &[u8]) -> Option<usize> {
        if bytes.len() >= 16 {
            #[cfg(all(target_arch = "aarch64", target_os = "linux"))]
            if bytes.len() >= 64 && std::arch::is_aarch64_feature_detected!("sve") {
                // SAFETY: SVE was detected. The kernel predicates its tail load.
                return unsafe { sve::search::<VERIFY, REVERSE>(self, bytes) };
            }
            #[cfg(target_arch = "aarch64")]
            if std::arch::is_aarch64_feature_detected!("neon") {
                // SAFETY: NEON was detected and there is a full block.
                return unsafe { self.simd::<VERIFY, REVERSE>(bytes) };
            }
            #[cfg(target_arch = "x86_64")]
            if bytes.len() >= 128 && std::arch::is_x86_feature_detected!("avx512bw") {
                // SAFETY: AVX-512BW is available and 64 bytes fit.
                return unsafe { avx512::class::<VERIFY, REVERSE>(self, bytes) };
            }
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            if bytes.len() >= 32 && std::arch::is_x86_feature_detected!("avx2") {
                // SAFETY: AVX2 is available, with a complete 32-byte vector.
                return unsafe { avx2::class::<VERIFY, REVERSE>(self, bytes) };
            }
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            if std::arch::is_x86_feature_detected!("ssse3") {
                // SAFETY: SSSE3 was detected and there is a full block.
                return unsafe { self.simd::<VERIFY, REVERSE>(bytes) };
            }
        }
        let selected = |&b: &u8| self.contains(b) != VERIFY;
        if REVERSE {
            bytes.iter().rposition(selected)
        } else {
            bytes.iter().position(selected)
        }
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "x86", target_arch = "x86_64"))]
    #[cfg_attr(target_arch = "aarch64", target_feature(enable = "neon"))]
    #[cfg_attr(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature(enable = "ssse3")
    )]
    #[inline]
    unsafe fn block(&self, input: *const u8) -> Block {
        // SAFETY: callers supply at least 16 readable bytes. Each mask
        // occupies 16 bytes and the caller checked SIMD capability.
        #[cfg(target_arch = "aarch64")]
        unsafe {
            use std::arch::aarch64::*;
            let input = vld1q_u8(input);
            let lo = vld1q_u8(self.lo.as_ptr());
            let hi = vld1q_u8(self.hi.as_ptr());
            let low = vandq_u8(input, vdupq_n_u8(15));
            let high = vshrq_n_u8::<4>(input);
            let buckets = vqtbl1q_u8(lo, low);
            if self.truffle {
                let select = vcgeq_u8(input, vdupq_n_u8(128));
                let table = vbslq_u8(select, vqtbl1q_u8(hi, low), buckets);
                let bit = vandq_u8(high, vdupq_n_u8(7));
                vandq_u8(table, vshlq_u8(vdupq_n_u8(1), vreinterpretq_s8_u8(bit)))
            } else {
                vandq_u8(buckets, vqtbl1q_u8(hi, high))
            }
        }
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        unsafe {
            use self::x86::*;
            let input = _mm_loadu_si128(input.cast());
            let lo = _mm_loadu_si128(self.lo.as_ptr().cast());
            let hi = _mm_loadu_si128(self.hi.as_ptr().cast());
            let nibble = _mm_set1_epi8(15);
            let high = _mm_and_si128(_mm_srli_epi16::<4>(input), nibble);
            if self.truffle {
                // PSHUFB returns zero when the index has bit 7 set.
                let other = _mm_xor_si128(input, _mm_set1_epi8(i8::MIN));
                let table = _mm_or_si128(_mm_shuffle_epi8(lo, input), _mm_shuffle_epi8(hi, other));
                let bits = _mm_set1_epi64x(0x8040201008040201u64 as i64);
                _mm_and_si128(table, _mm_shuffle_epi8(bits, high))
            } else {
                let low = _mm_and_si128(input, nibble);
                _mm_and_si128(_mm_shuffle_epi8(lo, low), _mm_shuffle_epi8(hi, high))
            }
        }
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "x86", target_arch = "x86_64"))]
    #[cfg_attr(target_arch = "aarch64", target_feature(enable = "neon"))]
    #[cfg_attr(
        any(target_arch = "x86", target_arch = "x86_64"),
        target_feature(enable = "ssse3")
    )]
    #[inline]
    unsafe fn simd<const VERIFY: bool, const REVERSE: bool>(&self, bytes: &[u8]) -> Option<usize> {
        // As in shuftiExecReal, a partial tail is checked by overlapping the
        // last full block. A repeated lane cannot change the first hit.
        let last = bytes.len() - 16;
        // SAFETY: pos <= last, leaving at least 16 bytes for the load.
        let block = |pos: usize| unsafe { self.block(bytes.as_ptr().add(pos)) };
        // SAFETY: the block closure accepts all complete vectors in bytes.
        let done = unsafe { skip_groups::<VERIFY, REVERSE>(bytes.len(), block) };
        if done == bytes.len() {
            return None;
        }
        let mut pos = if REVERSE {
            last.saturating_sub(done)
        } else {
            done.min(last)
        };

        loop {
            // SAFETY: pos <= last and the caller checked CPU features.
            #[cfg(target_arch = "aarch64")]
            unsafe {
                use std::arch::aarch64::*;
                let hits = block(pos);
                if REVERSE {
                    // Number each lane 1..16. Zero then denotes no selected lane.
                    let lanes =
                        vld1q_u8([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16].as_ptr());
                    let misses = vceqzq_u8(hits);
                    let selected = if VERIFY {
                        vandq_u8(lanes, misses)
                    } else {
                        vbicq_u8(lanes, misses)
                    };
                    let index = vmaxvq_u8(selected);
                    if index != 0 {
                        return Some(pos + index as usize - 1);
                    }
                } else {
                    // Give non-matching lanes index 255, then take the minimum.
                    let lanes =
                        vld1q_u8([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15].as_ptr());
                    let misses = vceqzq_u8(hits);
                    let index = vminvq_u8(if VERIFY {
                        vornq_u8(lanes, misses)
                    } else {
                        vorrq_u8(lanes, misses)
                    });
                    if index != 255 {
                        return Some(pos + index as usize);
                    }
                }
            }

            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            {
                use self::x86::*;
                let hits = block(pos);
                let misses = _mm_movemask_epi8(_mm_cmpeq_epi8(hits, _mm_setzero_si128())) as u16;
                let selected = if VERIFY { misses } else { !misses };
                if selected != 0 {
                    let lane = if REVERSE {
                        15 - selected.leading_zeros()
                    } else {
                        selected.trailing_zeros()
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

#[cfg(test)]
mod tests {
    use super::*;

    fn check(accept: &[bool; 256], data: &[u8]) {
        let class = Shufti::new(accept);
        for byte in 0..=255u8 {
            let yes = accept[byte as usize];
            assert_eq!(class.contains(byte), yes);
            // Homogeneous blocks exercise every bit of both lookup tables.
            assert_eq!(class.all(&[byte; 16]), yes);
            assert_eq!(class.find(&[byte; 16]), yes.then_some(0));
        }
        for offset in 0..16 {
            for len in 0..=128 {
                let bytes = &data[offset..offset + len];
                assert_eq!(class.all(bytes), bytes.iter().all(|&b| accept[b as usize]));
                assert_eq!(
                    class.find_nonmember(bytes),
                    bytes.iter().position(|&b| !accept[b as usize])
                );
                assert_eq!(
                    class.find(bytes),
                    bytes.iter().position(|&b| accept[b as usize])
                );
            }
        }
    }

    #[test]
    fn first_rejection_in_every_lane_and_tail() {
        let class = Shufti::new(&std::array::from_fn(|b| b != b'!' as usize));
        for n in [15, 16, 17, 31, 32, 33, 63, 64, 65, 129] {
            let mut data = vec![b'a'; n];
            assert_eq!(class.find_nonmember(&data), None);
            for i in 0..n {
                data[i] = b'!';
                assert_eq!(class.find_nonmember(&data), Some(i));
                data[i] = b'a';
            }
        }
    }

    #[test]
    fn forward_and_reverse_run_search() {
        let mut data = [b'a'; 260];
        let class = Shufti::new(&std::array::from_fn(|i| i == b'a' as usize));
        for step in [0, 1, 8, 15, 16, 17, 31, 32, 63, 128] {
            if step != 0 {
                data.iter_mut().step_by(step).for_each(|b| *b = b'.');
            }
            for shift in 0..16 {
                let input = &data[shift..data.len() - shift];
                assert_eq!(
                    class.search::<false, true>(input),
                    input.iter().rposition(|&b| b == b'a')
                );
                for min in [
                    1, 2, 7, 14, 15, 16, 17, 18, 30, 31, 32, 33, 63, 64, 129, 261,
                ] {
                    assert_eq!(
                        class.first_run(input, min),
                        input
                            .windows(min)
                            .position(|w| w.iter().all(|&b| b == b'a'))
                    );
                }
                assert_eq!(class.first_run(input, 0), Some(0));
            }
            data.fill(b'a');
        }
    }

    #[test]
    fn sampled_run_windows_preserve_first_start() {
        let letters = Shufti::new(&std::array::from_fn(|i| (i as u8).is_ascii_lowercase()));
        for width in [63, 64, 65, 72, 127, 128, 129] {
            let mut input = vec![b'.'; 5 * width];
            for start in 0..=input.len() - width {
                input[start..start + width].fill(b'a');
                assert_eq!(letters.first_run(&input, width), Some(start));
                input[start..start + width].fill(b'.');
            }
            // An accepted vector alone does not prove the whole run.
            input[width - 16..width].fill(b'a');
            assert_eq!(letters.first_run(&input, width), None);
        }
    }

    #[test]
    fn byte_classes_match_their_truth_tables() {
        let mut state = 1u32;
        let mut random = || {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            (state >> 24) as u8
        };
        let data: [u8; 144] = std::array::from_fn(|_| random());
        check(&[true; 256], &data);
        check(&[false; 256], &data);
        check(
            &std::array::from_fn(|i| (i as u8).is_ascii_alphanumeric()),
            &data,
        );
        for _ in 0..8 {
            check(&std::array::from_fn(|_| random() < 128), &data);
            check(&std::array::from_fn(|i| i < 128 && random() < 128), &data);
        }
    }

    #[test]
    fn exactly_eight_distinct_rows_fit_shufti() {
        for buckets in 8..=9 {
            let accept = std::array::from_fn(|i| (i >> 4) % buckets == (i & 15));
            let class = Shufti::new(&accept);
            assert_eq!(class.truffle, buckets == 9);
            for offset in 0..96 {
                let mut data = [1; 96];
                data[offset] = 0;
                assert_eq!(class.find(&data), Some(offset));
                let mut data = [0; 96];
                data[offset] = 1;
                assert!(!class.all(&data));
            }
        }
    }

    #[test]
    fn unaligned_tail() {
        let class = Shufti::new(&std::array::from_fn(|i| (i as u8).is_ascii_alphanumeric()));
        let mut data = *b"!a9B2c7D4e1F8g3H6i5J0k2L7!";
        assert!(class.all(&data[1..25]));
        data[24] = b'_';
        assert!(!class.all(&data[1..25]));
        assert_eq!(class.find(&data[24..]), None);
    }
}

#[cfg(test)]
#[path = "shufti/tests.rs"]
mod differential;
