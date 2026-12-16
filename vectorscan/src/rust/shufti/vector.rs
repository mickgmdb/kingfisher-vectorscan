// Copyright (c) 2015-2017, Intel Corporation
// Copyright (c) 2020-2023, VectorCamp PC
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Byte masks and lane operations from util/simd_utils.h and SuperVector.
//! Fixed arrays keep the compiler free to vectorize for the current target.

use std::ops::{BitAnd, BitOr, BitXor, Not};

/// A packed byte vector. Byte zero contains bit zero. Packed word shifts
/// operate on little-endian words, and shuffles stay in 16-byte lanes.
#[repr(transparent)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ByteVector<const N: usize>(pub [u8; N]);

impl<const N: usize> ByteVector<N> {
    /// Load up to N bytes, zeroing remaining lanes.
    pub fn load(input: &[u8]) -> Self {
        let n = input.len().min(N);
        let mut bytes = [0; N];
        bytes[..n].copy_from_slice(&input[..n]);
        Self(bytes)
    }

    /// Copy data into the vector at a given lane. All bytes preceding
    /// the start or extending beyond the end of the input are zero.
    pub fn load_window(input: &[u8], start: usize) -> Self {
        let mut bytes = [0; N];
        if start < N {
            let n = input.len().min(N - start);
            bytes[start..start + n].copy_from_slice(&input[..n]);
        }
        Self(bytes)
    }

    /// Rose lookaround mask check. For each valid lane, require a masked
    /// equality unless the corresponding bit requests a negated comparison.
    /// The valid and negated bitsets describe up to 64 lanes.
    pub fn validate(self, valid: u64, mask: Self, expected: Self, negated: u64) -> bool {
        let mismatches = (!(self & mask).equal(expected)).movemask();
        let relevant = if N >= 64 {
            valid
        } else {
            valid & ((1u64 << N) - 1)
        };
        (mismatches ^ negated) & relevant == 0
    }

    /// Write as many lanes as fit in the output slice.
    pub fn store(self, output: &mut [u8]) {
        let n = output.len().min(N);
        output[..n].copy_from_slice(&self.0[..n]);
    }

    /// Fill every lane with the same byte.
    pub const fn splat(byte: u8) -> Self {
        Self([byte; N])
    }

    /// Repeat a 128-bit block across the vector, truncating the last copy
    /// if the vector length is not a multiple of sixteen.
    pub fn broadcast_128(block: [u8; 16]) -> Self {
        Self(std::array::from_fn(|i| block[i % 16]))
    }

    /// Test the given bit, returning false for an out-of-range index.
    pub fn test(&self, bit: usize) -> bool {
        self.0
            .get(bit / 8)
            .is_some_and(|b| b & (1 << (bit & 7)) != 0)
    }

    /// Replace one bit. Panics for an out-of-range index.
    pub fn set(&mut self, bit: usize, value: bool) {
        let mask = 1 << (bit & 7);
        let byte = &mut self.0[bit / 8];
        *byte = (*byte & !mask) | if value { mask } else { 0 };
    }

    /// Pack the high bits of up to 64 bytes into a single word.
    pub fn movemask(self) -> u64 {
        self.0
            .into_iter()
            .take(64)
            .enumerate()
            .fold(0, |m, (i, b)| m | ((b as u64 >> 7) << i))
    }

    /// One bit for each differing 32-bit word, starting with the low word.
    pub fn differences32(self, other: Self) -> u64 {
        self.0
            .chunks(4)
            .zip(other.0.chunks(4))
            .take(64)
            .enumerate()
            .fold(0, |m, (i, (a, b))| m | (u64::from(a != b) << i))
    }

    /// Like Vectorscan diffrich64, keep the bit at each differing 64-bit
    /// word's first 32-bit lane so both widths share a common bit index.
    pub fn differences64(self, other: Self) -> u64 {
        let bits = self.differences32(other);
        (bits | (bits >> 1)) & 0x5555_5555_5555_5555
    }

    /// Apply a binary operation independently to corresponding byte lanes.
    pub fn zip(self, other: Self, f: impl Fn(u8, u8) -> u8) -> Self {
        Self(std::array::from_fn(|i| f(self.0[i], other.0[i])))
    }

    /// Set each matching byte to 0xff and each differing byte to zero.
    pub fn equal(self, other: Self) -> Self {
        self.zip(other, |a, b| if a == b { 255 } else { 0 })
    }

    /// Shift bytes by a signed count. Positive counts move bytes to higher
    /// positions. Positions outside the input are filled with zero.
    pub fn shift_bytes(self, count: i32) -> Self {
        let mut out = [0; N];
        let n = (count.unsigned_abs() as usize).min(N);
        if count < 0 {
            out[..N - n].copy_from_slice(&self.0[n..]);
        } else {
            out[n..].copy_from_slice(&self.0[..N - n]);
        }
        Self(out)
    }

    /// Shift each 128-bit lane by the signed byte count independently.
    pub fn shift128(mut self, count: i32) -> Self {
        for lane in self.0.chunks_mut(16) {
            ByteVector::<16>::load(lane).shift_bytes(count).store(lane);
        }
        self
    }

    /// Shift each 32-bit word independently. A negative count shifts right.
    pub fn shift32(mut self, count: i32) -> Self {
        for lane in self.0.as_chunks_mut::<4>().0 {
            let x = u32::from_le_bytes(*lane);
            let y = if count < 0 {
                x.checked_shr(count.unsigned_abs())
            } else {
                x.checked_shl(count as u32)
            };
            lane.copy_from_slice(&y.unwrap_or(0).to_le_bytes());
        }
        self
    }

    /// Shift each 64-bit word independently. A negative count shifts right.
    pub fn shift64(mut self, count: i32) -> Self {
        for lane in self.0.as_chunks_mut::<8>().0 {
            let x = u64::from_le_bytes(*lane);
            let y = if count < 0 {
                x.checked_shr(count.unsigned_abs())
            } else {
                x.checked_shl(count as u32)
            };
            lane.copy_from_slice(&y.unwrap_or(0).to_le_bytes());
        }
        self
    }

    /// Extract a window starting at offset in two concatenated vectors.
    pub fn align(self, next: Self, offset: usize) -> Self {
        Self(std::array::from_fn(|i| {
            let j = i.saturating_add(offset);
            if j < N {
                self.0[j]
            } else {
                next.0.get(j - N).copied().unwrap_or(0)
            }
        }))
    }

    /// Gather selected single bits, combining corresponding 16-byte lanes.
    pub fn packed_extract(self, permute: Self, compare: Self) -> u16 {
        let shuffled = self.shuffle(permute);
        let selected = shuffled & !compare;
        selected
            .0
            .iter()
            .enumerate()
            .fold(0, |bits, (i, &b)| bits | (u16::from(b != 0) << (i % 16)))
    }

    /// PSHUFB-compatible lookup within 16-byte lanes. Bit 7 zeroes the
    /// result, otherwise the low nibble selects an entry.
    pub fn shuffle(self, indexes: Self) -> Self {
        let mut out = [0; N];
        for (lane, dst) in out.chunks_mut(16).enumerate() {
            let i = lane * 16;
            #[cfg(target_arch = "aarch64")]
            if dst.len() == 16 && std::arch::is_aarch64_feature_detected!("neon") {
                // SAFETY: this iteration covers a complete in-bounds lane.
                unsafe {
                    use std::arch::aarch64::*;
                    let table = vld1q_u8(self.0.as_ptr().add(i));
                    let index = vld1q_u8(indexes.0.as_ptr().add(i));
                    let masked = vandq_u8(index, vdupq_n_u8(0x8f));
                    vst1q_u8(dst.as_mut_ptr(), vqtbl1q_u8(table, masked));
                }
                continue;
            }
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            if dst.len() == 16 && std::arch::is_x86_feature_detected!("ssse3") {
                // SAFETY: this iteration covers a complete in-bounds lane.
                unsafe {
                    use super::x86::*;
                    let table = _mm_loadu_si128(self.0.as_ptr().add(i).cast());
                    let index = _mm_loadu_si128(indexes.0.as_ptr().add(i).cast());
                    _mm_storeu_si128(dst.as_mut_ptr().cast(), _mm_shuffle_epi8(table, index));
                }
                continue;
            }
            for (j, byte) in dst.iter_mut().enumerate() {
                let index = indexes.0[i + j];
                if index & 128 == 0 {
                    *byte = self.0.get(i + (index & 15) as usize).copied().unwrap_or(0);
                }
            }
        }
        Self(out)
    }
}

impl<const N: usize> BitAnd for ByteVector<N> {
    type Output = Self;
    fn bitand(self, rhs: Self) -> Self {
        self.zip(rhs, |a, b| a & b)
    }
}
impl<const N: usize> BitOr for ByteVector<N> {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        self.zip(rhs, |a, b| a | b)
    }
}
impl<const N: usize> BitXor for ByteVector<N> {
    type Output = Self;
    fn bitxor(self, rhs: Self) -> Self {
        self.zip(rhs, |a, b| a ^ b)
    }
}
impl<const N: usize> Not for ByteVector<N> {
    type Output = Self;
    fn not(self) -> Self {
        Self(self.0.map(|x| !x))
    }
}
