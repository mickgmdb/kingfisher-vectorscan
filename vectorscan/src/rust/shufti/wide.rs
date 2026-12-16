// Copyright (c) 2015-2020, Intel Corporation
// Copyright (c) 2020-2023, VectorCamp PC
// Copyright (c) 2021, Arm Limited
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! The tables used in trufflecompile.cpp and vermicellicompile.cpp on SVE.
//! The scan paths translate the packed tables to the ordinary byte kernels
//! so the same masks can also be used on non-SVE machines.

use super::{bits, ByteVector, DoubleShufti, Shufti};

/// A Truffle byte class indexed by the low five bits of each input byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WideTruffle(pub [u8; 32]);

impl WideTruffle {
    /// Encode a class as a 256-bit wide shuffle table.
    pub fn new(accept: &[bool; 256]) -> Self {
        Self(std::array::from_fn(|low| {
            bits::low_bits(std::array::from_fn(|high| {
                u8::from(accept[high * 32 + low])
            }))
        }))
    }

    /// Test a single byte.
    pub fn contains(&self, byte: u8) -> bool {
        self.0[usize::from(byte & 31)] & (1 << (byte >> 5)) != 0
    }

    /// Convert to two 16-byte shuffle tables for SIMD forward/reverse scans.
    pub fn matcher(&self) -> Shufti {
        // Each original table byte stores eight bits indexed by b[7:5].
        // Interleave the halves to index by b[6:4], selecting the table by b[7].
        let spread = |x: u8| {
            let a = (x | (x << 2)) & 0x33;
            (a | (a << 1)) & 0x55
        };
        let even = ByteVector::<16>::load(&self.0);
        let odd = ByteVector::<16>::load(&self.0[16..]);
        let table = |shift: usize| {
            even.zip(odd, |a, b| {
                spread((a >> shift) & 15) | (spread((b >> shift) & 15) << 1)
            })
            .0
        };
        Shufti {
            lo: table(0),
            hi: table(4),
            truffle: true,
        }
    }
}

/// Up to sixteen individual byte matches in one SVE2 MATCH table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vermicelli16(pub [u8; 16]);

impl Vermicelli16 {
    /// Encode a non-empty class of at most 16 bytes, repeating the first
    /// byte in unused slots.
    pub fn new(accept: &[bool; 256]) -> Option<Self> {
        let mut chars = (0..=255u8).filter(|&b| accept[b as usize]);
        let mut table = [chars.next()?; 16];
        for (i, b) in chars.enumerate() {
            *table.get_mut(i + 1)? = b;
        }
        Some(Self(table))
    }

    /// Obtain a SIMD matcher, optionally for the complementary byte class.
    pub fn matcher(&self, negate: bool) -> Shufti {
        let mut class = [negate; 256];
        for &byte in &self.0 {
            class[byte as usize] = !negate;
        }
        Shufti::new(&class)
    }
}

/// Up to eight two-byte matches stored in a 16-byte table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DoubleVermicelli16(pub [[u8; 2]; 8]);

impl DoubleVermicelli16 {
    /// Encode between one and eight pairs. Unused slots repeat the first pair.
    pub fn new(pairs: &[[u8; 2]]) -> Option<Self> {
        let mut table = [*pairs.first()?; 8];
        table.get_mut(..pairs.len())?.copy_from_slice(pairs);
        Some(Self(table))
    }

    /// Enumerate all spellings admitted by the mask. At most three bits can
    /// be unconstrained, giving eight possible pairs.
    pub fn masked(bytes: [u8; 2], masks: [u8; 2]) -> Option<Self> {
        let mask = u16::from_le_bytes(masks);
        if mask.count_zeros() > 3 {
            return None;
        }
        let fixed = u16::from_le_bytes(bytes) & mask;
        Some(Self(std::array::from_fn(|i| {
            (fixed | bits::deposit(i as u64, u64::from(!mask)) as u16).to_le_bytes()
        })))
    }

    /// First-byte list used for a trailing partial match.
    pub fn firsts(&self) -> [u8; 8] {
        self.0.map(|pair| pair[0])
    }

    /// A double Shufti kernel for scanning the table, including trailing
    /// first-byte candidates at a chunk boundary.
    pub fn matcher(&self) -> DoubleShufti {
        DoubleShufti::new(&[], &self.0).expect("eight pairs require at most eight buckets")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_masks_preserve_every_byte() {
        for byte in 0..=255u8 {
            let mut class = [false; 256];
            class[byte as usize] = true;
            let wide = WideTruffle::new(&class);
            let matcher = wide.matcher();
            let v = Vermicelli16::new(&class).unwrap();
            let pos = v.matcher(false);
            let neg = v.matcher(true);
            for b in 0..=255u8 {
                assert_eq!(wide.contains(b), b == byte);
                assert_eq!(matcher.contains(b), b == byte);
                assert_eq!(pos.contains(b), b == byte);
                assert_eq!(neg.contains(b), b != byte);
            }
        }
        assert!(Vermicelli16::new(&[true; 256]).is_none());
        assert!(Vermicelli16::new(&[false; 256]).is_none());
    }

    #[test]
    fn all_two_byte_masks() {
        let input = 0xb433;
        for mask in 0..=u16::MAX {
            let result = DoubleVermicelli16::masked(u16::to_le_bytes(input), mask.to_le_bytes());
            if mask.count_zeros() > 3 {
                assert!(result.is_none());
                continue;
            }
            let mut pairs = result.unwrap().0.map(u16::from_le_bytes).to_vec();
            pairs.sort_unstable();
            pairs.dedup();
            assert_eq!(pairs.len(), 1 << mask.count_zeros());
            assert!(pairs.iter().all(|&pair| pair & mask == input & mask));
        }
    }
}
