// Copyright (c) 2015-2017, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Bit selection, state packing and ordered bit sets, ported from util/bitutils.h,
//! util/pack_bits.h, util/state_compress.c and util/bitfield.h.

use super::ByteVector;
use std::ops::{BitAndAssign, BitOrAssign, BitXorAssign};

/// Gather the low bit of each byte into one mask, in address order.
/// The diagonal multiply moves bit 8*i to bit 56+i without any carries.
#[inline]
pub(super) fn low_bits(bytes: [u8; 8]) -> u8 {
    let lanes = u64::from_le_bytes(bytes) & 0x0101_0101_0101_0101;
    (lanes.wrapping_mul(0x0102_0408_1020_4080) >> 56) as u8
}

/// Select the bits set in the mask and pack them from least to most significant.
#[inline]
pub fn extract(x: u64, mut mask: u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("bmi2") {
        // SAFETY: BMI2 is available.
        return unsafe { std::arch::x86_64::_pext_u64(x, mask) };
    }
    let mut out = 0;
    let mut next = 1;
    while mask != 0 {
        if x & (mask & mask.wrapping_neg()) != 0 {
            out |= next;
        }
        mask &= mask - 1;
        next <<= 1;
    }
    out
}

/// Scatter the low bits into the selected positions, clearing all other bits.
#[inline]
pub fn deposit(mut x: u64, mut mask: u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("bmi2") {
        // SAFETY: BMI2 is available.
        return unsafe { std::arch::x86_64::_pdep_u64(x, mask) };
    }
    let mut out = 0;
    while mask != 0 {
        if x & 1 != 0 {
            out |= mask & mask.wrapping_neg();
        }
        mask &= mask - 1;
        x >>= 1;
    }
    out
}

/// Pack a sequence of words using the specified low-bit counts. Returns
/// the number of bytes written, or None for invalid widths or short buffers.
pub fn pack<T: Copy + Into<u64>>(values: &[T], widths: &[u32], out: &mut [u8]) -> Option<usize> {
    if values.len() != widths.len() {
        return None;
    }
    let mut pending = 0u128;
    let mut count = 0;
    let mut written = 0;
    for (&value, &width) in values.iter().zip(widths) {
        if width > 64 {
            return None;
        }
        pending |= ((value.into() as u128) & ((1u128 << width) - 1)) << count;
        count += width;
        while count >= 8 {
            *out.get_mut(written)? = pending as u8;
            written += 1;
            count -= 8;
            pending >>= 8;
        }
    }
    if count != 0 {
        *out.get_mut(written)? = pending as u8;
        written += 1;
    }
    Some(written)
}

/// Unpack the low bits of a sequence of words, zeroing the high bits.
/// Returns the number of bytes consumed, or None if a value cannot be read.
pub fn unpack<T: TryFrom<u64>>(data: &[u8], widths: &[u32], out: &mut [T]) -> Option<usize> {
    if out.len() != widths.len() {
        return None;
    }
    let mut pending = 0u128;
    let mut count = 0;
    let mut read = 0;
    for (dest, &width) in out.iter_mut().zip(widths) {
        if width > 64 {
            return None;
        }
        while count < width {
            pending |= (*data.get(read)? as u128) << count;
            read += 1;
            count += 8;
        }
        *dest = T::try_from((pending & ((1u128 << width) - 1)) as u64).ok()?;
        count -= width;
        pending >>= width;
    }
    Some(read)
}

/// Compress a state of up to 512 bits into the positions selected by mask.
pub fn compress(state: &[u8], mask: &[u8], out: &mut [u8]) -> Option<usize> {
    if state.len() != mask.len() || state.len() > 64 {
        return None;
    }
    let mut widths = [0u32; 8];
    let mut words = [0u64; 8];
    for (i, (word, mask)) in state.chunks(8).zip(mask.chunks(8)).enumerate() {
        let mask = u64::from_le_bytes(ByteVector::load(mask).0);
        widths[i] = mask.count_ones();
        words[i] = extract(u64::from_le_bytes(ByteVector::load(word).0), mask);
    }
    pack(&words, &widths, out)
}

/// Restore the selected positions, zeroing the remaining state bits.
pub fn expand(data: &[u8], mask: &[u8], state: &mut [u8]) -> Option<usize> {
    if state.len() != mask.len() || state.len() > 64 {
        return None;
    }
    let mut widths = [0u32; 8];
    let mut words = [0u64; 8];
    for (i, m) in mask.chunks(8).enumerate() {
        widths[i] = u64::from_le_bytes(ByteVector::load(m).0).count_ones();
    }
    let read = unpack(data, &widths, &mut words)?;
    for (i, (word, m)) in state.chunks_mut(8).zip(mask.chunks(8)).enumerate() {
        let value = deposit(words[i], u64::from_le_bytes(ByteVector::load(m).0));
        ByteVector(value.to_le_bytes()).store(word);
    }
    Some(read)
}

/// A fixed-length bit field with ordered set-bit lookup. A 256-bit field
/// can also represent a byte class. All bit positions are zero-based.
#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct BitField {
    len: usize,
    words: Box<[u64]>,
}

impl BitField {
    /// Allocate an empty set of the given capacity in bits.
    pub fn new(len: usize) -> Self {
        Self {
            len,
            words: vec![0; len.div_ceil(64)].into_boxed_slice(),
        }
    }

    /// Number of addressable bit positions.
    pub fn capacity(&self) -> usize {
        self.len
    }

    /// Number of set bits.
    pub fn count(&self) -> usize {
        self.words.iter().map(|x| x.count_ones() as usize).sum()
    }

    /// Whether the set contains no bits.
    pub fn is_empty(&self) -> bool {
        self.words.iter().all(|&x| x == 0)
    }

    /// Test membership.
    pub fn contains(&self, i: usize) -> bool {
        i < self.len && self.words[i / 64] & (1u64 << (i % 64)) != 0
    }

    /// Replace one bit, returning its previous value. Panics if out of range.
    pub fn set(&mut self, i: usize, value: bool) -> bool {
        assert!(i < self.len);
        let mask = 1u64 << (i % 64);
        let word = &mut self.words[i / 64];
        let old = *word & mask != 0;
        if value {
            *word |= mask;
        } else {
            *word &= !mask;
        }
        old
    }

    /// Set an inclusive range. The endpoints must be ordered and in bounds.
    pub fn set_range(&mut self, start: usize, end: usize) {
        assert!(start <= end && end < self.len);
        let first = start / 64;
        let last = end / 64;
        let lo = u64::MAX << (start % 64);
        let hi = u64::MAX >> (63 - end % 64);
        if first == last {
            self.words[first] |= lo & hi;
        } else {
            self.words[first] |= lo;
            self.words[first + 1..last].fill(u64::MAX);
            self.words[last] |= hi;
        }
    }

    /// Clear the set.
    pub fn clear(&mut self) {
        self.words.fill(0);
    }

    /// Complement every addressable bit, leaving padding clear.
    pub fn invert(&mut self) {
        for x in self.words.iter_mut() {
            *x = !*x;
        }
        if !self.len.is_multiple_of(64) {
            self.words[self.len / 64] &= (1u64 << (self.len % 64)) - 1;
        }
    }

    /// Return the first set position greater than or equal to start.
    pub fn next_from(&self, start: usize) -> Option<usize> {
        let index = start / 64;
        let mut word = *self.words.get(index)? & (u64::MAX << (start % 64));
        let mut i = index;
        while word == 0 {
            i += 1;
            word = *self.words.get(i)?;
        }
        Some(i * 64 + word.trailing_zeros() as usize)
    }

    /// Return the highest set position.
    pub fn last(&self) -> Option<usize> {
        let i = self.words.iter().rposition(|&word| word != 0)?;
        Some(i * 64 + 63 - self.words[i].leading_zeros() as usize)
    }

    /// Find the set bit of the given zero-based rank.
    pub fn nth(&self, mut n: usize) -> Option<usize> {
        for (i, &word) in self.words.iter().enumerate() {
            let count = word.count_ones() as usize;
            if n < count {
                return Some(i * 64 + deposit(1u64 << n, word).trailing_zeros() as usize);
            }
            n -= count;
        }
        None
    }

    /// Iterate over set positions in ascending order.
    pub fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        std::iter::successors(self.next_from(0), |&i| self.next_from(i + 1))
    }

    /// Whether this set contains only ASCII letters and is nonempty.
    pub fn is_alpha(&self) -> bool {
        !self.is_empty()
            && self
                .iter()
                .all(|i| i < 128 && (i as u8).is_ascii_alphabetic())
    }

    /// Whether this is exactly one uppercase/lowercase pair.
    pub fn is_caseless_char(&self) -> bool {
        self.count() == 2 && self.is_alpha() && self.next_from(0).map(|i| i ^ 32) == self.last()
    }

    /// Whether toggling ASCII case bit 5 preserves membership.
    pub fn is_bit5_insensitive(&self) -> bool {
        self.words.iter().all(|&x| x == x.rotate_left(32))
    }
}

macro_rules! assign {
    ($trait:ident,$method:ident,$op:tt) => {
        impl $trait<&Self> for BitField {
            fn $method(&mut self,other:&Self) {
                assert_eq!(self.len,other.len);
                for (a,&b) in self.words.iter_mut().zip(other.words.iter()) {*a $op b;}
            }
        }
    }
}
assign!(BitAndAssign,bitand_assign,&=);
assign!(BitOrAssign,bitor_assign,|=);
assign!(BitXorAssign,bitxor_assign,^=);
