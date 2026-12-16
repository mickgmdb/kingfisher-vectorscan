// Copyright (c) 2015, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

// Paul Hsieh's packed ASCII uppercasing as used by util/compare.h. The
// high bit guarantees that neither subtraction borrows from another byte.
// The final mask excludes all non-ASCII input from the conversion.

/// Uppercase the four ASCII bytes packed into a word, preserving other bytes.
#[inline]
pub fn uppercase32(x: u32) -> u32 {
    let high = 0x8080_8080;
    let lanes = x | high;
    let lower = (lanes - 0x6161_6161) & !(lanes - 0x7b7b_7b7b) & !x & high;
    x - (lower >> 2)
}

/// Uppercase the eight ASCII bytes packed into a word, preserving other bytes.
#[inline]
pub fn uppercase64(x: u64) -> u64 {
    let high = 0x8080_8080_8080_8080;
    let lanes = x | high;
    let lower = (lanes - 0x6161_6161_6161_6161) & !(lanes - 0x7b7b_7b7b_7b7b_7b7b) & !x & high;
    x - (lower >> 2)
}

/// Compare a literal prefix with its pre-folded ASCII spelling. Two
/// overlapping word loads cover up to 16 bytes without a padded read.
#[inline]
pub(crate) fn matches_uppercase(bytes: &[u8], upper: &[u8]) -> bool {
    if bytes.len() != upper.len() {
        return false;
    }
    match bytes.len() {
        4..=7 => {
            let check = |i| {
                uppercase32(u32::from_ne_bytes(bytes[i..i + 4].try_into().unwrap()))
                    == u32::from_ne_bytes(upper[i..i + 4].try_into().unwrap())
            };
            check(0) && check(bytes.len() - 4)
        }
        8..=16 => {
            let check = |i| {
                uppercase64(u64::from_ne_bytes(bytes[i..i + 8].try_into().unwrap()))
                    == u64::from_ne_bytes(upper[i..i + 8].try_into().unwrap())
            };
            check(0) && check(bytes.len() - 8)
        }
        _ => bytes.eq_ignore_ascii_case(upper),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_ascii_bytes_are_independent() {
        for c in 0..=255u8 {
            let input = [
                0,
                255,
                c,
                c.wrapping_add(1),
                c.wrapping_sub(1),
                b'Z',
                b'z',
                c,
            ];
            let expected = input.map(|c| c.to_ascii_uppercase());
            assert_eq!(
                uppercase64(u64::from_le_bytes(input)).to_le_bytes(),
                expected
            );
            for i in 0..=4 {
                let x = u32::from_le_bytes(input[i..i + 4].try_into().unwrap());
                assert_eq!(uppercase32(x).to_le_bytes(), expected[i..i + 4]);
            }
        }
    }
}
