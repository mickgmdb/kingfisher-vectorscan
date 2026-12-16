// Copyright (c) 2015-2017, Intel Corporation
// Copyright (c) 2020-2023, VectorCamp PC
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! PowerPC64 Vermicelli and Noodle key checks. The Power vector
//! intrinsics are unstable on our MSRV. Use independent byte lanes so
//! LLVM can select AltiVec or VSX for the target CPU.

#[inline(always)]
fn hit<const PAIR: bool>(data: &[u8], key: [u8; 2], mask: [u8; 2], i: usize) -> bool {
    let first = data[i] & mask[0] == key[0];
    let second = !PAIR || data[i + 1] & mask[1] == key[1];
    first & second
}

/// Test 64 complete candidate starts, including pairs across vectors.
#[inline(always)]
fn any<const PAIR: bool, const NEGATE: bool>(data: &[u8], key: [u8; 2], mask: [u8; 2]) -> bool {
    let data = &data[..64 + usize::from(PAIR)];
    let mut lanes = [0u8; 16];
    for (i, lane) in lanes.iter_mut().enumerate() {
        let matches = |offset| hit::<PAIR>(data, key, mask, i + offset) != NEGATE;
        *lane = u8::from(matches(0) | matches(16) | matches(32) | matches(48));
    }
    // A zero test on the two halves avoids packing individual bits.
    // No lane index is extracted, so byte order is immaterial.
    let lo = u64::from_ne_bytes(lanes[..8].try_into().unwrap());
    let hi = u64::from_ne_bytes(lanes[8..].try_into().unwrap());
    lo | hi != 0
}

/// Number of candidate starts in complete, empty 64-position groups at
/// the requested end. Keep the loop out of Noodle's callback instantiations.
#[inline(never)]
pub(crate) fn skip<const PAIR: bool, const REVERSE: bool, const NEGATE: bool>(
    data: &[u8],
    key: [u8; 2],
    mask: [u8; 2],
) -> usize {
    let count = data.len().saturating_sub(usize::from(PAIR));
    // Repeated hits and negated searches often succeed at the first byte.
    if count < 64 || hit::<PAIR>(data, key, mask, if REVERSE { count - 1 } else { 0 }) != NEGATE {
        return 0;
    }
    let mut skipped = 0;
    while count - skipped >= 64 {
        let start = if REVERSE {
            count - skipped - 64
        } else {
            skipped
        };
        if any::<PAIR, NEGATE>(&data[start..], key, mask) {
            break;
        }
        skipped += 64;
    }
    skipped
}

#[inline]
pub(super) fn search<const PAIR: bool, const REVERSE: bool, const NEGATE: bool>(
    data: &[u8],
    key: [u8; 2],
    mask: [u8; 2],
) -> Option<usize> {
    let count = data.len().saturating_sub(usize::from(PAIR));
    let matches = |&i: &usize| hit::<PAIR>(data, key, mask, i) != NEGATE;
    let n = skip::<PAIR, REVERSE, NEGATE>(data, key, mask);
    if REVERSE {
        (0..count - n).rev().find(matches)
    } else {
        (n..count).find(matches)
    }
}

/// Return the exact mask for a Noodle hit group. Keep the two byte
/// comparisons independent so LLVM can vectorize both loads.
pub(crate) fn key_mask<const PAIR: bool>(data: &[u8], [a, b]: [u8; 2], mask: [u8; 2]) -> u16 {
    let data = &data[..16 + usize::from(PAIR)];
    let mut first = 0;
    let mut second = 0;
    for i in 0..16 {
        first |= u16::from(data[i] & mask[0] == a) << i;
        if PAIR {
            second |= u16::from(data[i + 1] & mask[1] == b) << i;
        }
    }
    if PAIR {
        first & second
    } else {
        first
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check<const PAIR: bool, const NEGATE: bool>(data: &[u8], key: [u8; 2], mask: [u8; 2]) {
        let width = 1 + usize::from(PAIR);
        let matches = |window: &[u8]| (0..width).all(|i| window[i] & mask[i] == key[i]) != NEGATE;
        let count = data.windows(width).len();
        if !NEGATE {
            for offset in (0..count).step_by(16).take(count / 16) {
                let mut bits = 0;
                for (lane, window) in data[offset..].windows(width).take(16).enumerate() {
                    if matches(window) {
                        bits |= 1 << lane;
                    }
                }
                assert_eq!(key_mask::<PAIR>(&data[offset..], key, mask), bits);
            }
        }
        let first = data.windows(width).position(matches);
        let last = data.windows(width).rposition(matches);
        assert_eq!(search::<PAIR, false, NEGATE>(data, key, mask), first);
        assert_eq!(search::<PAIR, true, NEGATE>(data, key, mask), last);
        assert_eq!(
            skip::<PAIR, false, NEGATE>(data, key, mask),
            first.unwrap_or(count) / 64 * 64
        );
        assert_eq!(
            skip::<PAIR, true, NEGATE>(data, key, mask),
            last.map_or(count, |i| count - i - 1) / 64 * 64
        );
    }

    #[test]
    fn every_lane_including_pairs_straddling_groups() {
        for shift in 0..16 {
            let mut data = [0; 210];
            let buf = &mut data[shift..shift + 195];
            for pos in 0..buf.len() {
                buf[pos] = b'a';
                check::<false, false>(buf, [b'A', 0], [0xdf, 0]);
                check::<false, true>(buf, [0; 2], [0xff; 2]);
                if pos + 1 < buf.len() {
                    buf[pos + 1] = b'b';
                }
                check::<true, false>(buf, *b"AB", [0xdf; 2]);
                buf[pos] = 0;
                if pos + 1 < buf.len() {
                    buf[pos + 1] = 0;
                }
            }
        }
    }

    #[test]
    fn short_tails_and_independent_masks() {
        let mut data = [0; 260];
        let mut seed = 0x35a7_da82u32;
        for byte in &mut data {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            *byte = (seed >> 24) as u8;
        }
        for len in 0..=data.len() {
            let buf = &data[..len];
            for mask in [[0; 2], [0xff; 2], [0xff, 0], [0, 0xff], [0xf0, 0x03]] {
                let key = [data[len / 2] & mask[0], data[len / 2 + 1] & mask[1]];
                check::<true, false>(buf, key, mask);
                check::<false, false>(buf, key, mask);
                check::<false, true>(buf, key, mask);
            }
        }
    }
}
