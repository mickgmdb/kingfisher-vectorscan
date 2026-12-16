// Copyright (c) 2015-2017, Intel Corporation
// Copyright (c) 2020-2023, VectorCamp PC
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! AVX2 block masks for Shufti, Truffle and Vermicelli. Each VPSHUFB lane
//! sees the same 16-byte table. Two loads offset by one byte let pair searches
//! cross both 128-bit and 256-bit boundaries without a carry between vectors.

use super::{x86::*, ByteVector, DoubleShufti, RunScan, Shufti};

#[inline]
#[target_feature(enable = "avx2")]
unsafe fn table(bytes: [u8; 16]) -> __m256i {
    // SAFETY: a packed 32-byte broadcast is exactly one YMM register.
    unsafe { std::mem::transmute::<[u8; 32], __m256i>(ByteVector::broadcast_128(bytes).0) }
}

// Count is the number of complete candidate starts. Only ask for masks at
// bases up to count - 32. Return the first candidate that stops the caller.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn scan<const REVERSE: bool>(
    count: usize,
    select: impl Fn(usize) -> __m256i,
    mut report: impl FnMut(usize) -> bool,
) -> Option<usize> {
    let mut emit = |pos: usize, mut bits: u32| {
        while bits != 0 {
            let lane = if REVERSE {
                31 - bits.leading_zeros()
            } else {
                bits.trailing_zeros()
            };
            let index = pos + lane as usize;
            if report(index) {
                return Some(index);
            }
            bits &= !(1 << lane);
        }
        None
    };
    // Each select call covers 32 complete candidates.
    let mut done = 0;
    let base = |offset| if REVERSE { count - 32 - offset } else { offset };
    let lanes = |v| _mm256_movemask_epi8(v) as u32;
    // Keep four independent blocks in flight across long miss regions.
    while count - done >= 128 {
        let a = select(base(done));
        let b = select(base(done + 32));
        let c = select(base(done + 64));
        let d = select(base(done + 96));
        let any = _mm256_or_si256(_mm256_or_si256(a, b), _mm256_or_si256(c, d));
        if lanes(any) != 0 {
            for (offset, mask) in [(0, a), (32, b), (64, c), (96, d)] {
                if let Some(hit) = emit(base(done + offset), lanes(mask)) {
                    return Some(hit);
                }
            }
        }
        done += 128;
    }
    while count - done >= 32 {
        let pos = base(done);
        if let Some(hit) = emit(pos, lanes(select(pos))) {
            return Some(hit);
        }
        done += 32;
    }
    if done < count {
        // The partial tail overlaps the preceding block. Suppress the
        // already visited lanes even if the callback kept scanning.
        let pos = base(count - 32);
        let overlap = 32 - (count - done);
        let fresh = if REVERSE {
            u32::MAX >> overlap
        } else {
            u32::MAX << overlap
        };
        return emit(pos, lanes(select(pos)) & fresh);
    }
    None
}

#[target_feature(enable = "avx2")]
pub(super) unsafe fn class<const VERIFY: bool, const REVERSE: bool>(
    matcher: &Shufti,
    bytes: &[u8],
) -> Option<usize> {
    // SAFETY: dispatch verified AVX2 and at least 32 bytes. The scan loop
    // calls select only with pos + 32 <= bytes.len().
    unsafe {
        let lo = table(matcher.lo);
        let hi = table(matcher.hi);
        let nibble = _mm256_set1_epi8(15);
        let select = |pos: usize| {
            let input = _mm256_loadu_si256(bytes.as_ptr().add(pos).cast());
            let high = _mm256_and_si256(_mm256_srli_epi16::<4>(input), nibble);
            let hits = if matcher.truffle {
                let other = _mm256_xor_si256(input, _mm256_set1_epi8(i8::MIN));
                let mask = _mm256_or_si256(
                    _mm256_shuffle_epi8(lo, input),
                    _mm256_shuffle_epi8(hi, other),
                );
                let bits = _mm256_set1_epi64x(0x8040201008040201u64 as i64);
                _mm256_and_si256(mask, _mm256_shuffle_epi8(bits, high))
            } else {
                let low = _mm256_and_si256(input, nibble);
                _mm256_and_si256(_mm256_shuffle_epi8(lo, low), _mm256_shuffle_epi8(hi, high))
            };
            let misses = _mm256_cmpeq_epi8(hits, _mm256_setzero_si256());
            if VERIFY {
                misses
            } else {
                _mm256_xor_si256(misses, _mm256_set1_epi8(-1))
            }
        };
        scan::<REVERSE>(bytes.len(), select, |_| true)
    }
}

#[target_feature(enable = "avx2")]
pub(super) unsafe fn pairs(
    matcher: &DoubleShufti,
    data: &[u8],
    report: impl FnMut(usize) -> bool,
) -> Option<usize> {
    // SAFETY: dispatch verified AVX2 and at least 33 bytes. A candidate
    // block of 32 pairs reads precisely 33 bytes including its last byte.
    unsafe {
        let [al, ah, bl, bh] = matcher.tables.map(|t| table(t));
        let nibble = _mm256_set1_epi8(15);
        let reject = |pos: usize, lo, hi| {
            let x = _mm256_loadu_si256(data.as_ptr().add(pos).cast());
            _mm256_or_si256(
                _mm256_shuffle_epi8(lo, _mm256_and_si256(x, nibble)),
                _mm256_shuffle_epi8(hi, _mm256_and_si256(_mm256_srli_epi16::<4>(x), nibble)),
            )
        };
        let select = |pos| {
            let reject = _mm256_or_si256(reject(pos, al, ah), reject(pos + 1, bl, bh));
            let full = _mm256_set1_epi8(-1);
            _mm256_xor_si256(_mm256_cmpeq_epi8(reject, full), full)
        };
        scan::<false>(data.len() - 1, select, report)
    }
}

#[target_feature(enable = "avx2")]
pub(super) unsafe fn class_runs(
    matcher: &Shufti,
    data: &[u8],
    width: usize,
    mut on_end: impl FnMut(usize) -> bool,
) -> RunScan {
    debug_assert!(data.len() >= 32 && (16..=32).contains(&width));
    // SAFETY: caller verified AVX2 and `data.len() >= 32`.
    unsafe {
        let lo = table(matcher.lo);
        let hi = table(matcher.hi);
        let nibble = _mm256_set1_epi8(15);
        let zero = _mm256_setzero_si256();
        let sign = _mm256_set1_epi8(i8::MIN);
        let bits = _mm256_set1_epi64x(0x8040201008040201u64 as i64);
        let extra = width - 16;

        macro_rules! loop_body {
            ($truffle:literal) => {{
                let mut prev = 0u32;
                let mut base = 0usize;
                while base < data.len() {
                    let at = base.min(data.len() - 32);
                    let input = _mm256_loadu_si256(data.as_ptr().add(at).cast());
                    let high = _mm256_and_si256(_mm256_srli_epi16::<4>(input), nibble);
                    let members = if $truffle {
                        let other = _mm256_xor_si256(input, sign);
                        let mask = _mm256_or_si256(
                            _mm256_shuffle_epi8(lo, input),
                            _mm256_shuffle_epi8(hi, other),
                        );
                        _mm256_and_si256(mask, _mm256_shuffle_epi8(bits, high))
                    } else {
                        let low = _mm256_and_si256(input, nibble);
                        _mm256_and_si256(
                            _mm256_shuffle_epi8(lo, low),
                            _mm256_shuffle_epi8(hi, high),
                        )
                    };
                    let raw = !(_mm256_movemask_epi8(_mm256_cmpeq_epi8(members, zero)) as u32);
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

        if matcher.truffle {
            loop_body!(true)
        } else {
            loop_body!(false)
        }
    }
}

#[target_feature(enable = "avx2")]
pub(super) unsafe fn exact_pairs(
    data: &[u8],
    key: [u8; 2],
    report: impl FnMut(usize) -> bool,
) -> Option<usize> {
    let count = data.len() - 1;
    let first = _mm256_set1_epi8(key[0] as i8);
    let second = _mm256_set1_epi8(key[1] as i8);
    // SAFETY: AVX2 is available and count >= 32, so pos + 33 <= data.len().
    unsafe {
        let select = |pos: usize| {
            let p = data.as_ptr().add(pos);
            let a = _mm256_cmpeq_epi8(_mm256_loadu_si256(p.cast()), first);
            let b = _mm256_cmpeq_epi8(_mm256_loadu_si256(p.add(1).cast()), second);
            _mm256_and_si256(a, b)
        };
        scan::<false>(count, select, report)
    }
}

#[target_feature(enable = "avx2")]
pub(super) unsafe fn literal<const REVERSE: bool>(
    data: &[u8],
    value: [u8; 2],
    mask: [u8; 2],
    pair: bool,
    negate: bool,
    report: impl FnMut(usize) -> bool,
) -> Option<usize> {
    let count = data.len() - usize::from(pair);
    // SAFETY: AVX2 is available and count >= 32. In pair mode count
    // excludes the final byte so the second block remains in bounds.
    unsafe {
        let select = |pos| {
            let check = |i: usize| {
                let x = _mm256_loadu_si256(data.as_ptr().add(pos + i).cast());
                _mm256_cmpeq_epi8(
                    _mm256_and_si256(x, _mm256_set1_epi8(mask[i] as i8)),
                    _mm256_set1_epi8(value[i] as i8),
                )
            };
            let first = check(0);
            let hits = if pair {
                _mm256_and_si256(first, check(1))
            } else {
                first
            };
            if negate {
                _mm256_xor_si256(hits, _mm256_set1_epi8(-1))
            } else {
                hits
            }
        };
        scan::<REVERSE>(count, select, report)
    }
}
