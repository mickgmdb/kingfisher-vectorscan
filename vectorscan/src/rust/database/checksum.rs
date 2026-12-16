// Copyright (c) 2015-2020, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Portable CRC32C with the same running register as Crc32c_ComputeBuf.

const fn crc_table() -> [u32; 256] {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut v = i as u32;
        let mut n = 0;
        while n < 8 {
            v = (v >> 1) ^ ((v & 1).wrapping_neg() & 0x82f6_3b78);
            n += 1;
        }
        table[i] = v;
        i += 1;
    }
    table
}

fn portable(mut crc: u32, bytes: &[u8]) -> u32 {
    const TABLE: [u32; 256] = crc_table();
    for &byte in bytes {
        crc = (crc >> 8) ^ TABLE[((crc as u8) ^ byte) as usize];
    }
    crc
}

/// Advance the Castagnoli CRC register without complementing the input or output.
#[inline]
pub fn crc32c_update(crc: u32, bytes: &[u8]) -> u32 {
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("crc") {
        // SAFETY: the processor supports the CRC32C instructions.
        return unsafe { accelerated(crc, bytes) };
    }
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    if std::arch::is_x86_feature_detected!("sse4.2") {
        // SAFETY: SSE4.2 includes the CRC32C instructions.
        return unsafe { accelerated(crc, bytes) };
    }
    portable(crc, bytes)
}

#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
const STRIPE: usize = 512;

#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
#[inline]
fn shift(crc: u32) -> u32 {
    // Advance a CRC register by STRIPE zero bytes. Derive the table
    // from each of the 32 basis vectors at compile time.
    static M: [[u32; 256]; 4] = {
        let table = crc_table();
        let mut m = [[0; 256]; 4];
        let mut i = 0;
        while i < 32 {
            let mut v = 1u32 << i;
            let mut n = 0;
            while n < STRIPE {
                v = (v >> 8) ^ table[v as u8 as usize];
                n += 1;
            }
            let bit = 1usize << (i % 8);
            let mut j = 0;
            while j < bit {
                m[i / 8][j + bit] = m[i / 8][j] ^ v;
                j += 1;
            }
            i += 1;
        }
        m
    };
    let [a, b, c, d] = crc.to_le_bytes();
    M[0][a as usize] ^ M[1][b as usize] ^ M[2][c as usize] ^ M[3][d as usize]
}

#[inline]
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
#[cfg_attr(target_arch = "aarch64", target_feature(enable = "crc"))]
#[cfg_attr(target_arch = "x86_64", target_feature(enable = "sse4.2"))]
fn update(crc: u32, word: &[u8; 8]) -> u32 {
    let value = u64::from_le_bytes(*word);
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::aarch64::__crc32cd(crc, value)
    }
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::x86_64::_mm_crc32_u64(u64::from(crc), value) as u32
    }
}

#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
#[cfg_attr(target_arch = "aarch64", target_feature(enable = "crc"))]
#[cfg_attr(target_arch = "x86_64", target_feature(enable = "sse4.2"))]
#[inline]
unsafe fn accelerated(mut crc: u32, mut bytes: &[u8]) -> u32 {
    if bytes.len() >= STRIPE * 3 {
        // SAFETY: the same target features apply to striped processing.
        (crc, bytes) = unsafe { striped(crc, bytes) };
    }
    let (words, tail) = bytes.as_chunks::<8>();
    for word in words {
        crc = update(crc, word);
    }
    // Finish up to seven bytes without touching the software table.
    for &b in tail {
        #[cfg(target_arch = "aarch64")]
        {
            crc = std::arch::aarch64::__crc32cb(crc, b);
        }
        #[cfg(target_arch = "x86_64")]
        {
            crc = std::arch::x86_64::_mm_crc32_u8(crc, b);
        }
    }
    crc
}

#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
#[cfg_attr(target_arch = "aarch64", target_feature(enable = "crc"))]
#[cfg_attr(target_arch = "x86_64", target_feature(enable = "sse4.2"))]
unsafe fn striped(mut crc: u32, bytes: &[u8]) -> (u32, &[u8]) {
    // CRC is linear over GF(2). Independent accumulators let CPUs
    // issue the next instruction without waiting for the preceding
    // word. Fold each partial CRC across the following stripe.
    let (blocks, tail) = bytes.as_chunks::<{ STRIPE * 3 }>();
    for block in blocks {
        let (first, rest) = block.split_at(STRIPE);
        let (second, third) = rest.split_at(STRIPE);
        let (mut b, mut c) = (0, 0);
        for ((x, y), z) in first
            .as_chunks::<8>()
            .0
            .iter()
            .zip(second.as_chunks::<8>().0)
            .zip(third.as_chunks::<8>().0)
        {
            crc = update(crc, x);
            b = update(b, y);
            c = update(c, z);
        }
        crc = shift(shift(crc) ^ b) ^ c;
    }
    (crc, tail)
}

#[cfg(target_arch = "x86")]
#[target_feature(enable = "sse4.2")]
unsafe fn accelerated(mut crc: u32, bytes: &[u8]) -> u32 {
    let (words, tail) = bytes.as_chunks::<4>();
    for word in words {
        let value = u32::from_le_bytes(*word);
        crc = std::arch::x86::_mm_crc32_u32(crc, value);
    }
    portable(crc, tail)
}

/// Encode a native database's missing AVX2, AVX512 and AVX512VBMI features.
/// Native database headers store the inverted feature flags at bit offset 13.
/// Rust's portable format selects its SIMD path at runtime.
#[cfg(any(test, feature = "internal-tests"))]
pub const fn target_to_platform(cpu_features: u64) -> u64 {
    const VECTOR_FLAGS: u64 = (1 << 2) | (1 << 3) | (1 << 4);
    (!cpu_features & VECTOR_FLAGS) << 13
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unaligned_and_partial_words_match_the_portable_crc() {
        let bytes: [u8; 4096] = std::array::from_fn(|i| (i * 173 + i / 7) as u8);
        for start in 0..16 {
            for len in (0..=33).chain(4032..=4080) {
                let msg = &bytes[start..start + len];
                let seed = 0x6eb7_91f0 ^ len as u32;
                assert_eq!(crc32c_update(seed, msg), portable(seed, msg));
            }
        }
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    #[test]
    fn independent_stripes_preserve_the_running_register() {
        let data: Vec<_> = (0..12 * STRIPE + 32)
            .map(|i| (i.wrapping_mul(71) ^ (i >> 5)) as u8)
            .collect();
        for blocks in 1..=4 {
            for offset in 0..16 {
                let end = 3 * blocks * STRIPE + offset;
                for split in [end - 1, end, end + 1] {
                    let seed = 0xadb9_4631 ^ split as u32;
                    let first = &data[offset..split];
                    let more = &data[split..];
                    let partial = crc32c_update(seed, first);
                    assert_eq!(partial, portable(seed, first));
                    assert_eq!(
                        crc32c_update(partial, more),
                        portable(seed, &data[offset..])
                    );
                }
            }
        }
    }

    #[test]
    fn split_checksum_and_platform_flags() {
        let partial = crc32c_update(!0, b"123");
        assert_eq!(!crc32c_update(partial, b"456789"), 0xe306_9283);
        for features in 0..64 {
            for feature in [4, 8, 16] {
                let mask = feature << 13;
                assert_eq!(
                    target_to_platform(features) & mask == 0,
                    features & feature != 0
                );
            }
        }
    }
}
