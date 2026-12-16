//! Pack repeated bytes in stream handles without changing serialization.
//! V1 stores rules and V3 also stores tables. V2 databases keep their tables directly
//! accessible, and a fixed input limit bounds temporary storage.
//!
//! The size and _at entry points must agree exactly. All choices depend
//! on the bytes alone, with fixed widths and little-endian loads.
use std::{borrow::Cow, ops::RangeInclusive};

use vectorscan::ScanMode;

const RANGE: RangeInclusive<usize> = 8192..=1 << 20;
const SOURCE: &[u8; 8] = b"VSRD\x01\0\0\0";
const PACKED: &[u8; 4] = b"VSC1";

const TABLE_RANGE: RangeInclusive<usize> = 8192..=1 << 22;
const PACKED_TABLES: &[u8; 4] = b"VSC3";

/// Compute the exact stored size without allocating the output buffer.
/// Size and write paths share the same match selection and record lengths.
pub(super) fn packed_len(bytes: &[u8], mode: ScanMode) -> usize {
    stored_len::<false>(bytes, mode, &mut Vec::new())
}

pub(super) fn pack(bytes: &[u8], mode: ScanMode) -> Cow<'_, [u8]> {
    let mut out = Vec::new();
    if stored_len::<true>(bytes, mode, &mut out) == bytes.len() {
        Cow::Borrowed(bytes)
    } else {
        Cow::Owned(out)
    }
}

fn stored_len<const WRITE: bool>(bytes: &[u8], mode: ScanMode, out: &mut Vec<u8>) -> usize {
    if !mode.contains(ScanMode::STREAM) {
        return bytes.len();
    }
    let n = if RANGE.contains(&bytes.len()) && bytes.starts_with(SOURCE) {
        encode::<false, WRITE>(bytes, out)
    } else if TABLE_RANGE.contains(&bytes.len()) && bytes.starts_with(super::STREAM_TABLES) {
        encode::<true, WRITE>(bytes, out)
    } else {
        return bytes.len();
    };
    if n <= bytes.len() - bytes.len() / 8 {
        n
    } else {
        bytes.len()
    }
}

// V1 uses seven bits of length for literals. V3 repurposes tags
// 64..128 for two-byte copies within a table row or its neighbors.
#[inline(always)]
fn literals<const TABLES: bool, const WRITE: bool>(out: &mut Vec<u8>, src: &[u8]) -> usize {
    let width = if TABLES { 64 } else { 128 };
    if WRITE {
        for part in src.chunks(width) {
            out.push((part.len() - 1) as u8);
            out.extend_from_slice(part);
        }
    }
    src.len() + src.len().div_ceil(width)
}

#[inline(always)]
fn match_length(input: &[u8], i: usize, j: usize) -> usize {
    let mut len = 4;
    while len < 124 && i + len + 8 <= input.len() {
        let x = u64::from_le_bytes(input[i + len..i + len + 8].try_into().unwrap());
        let y = u64::from_le_bytes(input[j + len..j + len + 8].try_into().unwrap());
        if x != y {
            return len + (x ^ y).trailing_zeros() as usize / 8;
        }
        len += 8;
    }
    while len < 131 && i + len < input.len() && input[i + len] == input[j + len] {
        len += 1;
    }
    len
}

fn encode<const TABLES: bool, const WRITE: bool>(bytes: &[u8], out: &mut Vec<u8>) -> usize {
    let (input, crc) = bytes.split_at(bytes.len() - 4);
    if WRITE {
        out.reserve(bytes.len() / 2);
        out.extend_from_slice(if TABLES { PACKED_TABLES } else { PACKED });
        out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    }
    let mut size = 8 + crc.len();
    // Last position of a four-byte sequence, with collisions resolved
    // by comparing bytes. Copy runs of 4 to 131 bytes from up to 64 KiB
    // back. Overlapping matches also represent single-byte runs.
    let mut positions = vec![0u32; 1 << 13];
    let (mut start, mut i) = (0, 0);
    while i + 4 <= input.len() {
        let word = u32::from_le_bytes(input[i..i + 4].try_into().unwrap());
        let slot = (word.wrapping_mul(0x9e37_79b1) >> 19) as usize;
        let j = std::mem::replace(&mut positions[slot], i as u32) as usize;
        let distance = i - j;
        // Every candidate is at or before i. Check the prefix and
        // distance together so a stale slot needs no extra branch.
        let prev = u32::from_le_bytes(input[j..j + 4].try_into().unwrap());
        if (prev != word) | !(1..=usize::from(u16::MAX)).contains(&distance) {
            i += 1;
            continue;
        }
        size += literals::<TABLES, WRITE>(out, &input[start..i]);
        let len = match_length(input, i, j);
        let short = TABLES && distance <= 256 && len <= 67;
        if WRITE {
            if TABLES {
                // The two table encodings occur in unpredictable order.
                // Emit one little-endian word, keeping only the actual tag
                // and distance bytes in the output.
                let header = if short {
                    64 | ((distance - 1) << 8)
                } else {
                    128 | (distance << 8)
                };
                out.extend_from_slice(&((header | (len - 4)) as u32).to_le_bytes());
                out.truncate(out.len() - 1 - usize::from(short));
            } else {
                let [lo, hi] = (distance as u16).to_le_bytes();
                out.extend_from_slice(&[0x80 | (len - 4) as u8, lo, hi]);
            }
        }
        size += 3 - usize::from(short);
        i += len;
        start = i;
    }
    size += literals::<TABLES, WRITE>(out, &input[start..]);
    if WRITE {
        out.extend_from_slice(crc);
        debug_assert_eq!(size, out.len());
        out.len()
    } else {
        size
    }
}

pub(super) fn unpack(bytes: &[u8], mode: ScanMode) -> Option<Cow<'_, [u8]>> {
    if bytes.len() < 8 {
        return None;
    }
    if bytes.starts_with(PACKED_TABLES) {
        decode::<true>(bytes, mode)
    } else if bytes.starts_with(PACKED) {
        decode::<false>(bytes, mode)
    } else {
        Some(Cow::Borrowed(bytes))
    }
}

fn decode<const TABLES: bool>(bytes: &[u8], mode: ScanMode) -> Option<Cow<'_, [u8]>> {
    let n = u32::from_le_bytes(bytes.get(4..8)?.try_into().ok()?) as usize;
    let (range, magic, limit) = if TABLES {
        (TABLE_RANGE, super::STREAM_TABLES, 64)
    } else {
        (RANGE, SOURCE, 128)
    };
    if !mode.contains(ScanMode::STREAM) || !range.contains(&n) {
        return None;
    }
    let mut src = bytes.get(8..bytes.len() - 4)?;
    let mut out = vec![0; n];
    // A short literal or non-overlapping copy can write a full vector
    // within the allocation. Only bytes below cursor can be referenced.
    let mut cursor: usize = 0;
    while let Some((&tag, rest)) = src.split_first() {
        if tag < limit {
            let len = tag as usize + 1;
            if len <= 16 && rest.len() >= 16 && cursor + 16 <= n {
                out[cursor..cursor + 16].copy_from_slice(&rest[..16]);
            } else {
                out.get_mut(cursor..cursor + len)?
                    .copy_from_slice(rest.get(..len)?);
            }
            cursor += len;
            src = &rest[len..];
        } else {
            // Load the low byte for both copy forms. A short copy may
            // end exactly at the input boundary, while a long copy
            // always needs the high byte.
            let short = tag < 128;
            let skip = 2 - usize::from(short);
            let len = usize::from(tag & if short { 63 } else { 127 }) + 4;
            let lo = *rest.first()?;
            let raw = u16::from_le_bytes([lo, rest.get(1).copied().unwrap_or(0)]) as usize;
            let distance = if short { 1 + usize::from(lo) } else { raw };
            if rest.len() < skip {
                return None;
            }
            let start = cursor.checked_sub(distance)?;
            let end = cursor + len;
            if end > n || distance == 0 {
                return None;
            }
            // A full copy can overlap its padding even when the
            // requested prefix is disjoint. copy_within reads only
            // initialized bytes and preserves that prefix.
            if distance >= len && len <= 16 && cursor + 16 <= n {
                out.copy_within(start..start + 16, cursor);
            } else if distance >= len {
                out.copy_within(start..start + len, cursor);
            } else if distance == 1 {
                let byte = out[start];
                out[cursor..end].fill(byte);
            } else {
                while cursor < end {
                    let count = (cursor - start).min(end - cursor);
                    out.copy_within(start..start + count, cursor);
                    cursor += count;
                }
            }
            cursor = end;
            src = &rest[skip..];
        }
    }
    if cursor != n - 4 || !out.starts_with(magic) {
        return None;
    }
    out[cursor..].copy_from_slice(&bytes[bytes.len() - 4..]);
    Some(Cow::Owned(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_tables_round_trip_and_reject_invalid_records() {
        let mut input = Vec::from(*super::super::STREAM_TABLES);
        for stride in [1, 2, 3, 4, 7, 16, 18, 31, 63, 64, 65, 255, 256, 257, 1024] {
            input.extend((0..3000).map(|i| (i % stride) as u8));
        }
        let packed = pack(&input, ScanMode::STREAM);
        assert!(packed.starts_with(PACKED_TABLES));
        assert_eq!(*unpack(&packed, ScanMode::STREAM).unwrap(), input);
        let mut bad = packed.to_vec();
        bad[8] = 64;
        assert!(unpack(&bad, ScanMode::STREAM).is_none());
        bad[8..10].copy_from_slice(&[127, 255]);
        assert!(unpack(&bad, ScanMode::STREAM).is_none());
        for n in [0, 4, 7, 8, 9, 12, packed.len() - 1] {
            assert!(unpack(&packed[..n], ScanMode::STREAM).is_none());
        }
        for size in [(1 << 20) + 1, 1 << 22, (1 << 22) + 1] {
            input.resize(size, 0);
            let stored = pack(&input, ScanMode::STREAM);
            assert_eq!(packed_len(&input, ScanMode::STREAM), stored.len());
            assert_eq!(
                stored.starts_with(PACKED_TABLES),
                TABLE_RANGE.contains(&size)
            );
            assert_eq!(*unpack(&stored, ScanMode::STREAM).unwrap(), input);
        }
    }

    #[test]
    fn round_trips_stream_bytes_and_obeys_limits() {
        for n in [
            8191,
            8192,
            8193,
            65535,
            65536,
            65537,
            1 << 20,
            (1 << 20) + 1,
        ] {
            let mut src = vec![0; n];
            src[..8].copy_from_slice(SOURCE);
            // Exercise incompressible prefixes, overlapping copies and runs
            // longer than a single token or the 16-bit distance limit.
            let mut seed = 41u32;
            for byte in &mut src[8..511] {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                *byte = (seed >> 24) as u8;
            }
            for (i, b) in src[512..4096].iter_mut().enumerate() {
                *b = (i % 3) as u8;
            }
            let a = pack(&src, ScanMode::STREAM);
            assert_eq!(packed_len(&src, ScanMode::STREAM), a.len());
            assert_eq!(a.len() < n, RANGE.contains(&n));
            assert_eq!(&*unpack(&a, ScanMode::STREAM).unwrap(), src.as_slice());
            assert_eq!(&*pack(&src, ScanMode::BLOCK), src.as_slice());
            assert_eq!(&*pack(&src, ScanMode::VECTORED), src.as_slice());
            if a.len() < n {
                assert!(unpack(&a, ScanMode::BLOCK).is_none());
                assert_eq!(pack(&src, ScanMode::STREAM), a);
            }
            src[4] = 2;
            assert_eq!(&*pack(&src, ScanMode::STREAM), src.as_slice());
        }
    }

    #[test]
    fn measured_extent_matches_output_with_distant_matches_and_raw_fallback() {
        // Gaps straddle both literal record widths and the two distance
        // limits. A random prefix can also make packing unprofitable.
        for header in [SOURCE, super::super::STREAM_TABLES] {
            let mut data = header.to_vec();
            let mut state = 23u32;
            for _ in data.len()..131201 {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                data.push((state >> 24) as u8);
            }
            for gap in [0, 63, 64, 127, 128, 256, 257, 65535, 65536] {
                let mut bytes = data.clone();
                if gap != 0 {
                    for i in 8 + gap..bytes.len() {
                        bytes[i] = bytes[i - gap];
                    }
                }
                let encoded = pack(&bytes, ScanMode::STREAM);
                assert_eq!(packed_len(&bytes, ScanMode::STREAM), encoded.len());
                assert_eq!(packed_len(&bytes, ScanMode::BLOCK), bytes.len());
                assert_eq!(*unpack(&encoded, ScanMode::STREAM).unwrap(), bytes);
                if gap == 0 {
                    assert_eq!(encoded.len(), bytes.len());
                }
            }
        }
    }

    #[test]
    fn legacy_copies_with_short_offsets_round_trip_and_require_complete_tags() {
        // Hand-build records independently of the encoder. Include
        // overlapping copies and the final single-byte distance.
        for (magic, prefix, width) in [
            (PACKED, SOURCE, 128),
            (PACKED_TABLES, super::super::STREAM_TABLES, 64),
        ] {
            for distance in [1usize, 2, 4, 8, 15, 16, 17, 255, 256, 257] {
                for len in [4usize, 8, 15, 16, 17, 67, 68, 131] {
                    let mut plain = prefix.to_vec();
                    plain.extend((8..8192).map(|i| i as u8));
                    let mut wire = magic.to_vec();
                    wire.extend_from_slice(&((plain.len() + len + 4) as u32).to_le_bytes());
                    for part in plain.chunks(width) {
                        wire.push((part.len() - 1) as u8);
                        wire.extend_from_slice(part);
                    }
                    if magic == PACKED_TABLES && distance <= 256 && len <= 67 {
                        wire.extend_from_slice(&[64 | (len - 4) as u8, (distance - 1) as u8]);
                    } else {
                        wire.push(128 | (len - 4) as u8);
                        wire.extend_from_slice(&(distance as u16).to_le_bytes());
                    }
                    for _ in 0..len {
                        plain.push(plain[plain.len() - distance]);
                    }
                    for data in [&mut plain, &mut wire] {
                        data.extend_from_slice(&[1, 2, 3, 4]);
                    }
                    assert_eq!(*unpack(&wire, ScanMode::STREAM).unwrap(), plain);
                    wire.remove(wire.len() - 5);
                    assert!(unpack(&wire, ScanMode::STREAM).is_none());
                }
            }
        }
    }

    #[test]
    fn invalid_sizes_offsets_and_truncations_are_rejected() {
        let mut src = vec![0; 8192];
        src[..8].copy_from_slice(SOURCE);
        let a = pack(&src, ScanMode::STREAM);
        for n in 4..a.len() {
            assert!(unpack(&a[..n], ScanMode::STREAM).is_none());
        }
        for declared in [0u32, 8191, 8193, (1 << 20) + 1, u32::MAX] {
            let mut bad = a.to_vec();
            bad[4..8].copy_from_slice(&declared.to_le_bytes());
            assert!(unpack(&bad, ScanMode::STREAM).is_none());
        }
        for op in [[128, 0, 0], [255, 1, 0], [255, 255, 255]] {
            let mut bad = a.to_vec();
            bad[8..11].copy_from_slice(&op);
            assert!(unpack(&bad, ScanMode::STREAM).is_none());
        }
        let mut extra = a.to_vec();
        extra.extend_from_slice(&[0; 2]);
        assert!(unpack(&extra, ScanMode::STREAM).is_none());
    }
}
