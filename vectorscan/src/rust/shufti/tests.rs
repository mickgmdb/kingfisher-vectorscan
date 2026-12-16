//! Differential tests for vector blocks, overlapping tails and short inputs.
use super::*;

#[test]
fn masked_and_reverse_search_against_scalar() {
    let data: Vec<u8> = (0..512).map(|i| (i * 61 + 7) as u8).collect();
    for shift in 0..16 {
        for len in [0, 1, 2, 15, 16, 17, 18, 31, 32, 33, 64, 255, 412] {
            let input = &data[shift..shift + len];
            for mask in [[255, 255], [0xdf, 0xdf], [0x80, 0x1f], [0, 0xff], [0x0f, 0]] {
                let needle = [data[52], data[53]];
                let search = Vermicelli::masked(needle, mask);
                let hit = |i: usize| {
                    input[i] & mask[0] == needle[0] & mask[0]
                        && (i + 1 == len || input[i + 1] & mask[1] == needle[1] & mask[1])
                };
                assert_eq!(search.find(input), (0..len).find(|&i| hit(i)));
                assert_eq!(search.rfind(input), (1..len).rev().find(|&i| hit(i - 1)));
            }
            for negate in [true, false] {
                for caseless in [true, false] {
                    let search = Vermicelli::byte(b'B', caseless, negate);
                    let mask = if caseless { 0xdf } else { 0xff };
                    let hit = |&b: &u8| (b & mask == b'B') != negate;
                    assert_eq!(search.find(input), input.iter().position(hit));
                    assert_eq!(search.rfind(input), input.iter().rposition(hit));
                }
            }
        }
    }
}

#[test]
fn double_shufti_masks_and_trailing_candidate() {
    let pairs = [[0, 255], [255, 0], *b"AB", *b"aB", *b"Ab", *b"ab"];
    let singles = [b'!', 128];
    let mask = DoubleShufti::new(&singles, &pairs).unwrap();
    for a in 0..=255u8 {
        let candidate = singles.contains(&a) || pairs.iter().any(|p| p[0] == a);
        assert_eq!(mask.find(&[a]), candidate.then_some(0));
        for b in 0..=255u8 {
            assert_eq!(
                mask.find(&[a, b]) == Some(0),
                singles.contains(&a) || pairs.contains(&[a, b])
            );
        }
    }
    for pos in 0..128 {
        for pair in pairs {
            let mut data = [b'Z'; 130];
            data[pos..pos + 2].copy_from_slice(&pair);
            for len in [pos, pos + 1, pos + 2, data.len()] {
                assert_eq!(mask.find(&data[..len]), (len > pos).then_some(pos));
            }
        }
    }
    assert!(
        DoubleShufti::new(&[], &std::array::from_fn::<_, 9, _>(|i| [i as u8, i as u8])).is_none()
    );
}

#[test]
fn packed_vectors_use_independent_shuffle_lanes() {
    let lane = *b"0123456789abcdef";
    assert_eq!(
        ByteVector::<32>::broadcast_128(lane).0,
        lane.repeat(2).as_slice()
    );
    assert_eq!(
        ByteVector::<18>::broadcast_128(lane).0,
        *b"0123456789abcdef01"
    );
    let bytes = ByteVector::<64>(std::array::from_fn(|i| i as u8));
    for selector in 0..=255u8 {
        let shuffled = bytes.shuffle(ByteVector::splat(selector));
        for (i, &actual) in shuffled.0.iter().enumerate() {
            let expected = if selector & 128 != 0 {
                0
            } else {
                ((i as u8) & !15) + (selector & 15)
            };
            assert_eq!(actual, expected);
        }
    }
    for bit in 0..512 {
        let mut copy = bytes;
        copy.set(bit, !bytes.test(bit));
        assert_eq!(bytes.differences32(copy), 1 << (bit / 32));
        assert_eq!(bytes.differences64(copy), 1 << ((bit / 64) * 2));
    }
}

#[test]
fn masked_bits_and_state_compression_round_trip() {
    let source = 0xcafe_6d9a_1f69_ba73u64;
    for value in 0..=u16::MAX {
        let mask = (value as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let selected = bits::extract(source, mask);
        assert_eq!(bits::deposit(selected, mask), source & mask);
        assert_eq!(selected.count_ones(), (source & mask).count_ones());
    }
    let data = std::array::from_fn::<_, 64, _>(|i| (i * 127 + 79) as u8);
    let mask = std::array::from_fn::<_, 64, _>(|i| (i * 113 + 31) as u8);
    for n in 0..=64 {
        let mut packed = [0xa5u8; 65];
        let mut unpacked = [0xa5u8; 65];
        let m = &mask[..n];
        let bytes = m
            .iter()
            .map(|b| b.count_ones() as usize)
            .sum::<usize>()
            .div_ceil(8);
        assert_eq!(bits::compress(&data[..n], m, &mut packed), Some(bytes));
        assert_eq!(packed[bytes], 0xa5);
        assert_eq!(
            bits::expand(&packed[..bytes], m, &mut unpacked[..n]),
            Some(bytes)
        );
        for i in 0..n {
            assert_eq!(unpacked[i], data[i] & mask[i]);
        }
        assert_eq!(unpacked[n], 0xa5);
        if bytes != 0 {
            assert_eq!(
                bits::compress(&data[..n], m, &mut packed[..bytes - 1]),
                None
            );
            assert_eq!(
                bits::expand(&packed[..bytes - 1], m, &mut unpacked[..n]),
                None
            );
        }
    }
}

#[test]
fn packed_widths_and_ordered_bit_fields() {
    let mut bytes = [0; 512];
    let values =
        std::array::from_fn::<_, 65, _>(|i| (i as u64).wrapping_mul(0x6f7b_4e95_6433_5c91));
    let widths = std::array::from_fn::<_, 65, _>(|i| i as u32);
    let mut unpacked = [0u64; 65];
    let written = bits::pack(&values, &widths, &mut bytes).unwrap();
    assert_eq!(
        bits::unpack(&bytes[..written], &widths, &mut unpacked),
        Some(written)
    );
    for (i, &value) in unpacked.iter().enumerate() {
        assert_eq!(value, values[i] & ((1u128 << i) - 1) as u64);
    }
    assert_eq!(bits::pack(&[0u64], &[65], &mut bytes), None);
    assert_eq!(bits::unpack(&bytes, &[65], &mut [0u64]), None);
    for n in [0, 1, 31, 32, 33, 63, 64, 65, 129, 255, 256, 513] {
        let mut field = bits::BitField::new(n);
        if n > 0 {
            field.set_range(n / 4, 3 * n / 4);
        }
        field.invert();
        let expected = (0..n)
            .filter(|i| !(n / 4..=3 * n / 4).contains(i))
            .collect::<Vec<_>>();
        assert_eq!(field.iter().collect::<Vec<_>>(), expected);
        assert_eq!(field.last(), expected.last().copied());
        assert_eq!(field.count(), expected.len());
        for i in 0..=expected.len() {
            assert_eq!(field.nth(i), expected.get(i).copied());
        }
    }
}

#[test]
fn valid_lanes_and_negated_mask_checks() {
    let bytes = ByteVector::<64>(std::array::from_fn(|i| i as u8));
    let m = ByteVector::splat(0xf8);
    let expected = bytes & m;
    for lane in 0..64 {
        let mut altered = bytes;
        altered.0[lane] ^= 0x80;
        let bit = 1 << lane;
        assert!(altered.validate(!bit, m, expected, 0));
        assert!(!altered.validate(u64::MAX, m, expected, 0));
        assert!(altered.validate(u64::MAX, m, expected, bit));
    }
}

#[test]
fn complete_double_hits_include_overlaps_but_no_partial_final_byte() {
    let pairs = [*b"aa", *b"ab", *b"zz", *b"yz", [0, 255], [255, 0]];
    let mask = DoubleShufti::new(&[], &pairs).unwrap();
    let data = b"aaaaabzzzzzxyz....a\0\xff\0aaa...".repeat(12);
    for start in 0..16 {
        for len in 0..=150 {
            let input = &data[start..start + len];
            let expected: Vec<_> = input
                .windows(2)
                .enumerate()
                .filter_map(|(i, w)| pairs.iter().any(|p| w == p).then_some(i))
                .collect();
            let mut actual = vec![];
            assert!(!mask.scan_pairs(input, |offset| {
                actual.push(offset);
                false
            }));
            assert_eq!(actual, expected);
            actual.clear();
            let stopped = mask.scan_pairs(input, |offset| {
                actual.push(offset);
                actual.len() == 3
            });
            assert_eq!(stopped, expected.len() >= 3);
            assert_eq!(actual, expected[..3.min(expected.len())]);
        }
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "linux"))]
#[test]
fn sve_literal_groups_report_the_earliest_vector() {
    let pair = Vermicelli::masked(*b"BC", [0xdf; 2]);
    let single = Vermicelli::byte(b'B', true, false);
    let different = Vermicelli::byte(b'a', false, true);
    // Exercise possible SVE widths, including non-powers of two. The
    // first hit is in a later lane than a hit in the next vector.
    for width in (16..=256).step_by(16) {
        let start = 64_usize.div_ceil(width) * width;
        let first = start + width - 1;
        let second = start + width + 1;
        let mut data = vec![b'a'; start + 4 * width + 1];
        data[first] = b'b';
        data[first + width + 1] = b'c';
        // Mismatches in corresponding lanes cannot form a pair.
        assert_eq!(pair.find(&data), None);
        data[second..second + 2].copy_from_slice(b"bC");
        assert_eq!(pair.find(&data), Some(second));
        data[first + 1] = b'c';
        assert_eq!(pair.find(&data), Some(first));
        assert_eq!(single.find(&data), Some(first));
        assert_eq!(different.find(&data), Some(first));
        data[first..first + 2].fill(b'a');
        assert_eq!(single.find(&data), Some(second));
        assert_eq!(different.find(&data), Some(second));
    }
}

#[test]
fn wide_search_boundaries_and_overlapping_callbacks() {
    let single = Vermicelli::byte(b'a', true, false);
    let different = Vermicelli::byte(b'x', false, true);
    let pair = Vermicelli::masked(*b"AB", [0xdf, 0xdf]);
    let double = DoubleShufti::new(&[], &[*b"aa", *b"ab"]).unwrap();
    let mut storage = [b'x'; 1110];
    for start in [0, 1, 15, 31, 63] {
        for len in [127, 128, 129, 511, 512, 513, 575, 576, 577, 1025] {
            let bytes = &mut storage[start..start + len];
            for pos in [0, 63, 64, 126, 127, 255, 511, 512, 575, len - 2, len - 1] {
                if pos >= len {
                    continue;
                }
                bytes[pos] = b'a';
                if pos + 1 < len {
                    bytes[pos + 1] = b'b';
                }
                assert_eq!(single.find(bytes), Some(pos));
                assert_eq!(single.rfind(bytes), Some(pos));
                assert_eq!(different.find(bytes), Some(pos));
                assert_eq!(pair.find(bytes), Some(pos));
                assert_eq!(pair.rfind(bytes), (pos + 1 < len).then_some(pos + 1));
                bytes[pos..len.min(pos + 2)].fill(b'x');
            }
            bytes.fill(b'a');
            let mut next = 0;
            assert!(!double.scan_pairs(bytes, |hit| {
                assert_eq!(hit, next);
                next += 1;
                false
            }));
            assert_eq!(next, len - 1);
            bytes.fill(b'x');
        }
    }
}

#[test]
fn search_and_verify_at_every_lane_and_unaligned_tail() {
    let letters = Shufti::new(&std::array::from_fn(|i| (i as u8).is_ascii_alphanumeric()));
    let truffle = Shufti::new(&std::array::from_fn(|i| i >> 4 == i & 15));
    let different = Vermicelli::byte(b'a', false, true);
    let pair = Vermicelli::masked([0x30, b'A'], [0xf0, 0xdf]);
    let mut storage = [b'a'; 320];
    for offset in 0..32 {
        for len in [
            31, 32, 33, 63, 64, 65, 95, 96, 97, 127, 128, 129, 255, 256, 257,
        ] {
            let data = &mut storage[offset..offset + len];
            for index in 0..len {
                // 0x33 is the only matching high/low nibble pair in the buffer.
                data[index] = b'3';
                assert_eq!(different.find(data), Some(index));
                assert_eq!(different.rfind(data), Some(index));
                assert_eq!(truffle.find(data), Some(index));
                assert_eq!(truffle.rfind(data), Some(index));
                assert_eq!(pair.find(data), Some(index));
                assert_eq!(pair.rfind(data), (index + 1 < len).then_some(index + 1));
                assert!(letters.all(data));
                data[index] = 0xff;
                assert!(!letters.all(data));
                assert_eq!(letters.search::<true, true>(data), Some(index));
                data[index] = b'a';
            }
        }
    }
}

#[test]
fn byte_masks_and_packed_prefixes_preserve_non_letters() {
    for byte in 0..=255u8 {
        let lanes = std::array::from_fn(|i| (byte >> i & 1) | 0xfe);
        assert_eq!(bits::low_bits(lanes), byte);
        let data: [u8; 19] = std::array::from_fn(|i| byte.wrapping_add(i as u8));
        for size in 0..=data.len() {
            let input = &data[..size];
            let mut expected = input.to_ascii_uppercase();
            assert!(compare::matches_uppercase(input, &expected));
            for i in 0..size {
                expected[i] ^= 128;
                assert!(!compare::matches_uppercase(input, &expected));
                expected[i] ^= 128;
            }
        }
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[test]
fn x86_keys_preserve_duplicates_and_stop_at_requested_lane() {
    let available = std::arch::is_x86_feature_detected!("avx2");
    for n in [
        30, 31, 32, 33, 34, 63, 64, 65, 128, 129, 130, 161, 289, 512, 513, 568, 569, 1008, 1009,
        1010, 1516,
    ] {
        let input = vec![b'a'; n];
        for count in [1, 3, 31, 32, 33, 63, 64, 95, 129, 504, 505, 1008, n] {
            let mut output = Vec::new();
            let status = Vermicelli::scan_keys::<true>(&input, *b"AA", [0xdf; 2], |i| {
                output.push(i);
                output.len() == count
            });
            if available && n >= 33 {
                assert_eq!(status, Some(count < n));
                assert_eq!(output, (0..count.min(n - 1)).collect::<Vec<_>>());
            } else {
                assert_eq!(status, None);
                assert!(output.is_empty());
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn exact_pair_alignment_preserves_every_start_and_early_stop() {
    if !std::arch::is_x86_feature_detected!("avx512bw") {
        return;
    }
    let bytes = [b'a'; 1152];
    for pad in 0..64 {
        // Vary input alignment and tail overlap across vector groups.
        for n in [513, 575, 576, 577, 769, 1024, 1025] {
            let data = &bytes[pad..pad + n];
            for stop in [0, 31, 62, 63, 64, 255, 256, 511, n - 2, n - 1] {
                let mut count = 0;
                let stopped = Vermicelli::scan_keys::<true>(data, *b"aa", [255; 2], |i| {
                    assert_eq!(i, count);
                    count += 1;
                    i == stop
                });
                assert_eq!(stopped, Some(stop < n - 1));
                assert_eq!(count, (stop + 1).min(n - 1));
            }
        }
    }
    let bytes = b"abaBABab".repeat(140);
    for pad in 0..64 {
        let data = &bytes[pad..];
        let mut expected = data
            .windows(2)
            .enumerate()
            .filter(|(_, pair)| *pair == b"ab");
        let stopped = Vermicelli::scan_keys::<true>(data, *b"ab", [255; 2], |i| {
            assert_eq!(expected.next().unwrap().0, i);
            false
        });
        assert_eq!(stopped, Some(false));
        assert_eq!(expected.next(), None);
    }
}

#[test]
fn exact_byte_keys_across_vector_groups_and_partial_tails() {
    let key = Vermicelli::byte(0xfe, false, false);
    for len in [511, 512, 513, 575, 576, 577, 1023, 1024, 1025] {
        for shift in 0..64 {
            let mut buf = vec![0xde; len + shift];
            let data = &mut buf[shift..];
            assert_eq!(key.find(data), None);
            assert_eq!(key.rfind(data), None);
            for i in [0, 63, 64, 510, 511, 512, 575, 1023, len - 1] {
                if i < len {
                    data[i] = 0xfe;
                }
            }
            let hits: Vec<_> = data
                .iter()
                .enumerate()
                .filter_map(|(i, &b)| (b == 0xfe).then_some(i))
                .collect();
            assert_eq!(key.find(data), hits.first().copied());
            assert_eq!(key.rfind(data), hits.last().copied());
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            for stop in [1, 4, hits.len() + 1] {
                let mut actual = Vec::new();
                let result = Vermicelli::scan_keys::<false>(data, [0xfe, 0], [255, 0], |offset| {
                    actual.push(offset);
                    actual.len() == stop
                });
                if let Some(stopped) = result {
                    assert_eq!(stopped, stop <= hits.len());
                    assert_eq!(actual, hits[..stop.min(hits.len())]);
                }
            }
        }
    }
}

#[test]
fn sparse_pair_keys_across_vector_groups_and_partial_tails() {
    // A 64-byte load contains 63 complete pair starts. Force matches
    // at either edge of an eight-vector group and in the overlapping tail.
    for len in [513, 567, 568, 569, 1008, 1009, 1010, 1513] {
        let mut input = vec![b'x'; len];
        for start in 0..len {
            input.fill(b'x');
            input[start] = b'A';
            if start + 1 < len {
                input[start + 1] = b'b';
            }
            for key in [
                Vermicelli::pair(*b"Ab", false),
                Vermicelli::masked(*b"ab", [0xdf, 0x7f]),
            ] {
                assert_eq!(key.find(&input), Some(start));
                assert_eq!(key.rfind(&input), (start + 1 < len).then_some(start + 1));
            }
        }
    }
}

#[test]
fn sixteen_byte_class_masks_cover_every_lane_subset() {
    for (class, accepted, rejected) in [
        (
            Shufti::new(&std::array::from_fn(|i| (i as u8).is_ascii_digit())),
            b'6',
            0xff,
        ),
        (
            Shufti::new(&std::array::from_fn(|i| i >> 4 == (i & 15))),
            0xff,
            0xfe,
        ),
    ] {
        for mask in 0..=u16::MAX {
            let input: [u8; 16] = std::array::from_fn(|i| {
                if mask & (1 << i) != 0 {
                    accepted
                } else {
                    rejected
                }
            });
            assert_eq!(
                class.find(&input),
                (mask != 0).then(|| mask.trailing_zeros() as usize)
            );
            assert_eq!(
                class.rfind(&input),
                (mask != 0).then(|| 15 - mask.leading_zeros() as usize)
            );
            assert_eq!(class.all(&input), mask == u16::MAX);
        }
    }
}
