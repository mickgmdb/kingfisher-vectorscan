//! Exercise the import path with databases produced by the linked reference.
#![cfg(all(feature = "native", feature = "rust", target_endian = "little"))]

use kingfisher_vectorscan::{
    rust::{CompiledDatabase, Ext},
    Flag, Scan, ScanMode,
};
use kingfisher_vectorscan_sys as hs;
use std::ptr::{null, null_mut};

#[path = "support/native.rs"]
mod native;
use native::Native;

fn compile(literal: &[u8], flag: Flag, id: u32, mode: ScanMode) -> Native {
    compile_bank(&[(literal, flag, id)], mode)
}

fn compile_bank(rules: &[(&[u8], Flag, u32)], mode: ScanMode) -> Native {
    let words: Vec<_> = rules.iter().map(|r| r.0.as_ptr().cast()).collect();
    let flags: Vec<_> = rules.iter().map(|r| r.1.bits()).collect();
    let ids: Vec<_> = rules.iter().map(|r| r.2).collect();
    let lengths: Vec<_> = rules.iter().map(|r| r.0.len()).collect();
    let mut db = null_mut();
    let mut error = null_mut();
    // SAFETY: all buffers live through compilation.
    unsafe {
        assert_eq!(
            hs::hs_compile_lit_multi(
                words.as_ptr(),
                flags.as_ptr(),
                ids.as_ptr(),
                lengths.as_ptr(),
                rules.len() as u32,
                mode.bits(),
                null(),
                &mut db,
                &mut error
            ),
            0
        );
        Native::from_raw(db)
    }
}

fn archive(native: &Native) -> Vec<u8> {
    let mut bytes = null_mut();
    let mut size = 0;
    // SAFETY: the reference uses its default misc allocator.
    unsafe {
        assert_eq!(
            hs::hs_serialize_database(native.db, &mut bytes, &mut size),
            0
        );
        let copy = std::slice::from_raw_parts(bytes.cast(), size).to_vec();
        libc::free(bytes.cast());
        copy
    }
}

fn events(db: &CompiledDatabase, input: &[u8], width: usize) -> Vec<(u32, u64, u64, u32)> {
    let mut got = Vec::new();
    let mut report = |id, from, to, flags| {
        got.push((id, from, to, flags));
        Scan::Continue
    };
    let mut scanner = db.scanner();
    if db.mode() == ScanMode::BLOCK {
        scanner.scan(input, report);
    } else if db.mode() == ScanMode::VECTORED {
        scanner.scan_vectored(input.chunks(width), report).unwrap();
    } else {
        for chunk in input.chunks(width) {
            scanner.scan(chunk, &mut report);
        }
        scanner.finish(report);
    }
    got
}

#[test]
fn import_native_noodle_and_reencode() {
    for mode in [
        ScanMode::BLOCK,
        ScanMode::VECTORED,
        ScanMode::STREAM,
        ScanMode::STREAM | ScanMode::SOM_LARGE,
        ScanMode::STREAM | ScanMode::SOM_MEDIUM,
        ScanMode::STREAM | ScanMode::SOM_SMALL,
    ] {
        for flag in [
            Flag::empty(),
            Flag::CASELESS,
            Flag::SINGLEMATCH,
            Flag::CASELESS | Flag::SINGLEMATCH,
            Flag::SOM_LEFTMOST,
            Flag::SOM_LEFTMOST | Flag::CASELESS,
        ] {
            for word in [
                &b"X"[..],
                b"aa",
                b"a\0B",
                b"abCd",
                b"#@![]",
                b"\x80\xff?abX",
                b"aB[!0_+",
                b"12345678",
                b"x12345678",
                b"abcdefghijk",
                b"\0aBbC#\xffa\x80D",
                &[b'Q'; 110],
                &[b'r'; 111],
                &[b'o'; 112],
                &[b'S'; 256],
            ] {
                let mut reference = compile(word, flag, 0x1234_5678, mode);
                let original = archive(&reference);
                let imported = CompiledDatabase::deserialize(&original)
                    .unwrap_or_else(|err| panic!("{word:?} {flag:?} {mode:?}: {err:?}"));
                let portable = imported.serialize();
                assert!(portable.starts_with(b"VSRD"));
                let restored = CompiledDatabase::deserialize(&portable).unwrap();
                let input = [
                    word,
                    word,
                    &word.to_ascii_lowercase(),
                    &word.to_ascii_uppercase(),
                    word,
                ]
                .concat();
                for width in (1..=word.len() + 1).filter(|&w| w < 10 || w.abs_diff(word.len()) <= 1)
                {
                    let chunks = if mode == ScanMode::BLOCK {
                        vec![input.as_slice()]
                    } else {
                        input.chunks(width).collect()
                    };
                    let want = reference.scan(&chunks, mode);
                    assert!(!want.is_empty());
                    assert_eq!(events(&imported, &input, width), want);
                    assert_eq!(events(&restored, &input, width), want);
                }
            }
        }
    }
}

#[test]
fn reject_truncation_corruption_and_incomplete_suffixes() {
    let mut bytes = archive(&compile(b"abcd", Flag::empty(), 1, ScanMode::BLOCK));
    for n in 0..bytes.len() {
        assert!(CompiledDatabase::deserialize(&bytes[..n]).is_err());
    }
    bytes[64] ^= 1;
    assert!(CompiledDatabase::deserialize(&bytes).is_err());
    let long = archive(&compile(b"0123456789", Flag::empty(), 1, ScanMode::BLOCK));
    let db = CompiledDatabase::deserialize(&long).unwrap();
    assert!(events(&db, b"xx23456789", 1).is_empty());
}

#[test]
fn regex_compiler_can_also_emit_a_self_contained_literal() {
    let compile_regex = |expr: &str| {
        let db =
            Native::compile(&[(expr, Flag::empty(), Ext::default())], ScanMode::BLOCK).unwrap();
        archive(&db)
    };
    let simple = CompiledDatabase::deserialize(&compile_regex("abCd")).unwrap();
    assert_eq!(events(&simple, b"-abCd-", 1), [(1, 0, 5, 0)]);
    let suffix = CompiledDatabase::deserialize(&compile_regex("abCd$")).unwrap();
    assert_eq!(events(&suffix, b"-abCd\n", 1), [(1, 0, 5, 0)]);
    assert!(events(&suffix, b"-abCd-", 1).is_empty());
    let exact = CompiledDatabase::deserialize(&compile_regex("^abCd$")).unwrap();
    assert_eq!(events(&exact, b"abCd\n", 1), [(1, 0, 4, 0)]);
    assert!(events(&exact, b"-abCd\n", 1).is_empty());
    let alternatives = CompiledDatabase::deserialize(&compile_regex("^(?:foo|barbaz)$")).unwrap();
    assert_eq!(events(&alternatives, b"foo", 1), [(1, 0, 3, 0)]);
    assert_eq!(events(&alternatives, b"barbaz\n", 1), [(1, 0, 6, 0)]);
    for expr in ["^abc.*xyz$", "a(?i:b)Cd$", "abc.*xyz", "abCd[0-9]+"] {
        let bytes = compile_regex(expr);
        assert!(CompiledDatabase::valid_archive(&bytes));
        assert!(CompiledDatabase::deserialize(&bytes).is_err(), "{expr}");
    }
}

fn compare_bank(words: &[&[u8]], flags: &[Flag], mode: ScanMode) {
    let rules: Vec<_> = words
        .iter()
        .enumerate()
        .map(|(i, &word)| {
            (
                word,
                flags[i % flags.len()],
                (i as u32).wrapping_mul(0x367d_cd1d),
            )
        })
        .collect();
    let mut native = compile_bank(&rules, mode);
    let bytes = archive(&native);
    let imported = CompiledDatabase::deserialize(&bytes).unwrap_or_else(|e| {
        panic!(
            "{} literals, first {:?}, {flags:?} {mode:?}: {e:?}",
            words.len(),
            words[0]
        )
    });
    let restored = CompiledDatabase::deserialize(&imported.serialize()).unwrap();
    let mut input = Vec::new();
    for word in words.iter().rev() {
        input.extend_from_slice(word);
        input.extend_from_slice(&word.to_ascii_uppercase());
        input.extend_from_slice(word);
        input.push(b' ');
    }
    for width in [1, 3, 7, 19, input.len()] {
        let chunks = if mode == ScanMode::BLOCK {
            vec![input.as_slice()]
        } else {
            input.chunks(width).collect()
        };
        let want = native.scan(&chunks, mode);
        assert!(want.len() >= words.len());
        for db in [&imported, &restored] {
            let mut actual = events(db, &input, width);
            actual.sort_unstable();
            assert_eq!(
                actual,
                want,
                "{} literals, {flags:?} {mode:?}, {width}",
                words.len()
            );
        }
        if mode == ScanMode::BLOCK {
            break;
        }
    }
}

#[test]
fn import_native_teddy_and_fdr() {
    for mode in [
        ScanMode::BLOCK,
        ScanMode::STREAM | ScanMode::SOM_LARGE,
        ScanMode::VECTORED,
    ] {
        for flags in [
            &[Flag::empty()][..],
            &[Flag::CASELESS],
            &[Flag::CASELESS, Flag::empty()],
            &[Flag::SINGLEMATCH],
            &[Flag::SINGLEMATCH, Flag::empty()],
            &[Flag::SOM_LEFTMOST, Flag::empty()],
            &[Flag::CASELESS | Flag::SINGLEMATCH, Flag::SINGLEMATCH],
            &[Flag::SOM_LEFTMOST],
            &[Flag::CASELESS | Flag::SOM_LEFTMOST, Flag::SOM_LEFTMOST],
        ] {
            let mode = if !flags[0].contains(Flag::SOM_LEFTMOST) {
                mode & !ScanMode::SOM_LARGE
            } else {
                mode
            };
            compare_bank(&[b"foo", b"bar"], flags, mode);
            compare_bank(
                &[
                    b"a",
                    b"abc",
                    b"bc",
                    b"abCd",
                    b"x\x00y",
                    b"\x81\xff",
                    b"goldfish",
                    b"fish",
                ],
                flags,
                mode,
            );
            compare_bank(
                &[b"test123456789", b"bar", b"lowercase.Test123", b"hello"],
                flags,
                mode,
            );
            compare_bank(&[b"abc", b"abc", b"abc"], flags, mode);
            compare_bank(&[b"abc", b"abc", b"xyz"], flags, mode);
            compare_bank(&[b"0123456789", b"0123456789"], flags, mode);
            compare_bank(&[b"12345678", b"xyz12345678", b"W12345678"], flags, mode);
            compare_bank(&[b"foo", &[b'H'; 200]], flags, mode);
            // word11 is a trigger for a delayed report of word111.
            let numbered: Vec<_> = (0..224).map(|i| format!("word{i}").into_bytes()).collect();
            let prefixes: Vec<_> = numbered.iter().map(Vec::as_slice).collect();
            compare_bank(&prefixes, flags, mode);
            for n in [16, 80, 500] {
                let generated: Vec<_> = (0..n).map(|i| format!("ab{i}key").into_bytes()).collect();
                let words: Vec<_> = generated.iter().map(Vec::as_slice).collect();
                compare_bank(&words, flags, mode);
            }
        }
    }
}

fn word(bytes: &[u8], i: usize) -> usize {
    u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap()) as usize
}

// Deliberately recompute the original CRC. Offsets and instructions must
// still be checked when the transport checksum succeeds.
fn update_crc(bytes: &mut [u8]) {
    let n = word(bytes, 8);
    let mut crc = 0;
    for &byte in &bytes[32..32 + n] {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ ((crc & 1).wrapping_neg() & 0x82f6_3b78);
        }
    }
    bytes[20..24].copy_from_slice(&crc.to_le_bytes());
}

fn reject_word(original: &[u8], index: usize, value: u32) {
    let mut bytes = original.to_vec();
    bytes[index..index + 4].copy_from_slice(&value.to_le_bytes());
    update_crc(&mut bytes);
    assert!(CompiledDatabase::valid_archive(&bytes));
    assert!(
        CompiledDatabase::deserialize(&bytes).is_err(),
        "{index} -> {value}"
    );
}

#[test]
fn import_shared_literal_report_keys() {
    for mode in [ScanMode::BLOCK, ScanMode::VECTORED, ScanMode::STREAM] {
        for flags in [
            Flag::empty(),
            Flag::SINGLEMATCH,
            Flag::CASELESS,
            Flag::CASELESS | Flag::SINGLEMATCH,
            Flag::SOM_LEFTMOST,
            Flag::CASELESS | Flag::SOM_LEFTMOST,
        ] {
            let mode = if mode == ScanMode::STREAM && flags.contains(Flag::SOM_LEFTMOST) {
                mode | ScanMode::SOM_LARGE
            } else {
                mode
            };
            // The short key and its extensions can all report on the
            // same byte. Keep one event and the earliest eligible start.
            let rules: &[(&[u8], Flag, u32)] = &[
                (b"suffix", flags, 901),
                (b"fix", flags, 901),
                (b"longersuffix", flags, 901),
                (b"thunder", flags, 7),
                (b"under", flags, 7),
                (b"apart", flags, 55),
            ];
            let mut native = compile_bank(rules, mode);
            let bytes = archive(&native);
            assert_eq!(word(&bytes, 32 + 44), 2);
            let db = CompiledDatabase::deserialize(&bytes).unwrap();
            let copy = CompiledDatabase::deserialize(&db.serialize()).unwrap();
            let input = b"--longersuffix--thunder--fix--under--apart--SUFFIX--THUNDER--suffix";
            for width in [1, 2, 5, 12, 17, input.len()] {
                let chunks = if mode == ScanMode::BLOCK {
                    vec![&input[..]]
                } else {
                    input.chunks(width).collect()
                };
                let expected = native.scan_ordered(&chunks, mode);
                assert_eq!(expected[0].0, 901);
                assert_eq!(
                    expected[0].1,
                    if flags.contains(Flag::SOM_LEFTMOST) {
                        2
                    } else {
                        0
                    }
                );
                assert_eq!(expected[0].2, 14);
                assert_eq!(expected[1].0, 7);
                assert_eq!(events(&db, input, width), expected);
                assert_eq!(events(&copy, input, width), expected);
                if mode == ScanMode::BLOCK {
                    break;
                }
            }
        }
    }
}

#[test]
fn shared_literal_keys_across_the_flat_log_boundary() {
    let mode = ScanMode::BLOCK;
    // Dedupe logs above 256 bits need the multibit summary word.
    let words = (0..257)
        .flat_map(|i| [format!("foo{i:03}!"), format!("oo{i:03}!")])
        .collect::<Vec<_>>();
    let rules = words
        .iter()
        .enumerate()
        .map(|(i, s)| (s.as_bytes(), Flag::empty(), 901 - (i / 2) as u32))
        .collect::<Vec<_>>();
    let mut native = compile_bank(&rules, mode);
    let bytes = archive(&native);
    assert_eq!(word(&bytes, 32 + 44), 257);
    assert_eq!(word(&bytes, 32 + 48), 48);
    let imported = CompiledDatabase::deserialize(&bytes).unwrap();
    let data = b"foo256!oo000!foo000!foo128!oo256!";
    let expected = native.scan_ordered(&[data], mode);
    assert_eq!(expected.len(), 5);
    assert_eq!(events(&imported, data, data.len()), expected);
    reject_word(&bytes, 32 + 48, 32);
    // When FDR folds an included suffix, the jump must identify
    // its exact confirmation bucket and matching child program.
    let table = 32 + word(&bytes, 32 + 52);
    if let Some(jump) = (32 + 512 + 24..table)
        .step_by(8)
        .find(|&i| bytes[i] == 61 && bytes[i - 24] == 37 && bytes[i + 1].is_power_of_two())
    {
        reject_word(&bytes, jump, 61);
        reject_word(&bytes, jump + 4, 0);
        reject_word(&bytes, jump + 4, (jump - 32 - 24) as u32);
        reject_word(&bytes, jump + 4, word(&bytes, jump + 4) as u32 + 1);
    }
}

#[test]
fn literal_dedupe_sentinel_requires_pending_start_reports() {
    for flags in [Flag::empty(), Flag::SINGLEMATCH] {
        // A SOM bank needs a catch-up even on an unrelated report
        // without a key, including an exhaustible report.
        let mixed = [
            (b"abc".as_slice(), Flag::SOM_LEFTMOST, 91),
            (b"bc", Flag::SOM_LEFTMOST, 91),
            (b"non", flags, 301),
        ];
        let mut native = compile_bank(&mixed, ScanMode::BLOCK);
        let db = CompiledDatabase::deserialize(&archive(&native)).unwrap();
        let input = b"abc non bc non";
        assert_eq!(
            events(&db, input, input.len()),
            native.scan_ordered(&[input], ScanMode::BLOCK)
        );

        // A medium literal has its own copy of the keyed report. Keep
        // the shorter two references valid while changing that copy
        // to a previously unseen ID with the unkeyed sentinel.
        let plain = [
            (b"abc".as_slice(), flags, 91),
            (b"bc", flags, 91),
            (b"mediumabc", flags, 91),
        ];
        let mut bytes = archive(&compile_bank(&plain, ScanMode::BLOCK));
        assert!(CompiledDatabase::deserialize(&bytes).is_ok());
        let table = 32 + word(&bytes, 32 + 52);
        let medium = (32 + 512..table)
            .step_by(8)
            .find(|&i| bytes[i] == 53)
            .unwrap();
        let pc = medium + 16;
        let mut set =
            |at: usize, value: u32| bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        if flags.contains(Flag::SINGLEMATCH) {
            set(32 + 20, 2);
            set(pc + 4, 1);
            set(pc + 20, u32::MAX);
            set(pc + 36, 301);
            set(pc + 44, 1);
        } else {
            set(pc + 4, u32::MAX);
            set(pc + 8, 301);
        }
        update_crc(&mut bytes);
        assert!(CompiledDatabase::valid_archive(&bytes));
        assert!(CompiledDatabase::deserialize(&bytes).is_err());
    }
}

#[test]
fn reject_inconsistent_shared_literal_report_programs() {
    for flags in [Flag::empty(), Flag::SINGLEMATCH, Flag::SOM_LEFTMOST] {
        let rules: &[(&[u8], Flag, u32)] = &[
            (b"abc", flags, 91),
            (b"bc", flags, 91),
            (b"xyz", flags, 7),
            (b"yz", flags, 7),
        ];
        let bytes = archive(&compile_bank(rules, ScanMode::BLOCK));
        assert!(CompiledDatabase::deserialize(&bytes).is_ok());
        assert_eq!(word(&bytes, 32 + 44), 2);
        let table = 32 + word(&bytes, 32 + 52);
        assert_eq!((word(&bytes, table), word(&bytes, table + 4)), (7, 91));
        reject_word(&bytes, 32 + 44, u32::MAX);
        reject_word(&bytes, 32 + 48, 0);
        reject_word(&bytes, 32 + 52, 0);
        reject_word(&bytes, 32 + 52, (table - 31) as u32);
        reject_word(&bytes, 32 + 52, word(&bytes, 32 + 96) as u32);
        reject_word(&bytes, table, 8);
        reject_word(&bytes, table + 4, 7);
        let (opcode, key, adjust, jump) = if flags.contains(Flag::SOM_LEFTMOST) {
            (29, 4, 8, 12)
        } else if flags.contains(Flag::SINGLEMATCH) {
            (28, 4, 8, 12)
        } else {
            (37, 4, 12, 16)
        };
        let pc = (32 + 512..table)
            .step_by(8)
            .find(|&i| bytes[i] == opcode)
            .unwrap();
        reject_word(&bytes, pc + key, 2);
        reject_word(&bytes, pc + key, u32::MAX);
        reject_word(&bytes, pc + key, 1 - word(&bytes, pc + key) as u32);
        reject_word(&bytes, pc + adjust, 1);
        reject_word(&bytes, pc + jump, 8);
    }
}

#[test]
fn import_delayed_and_long_literals_with_shared_report_keys() {
    let long_word = format!("{}suffix", "aB".repeat(80));
    let data = format!(
        "word11!word111!111!{long_word}!fix!{}!{}!word111",
        &long_word[1..],
        long_word.to_ascii_uppercase()
    );
    for mode in [ScanMode::BLOCK, ScanMode::STREAM, ScanMode::VECTORED] {
        for flag in [
            Flag::empty(),
            Flag::CASELESS,
            Flag::SINGLEMATCH,
            Flag::SOM_LEFTMOST,
            Flag::SOM_LEFTMOST | Flag::CASELESS,
        ] {
            let mode = if mode == ScanMode::STREAM && flag.contains(Flag::SOM_LEFTMOST) {
                mode | ScanMode::SOM_LARGE
            } else {
                mode
            };
            // A delayed byte extends the first literal. Its report
            // shares an ID with the suffix of the resulting word.
            let rules: &[(&[u8], Flag, u32)] = &[
                (b"word11", flag, 1),
                (b"word111", flag, 2),
                (b"111", flag, 2),
                (long_word.as_bytes(), flag, 91),
                (b"fix", flag, 91),
            ];
            let mut native = compile_bank(rules, mode);
            let bytes = archive(&native);
            assert_eq!(word(&bytes, 32 + 44), 2);
            assert_eq!(word(&bytes, 32 + 260), 1);
            assert_eq!(word(&bytes, 32 + 108) != 0, mode != ScanMode::BLOCK);
            let db = CompiledDatabase::deserialize(&bytes).unwrap();
            let copy = CompiledDatabase::deserialize(&db.serialize()).unwrap();
            for width in [1, 6, 31, 32, 33, long_word.len() - 1, data.len()] {
                let chunks = if mode == ScanMode::BLOCK {
                    vec![data.as_bytes()]
                } else {
                    data.as_bytes().chunks(width).collect()
                };
                let expected = native.scan_ordered(&chunks, mode);
                assert!(expected.iter().any(|e| e.0 == 91));
                assert_eq!(events(&db, data.as_bytes(), width), expected);
                assert_eq!(events(&copy, data.as_bytes(), width), expected);
                if mode.contains(ScanMode::STREAM) && width == 6 {
                    // The first write ends just before the delayed
                    // byte. Later writes stop within the long prefix.
                    let mut scanner = db.scanner();
                    let mut got = Vec::new();
                    let mut record = |id, from, to, flags| {
                        got.push((id, from, to, flags));
                        Scan::Continue
                    };
                    for chunk in chunks {
                        scanner.scan(chunk, &mut record);
                        scanner = copy.expand(&scanner.compress().unwrap()).unwrap();
                    }
                    scanner.finish(record);
                    assert_eq!(got, expected);
                }
                if mode == ScanMode::BLOCK {
                    break;
                }
            }
        }
    }
}

#[test]
fn shared_long_checks_clear_work_between_exhaustible_alternatives() {
    let full = format!("{}suffix", "aB".repeat(80));
    let words = [
        full.as_bytes(),
        &full.as_bytes()[3..],
        &full.as_bytes()[7..],
    ];
    let rules = words.map(|s| (s, Flag::SINGLEMATCH, 91));
    for mode in [ScanMode::BLOCK, ScanMode::STREAM, ScanMode::VECTORED] {
        let mut native = compile_bank(&rules, mode);
        let bytes = archive(&native);
        let db = CompiledDatabase::deserialize(&bytes).unwrap();
        for text in words {
            let data = [text, b"!", words[0]].concat();
            let chunks = if mode == ScanMode::BLOCK {
                vec![data.as_slice()]
            } else {
                data.chunks(13).collect()
            };
            let expected = native.scan_ordered(&chunks, mode);
            assert_eq!(expected, [(91, 0, text.len() as u64, 0)]);
            assert_eq!(events(&db, &data, 13), expected);
        }
        // The unsuccessful first check jumps to CLEAR_WORK_DONE,
        // which must precede another confirmation of the same ID.
        let table = 32 + word(&bytes, 32 + 96) + 256;
        let pc = 32 + word(&bytes, table);
        let clear = pc + word(&bytes, pc + 12);
        assert_eq!(bytes[clear], 55);
        reject_word(&bytes, pc + 12, 88);
        reject_word(&bytes, clear, 0);
        reject_word(&bytes, clear + 8, 38);
    }
}

#[test]
fn reject_misplaced_delayed_programs_and_history_tables() {
    let shared = format!("{}suffix", "aB".repeat(80));
    let other = format!("{}end", "Yz".repeat(90));
    let f = Flag::empty();
    let rules: &[(&[u8], Flag, u32)] = &[
        (b"word11", f, 1),
        (b"word111", f, 2),
        (b"111", f, 2),
        (shared.as_bytes(), f, 91),
        (b"fix", f, 91),
        (other.as_bytes(), Flag::CASELESS, 200),
    ];
    let bytes = archive(&compile_bank(rules, ScanMode::STREAM));
    assert!(CompiledDatabase::deserialize(&bytes).is_ok());
    let keys = word(&bytes, 32 + 52);
    let history = word(&bytes, 32 + 108);
    let index = 32 + word(&bytes, 32 + 140);
    let delayed = 32 + word(&bytes, index);
    assert_eq!(bytes[delayed + 32], 37);
    reject_word(&bytes, 32 + 140, history as u32);
    reject_word(&bytes, index, keys as u32);
    reject_word(&bytes, delayed + 36, u32::MAX);
    reject_word(&bytes, 32 + 280, 0);
    reject_word(&bytes, 32 + 100, word(&bytes, 32 + 96) as u32);
    reject_word(&bytes, 32 + 108, keys as u32);
    reject_word(&bytes, 32 + 108, history as u32 + 1);
    reject_word(&bytes, 32 + 348, 0);
    let base = 32 + history;
    assert_eq!(history + word(&bytes, base), keys);
    for field in [0, 4, 8, 12, 16, 20, 24, 28, 32] {
        reject_word(&bytes, base + field, u32::MAX);
    }
    for offset in [4, 16] {
        let first = base + word(&bytes, base + offset);
        let count = 1usize << bytes[base + offset + 8];
        let slot = (first..first + 8 * count)
            .step_by(8)
            .find(|&i| word(&bytes, i) != 0)
            .unwrap();
        reject_word(&bytes, slot, 1);
        reject_word(&bytes, slot + 4, 0);
        reject_word(&bytes, slot + 4, u32::MAX);
    }
}

#[test]
fn reject_invalid_confirmation_chains_and_report_jumps() {
    for n in [4, 128] {
        let words: Vec<_> = (0..n).map(|i| format!("word{i}")).collect();
        let rules: Vec<_> = words
            .iter()
            .enumerate()
            .map(|(i, w)| (w.as_bytes(), Flag::empty(), i as u32))
            .collect();
        let bytes = archive(&compile_bank(&rules, ScanMode::BLOCK));
        assert!(CompiledDatabase::deserialize(&bytes).is_ok());
        let delays = word(&bytes, 32 + 260);
        if delays != 0 {
            let base = 32 + word(&bytes, 32 + 140);
            let entry = 32 + word(&bytes, base);
            for off in [base, entry, entry + 8, entry + 16, entry + 24, entry + 32] {
                reject_word(&bytes, off, u32::MAX);
            }
        }
        let fdr = 32 + word(&bytes, 32 + 96) + 256;
        let confirm = fdr + word(&bytes, fdr + 16);
        let first = (0..16)
            .map(|i| confirm + i * 4)
            .find(|&i| word(&bytes, i) != 0)
            .unwrap();
        let bucket = confirm + word(&bytes, first);
        let index = bucket + 32;
        let end = index + (4 << word(&bytes, bucket + 16));
        let chain = (index..end)
            .step_by(4)
            .find(|&i| word(&bytes, i) != 0)
            .unwrap();
        let record = bucket + word(&bytes, chain);
        for offset in [
            fdr,
            fdr + 4,
            fdr + 8,
            fdr + 12,
            fdr + 16,
            fdr + 20,
            first,
            bucket + 16,
            bucket + 24,
            chain,
            record + 16,
            record + 24,
            record + 28,
        ] {
            reject_word(&bytes, offset, u32::MAX);
        }
        reject_word(&bytes, chain, 0);
        reject_word(&bytes, record + 8, 0);
    }
    let bytes = archive(&compile(
        b"word-with-prefix",
        Flag::SINGLEMATCH,
        37,
        ScanMode::STREAM,
    ));
    let noodle = 32 + word(&bytes, 32 + 96) + 256;
    let report = 32 + word(&bytes, noodle);
    for offset in [
        report + 4,
        report + 8,
        report + 12,
        report + 16,
        report + 24,
        report + 32,
        report + 44,
    ] {
        reject_word(&bytes, offset, u32::MAX);
    }
}

#[test]
fn import_single_sheng_outfix_and_resume() {
    let input = b"_x12a0c-c7C\x00a121212c\xff987abc\nAa91c-a7c!".repeat(7);
    for mode in [
        ScanMode::BLOCK,
        ScanMode::VECTORED,
        ScanMode::STREAM,
        ScanMode::STREAM | ScanMode::SOM_SMALL,
    ] {
        for flags in [Flag::empty(), Flag::SINGLEMATCH, Flag::CASELESS] {
            for expr in [
                ".",
                "[a-z]",
                "[a-z]{3,8}",
                "a[0-9]+c",
                "a.*c",
                "[[:alpha:]]+[[:digit:]]+",
            ] {
                let mut native =
                    Native::compile_ids(&[(expr, flags, Ext::default())], &[0x5678], mode).unwrap();
                let raw = archive(&native);
                let db = CompiledDatabase::deserialize(&raw)
                    .unwrap_or_else(|err| panic!("{expr} {flags:?} {mode:?}: {err:?}"));
                let saved = db.serialize();
                assert_eq!(db.serialized_size(), saved.len());
                assert_eq!(saved, db.serialize_source());
                assert_eq!(saved[..8], *b"VSRD\x04\0\0\0");
                let restored = CompiledDatabase::deserialize(&saved).unwrap();
                for width in [1, 7, 33, input.len()] {
                    let chunks: Vec<&[u8]> = input.chunks(width).collect();
                    let expected = if mode == ScanMode::BLOCK {
                        native.scan_ordered(&[&input], mode)
                    } else {
                        native.scan_ordered(&chunks, mode)
                    };
                    assert_eq!(
                        events(&db, &input, width),
                        expected,
                        "{expr} {flags:?} {mode:?}"
                    );
                    assert_eq!(events(&restored, &input, width), expected);
                    if mode.contains(ScanMode::STREAM) {
                        let mut scanner = db.scanner();
                        let mut got = Vec::new();
                        for chunk in chunks {
                            scanner.scan(chunk, |id, from, to, flags| {
                                got.push((id, from, to, flags));
                                Scan::Continue
                            });
                            scanner = restored.expand(&scanner.compress().unwrap()).unwrap();
                        }
                        assert_eq!(got, expected);
                    }
                }
            }
        }
    }
}

#[test]
fn reject_malformed_sheng_masks_aux_and_reports() {
    let db = Native::compile(
        &[("a[0-9]+c", Flag::empty(), Ext::default())],
        ScanMode::BLOCK,
    )
    .unwrap();
    let raw = archive(&db);
    CompiledDatabase::deserialize(&raw).unwrap();
    let info = 32 + word(&raw, 32 + 236);
    let nfa = 32 + word(&raw, info);
    assert_eq!(raw[nfa + 8], 17);
    let meta = nfa + 64 + 4096;
    let aux = nfa + word(&raw, meta + 4);
    let reports = nfa + word(&raw, meta + 8);
    for field in [
        32 + 236,
        info,
        nfa + 4,
        nfa + 20,
        nfa + 64,
        meta,
        meta + 4,
        meta + 8,
        meta + 12,
        meta + 16,
        meta + 20,
        aux,
        aux + 4,
        reports,
        reports + 4,
    ] {
        reject_word(&raw, field, u32::MAX);
    }
}

#[test]
fn sheng_report_lists_keep_callback_order_and_independent_exhaustion() {
    let input = b"---aaBzzz!ab________c";
    for mode in [ScanMode::BLOCK, ScanMode::STREAM, ScanMode::VECTORED] {
        let normal = Flag::empty();
        let once = Flag::SINGLEMATCH;
        for [a, b, c] in [[normal; 3], [once; 3], [normal, once, normal]] {
            let rules = [("[a-z]", a), ("[a-z]+", b), ("[a-z]{1}", c)]
                .map(|(expr, flags)| (expr, flags, Ext::default()));
            let mut native = Native::compile_ids(&rules, &[92, u32::MAX, 0], mode).unwrap();
            let bytes = archive(&native);
            let db = CompiledDatabase::deserialize(&bytes).unwrap();
            let saved = db.serialize();
            assert_eq!(saved.len(), db.serialized_size());
            assert_eq!(saved[27], 2);
            let restored = CompiledDatabase::deserialize(&saved).unwrap();
            assert_eq!(saved, restored.serialize());
            let chunks: Vec<_> = input.chunks(3).collect();
            let expected = if mode == ScanMode::BLOCK {
                native.scan_ordered(&[input], mode)
            } else {
                native.scan_ordered(&chunks, mode)
            };
            assert_eq!(events(&db, input, 3), expected);
            assert_eq!(events(&restored, input, 3), expected);
            let mut stopped = Vec::new();
            let mut scanner = restored.scanner();
            let mut stop = |id, from, to, flags| {
                stopped.push((id, from, to, flags));
                Scan::Terminate
            };
            let status = if mode == ScanMode::VECTORED {
                scanner.scan_vectored(input.chunks(3), &mut stop).unwrap()
            } else {
                scanner.scan(input, &mut stop)
            };
            assert!(matches!(status, Scan::Terminate));
            assert_eq!(stopped, &expected[..1]);
            if mode == ScanMode::STREAM {
                let mut scanner = db.scanner();
                let mut got = Vec::new();
                for chunk in chunks {
                    scanner.scan(chunk, |id, from, to, flags| {
                        got.push((id, from, to, flags));
                        Scan::Continue
                    });
                    scanner = restored.expand(&scanner.compress().unwrap()).unwrap();
                }
                assert_eq!(got, expected);
            }
        }
    }
}

#[test]
fn reject_invalid_sheng_program_references_and_exhaustion_keys() {
    let rules =
        ["[a-z]", "[a-z]+", "[a-z]{1}"].map(|expr| (expr, Flag::SINGLEMATCH, Ext::default()));
    let db = Native::compile_ids(&rules, &[8, 9, 10], ScanMode::STREAM).unwrap();
    let raw = archive(&db);
    CompiledDatabase::deserialize(&raw).unwrap();
    let info = 32 + word(&raw, 32 + 236);
    let nfa = 32 + word(&raw, info);
    let meta = nfa + 64 + 4096;
    let list = nfa + word(&raw, meta + 8);
    assert_eq!(word(&raw, list), 3);
    let first = word(&raw, list + 4);
    let second = word(&raw, list + 8);
    reject_word(&raw, list, 4);
    reject_word(&raw, list + 8, first as u32);
    reject_word(&raw, list + 4, 511);
    reject_word(&raw, list + 8, second as u32 + 1);
    reject_word(&raw, 32 + first + 4, 9);
    reject_word(&raw, 32 + 20, 2);
    reject_word(&raw, 32 + 136, u32::MAX);
    reject_word(&raw, 32 + second + 20, word(&raw, 32 + first + 20) as u32);
}

#[test]
fn import_hybrid_shuffle_and_table_states() {
    let mut input = b"!a0".repeat(19);
    input.extend_from_slice(&[b'a'; 132]);
    input.extend_from_slice(&[b'7'; 20]);
    input.extend(0..=255);
    input.extend_from_slice(&b"x8".repeat(50));
    for mode in [ScanMode::BLOCK, ScanMode::STREAM, ScanMode::VECTORED] {
        for flags in [Flag::empty(), Flag::SINGLEMATCH, Flag::CASELESS] {
            for expr in [
                "[a-z]{17}[0-9]",
                "[a-z]{18}[0-9]{15}",
                "[a-z]{120}[0-9]",
                "([a-z][0-9]){20}",
            ] {
                let mut native =
                    Native::compile_ids(&[(expr, flags, Ext::default())], &[999], mode).unwrap();
                let bytes = archive(&native);
                let info = 32 + word(&bytes, 32 + 236);
                let nfa = 32 + word(&bytes, info);
                let ty = bytes[nfa + 8];
                let db = CompiledDatabase::deserialize(&bytes)
                    .unwrap_or_else(|e| panic!("{expr} {flags:?} {mode:?} type {ty}: {e:?}"));
                let stored = db.serialize();
                assert_eq!(db.serialized_size(), stored.len());
                assert_eq!(db.serialize_source(), stored);
                let copy = CompiledDatabase::deserialize(&stored).unwrap();
                assert_eq!(copy.serialize(), stored);
                for width in [1, 16, 127, input.len()] {
                    let chunks: Vec<_> = input.chunks(width).collect();
                    let expected = if mode == ScanMode::BLOCK {
                        native.scan_ordered(&[&input], mode)
                    } else {
                        native.scan_ordered(&chunks, mode)
                    };
                    assert!(!expected.is_empty());
                    assert_eq!(events(&db, &input, width), expected);
                    assert_eq!(events(&copy, &input, width), expected);
                    if mode == ScanMode::STREAM {
                        let mut scanner = db.scanner();
                        let mut hits = Vec::new();
                        for chunk in chunks {
                            scanner.scan(chunk, |id, from, to, flags| {
                                hits.push((id, from, to, flags));
                                Scan::Continue
                            });
                            scanner = copy.expand(&scanner.compress().unwrap()).unwrap();
                        }
                        assert_eq!(hits, expected);
                    }
                }
            }
        }
    }
}

#[test]
fn reject_bad_hybrid_headers_shuffles_and_rows() {
    // Large enough to need a hybrid table even for 64-byte shuffles.
    let db = Native::compile(
        &[("[a-z]{120}[0-9]", Flag::empty(), Ext::default())],
        ScanMode::BLOCK,
    )
    .unwrap();
    let raw = archive(&db);
    CompiledDatabase::deserialize(&raw).unwrap();
    let info = 32 + word(&raw, 32 + 236);
    let nfa = 32 + word(&raw, info);
    let m = nfa + 64;
    let (masks, rows) = match raw[nfa + 8] {
        19 => (304, 4400),
        23 => (320, 16704),
        ty => panic!("expected a hybrid table, got {ty}"),
    };
    let aux = nfa + word(&raw, m + 12);
    for bad in [0, 8, 63, 64, 98, 99, 112, 360] {
        reject_word(&raw, nfa + 4, bad);
    }
    for field in [
        nfa + 20,
        nfa + 24,
        nfa + 28,
        m,
        m + 4,
        m + 8,
        m + 12,
        m + 16,
        m + 24,
        m + 30,
        m + 34,
        m + 37,
        m + 296,
        m + 300,
        m + masks,
        m + rows,
        aux,
        aux + 4,
        aux + 8,
        aux + 12,
    ] {
        reject_word(&raw, field, u32::MAX);
    }
}

#[test]
fn import_wide_chains_with_partial_checkpoints_and_end_reports() {
    // Cover a single head, two heads off the same branch, and wide states
    // mixed with sparse rows carrying a final-newline report.
    for (expr, prefix, suffix) in [
        ("^[a-z][0-9]{263}[a-z]", "q", "x"),
        (
            "^[a-z][0-9]{263}(?:[a-z]{15}|[0-9]{12})",
            "q",
            "xxxxxxxxxxxxxxx",
        ),
        (
            concat!(
                "^[A-~][B-~][C-~][D-~][E-~][F-~][G-~][H-~]",
                "[I-~][J-~][K-~][L-~][M-~][N-~][O-~][P-~][Q-~][0-9]{263}$"
            ),
            "XXXXXXXXXXXXXXXXX",
            "",
        ),
    ] {
        let data = format!("{prefix}{}{suffix}", "4".repeat(263)).into_bytes();
        let mut broken = data.clone();
        broken[129] = b'!';
        for mode in [ScanMode::BLOCK, ScanMode::VECTORED, ScanMode::STREAM] {
            for flag in [Flag::empty(), Flag::SINGLEMATCH] {
                let mut native =
                    Native::compile_ids(&[(expr, flag, Ext::default())], &[0x87654321], mode)
                        .unwrap();
                let raw = archive(&native);
                let db = CompiledDatabase::deserialize(&raw).unwrap();
                let saved = db.serialize();
                let copy = CompiledDatabase::deserialize(&saved).unwrap();
                assert_eq!(copy.serialize(), saved);
                for input in [&data[..], &broken[..], &[data.as_slice(), b"\n"].concat()] {
                    for width in [1, 17, 256, 512] {
                        let chunks = if mode == ScanMode::BLOCK {
                            vec![input]
                        } else {
                            input.chunks(width).collect()
                        };
                        let expected = native.scan_ordered(&chunks, mode);
                        assert_eq!(expected.is_empty(), input == broken);
                        assert_eq!(events(&db, input, width), expected);
                        assert_eq!(events(&copy, input, width), expected);
                        if mode == ScanMode::STREAM && width == 17 {
                            let mut scanner = db.scanner();
                            let mut hits = Vec::new();
                            let mut report = |id, from, to, flags| {
                                hits.push((id, from, to, flags));
                                Scan::Continue
                            };
                            for chunk in chunks {
                                scanner.scan(chunk, &mut report);
                                scanner = copy.expand(&scanner.compress().unwrap()).unwrap();
                            }
                            scanner.finish(report);
                            assert_eq!(hits, expected);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn reject_bad_wide_headers_symbols_and_edges() {
    let native = Native::compile(
        &[("^[a-z][0-9]{263}[a-z]", Flag::empty(), Ext::default())],
        ScanMode::STREAM,
    )
    .unwrap();
    let raw = archive(&native);
    CompiledDatabase::deserialize(&raw).unwrap();
    let nfa = 32 + word(&raw, 32 + word(&raw, 32 + 236));
    let m = nfa + 64;
    assert_eq!((raw[nfa + 8], raw[m + 35]), (7, 1));
    let wide = nfa + word(&raw, m + 304);
    let first = wide + word(&raw, wide + 4);
    let len = word(&raw, first) & 0xffff;
    let edges = first + 2 + len.next_multiple_of(2);
    for at in [
        nfa + 24,
        nfa + 28,
        m + 28,
        m + 304,
        wide,
        wide + 4,
        first,
        first + 2,
        edges,
        edges + 2,
    ] {
        reject_word(&raw, at, u32::MAX);
    }
    // This graph starts in its only head. State 3 is an internal
    // symbol position and must never be referenced as a native ID.
    assert_eq!(word(&raw, m + 8), 2);
    reject_word(&raw, m + 8, 3);
    reject_word(&raw, edges, 3);
}

#[test]
fn import_word_outfix_and_resume_after_high_numbered_states() {
    let mut data = b"!a1abcdefgba2_123456b\na2!".to_vec();
    data.extend_from_slice(&[b'z'; 320]);
    data.extend_from_slice(b"01234567890?a1abcdefgb");
    for mode in [ScanMode::BLOCK, ScanMode::VECTORED, ScanMode::STREAM] {
        for expr in [
            "a[0-9]+.{7}b",
            "[a-z]{253}[0-9]+", // Exactly 256 states including the dead state.
            "[a-z]{311}[0-9]+",
            // Enough alphabet classes for a sparse Sherman suffix.
            concat!(
                "[a-z]{253}[A-~][B-~][C-~][D-~][E-~][F-~][G-~][H-~]",
                "[I-~][J-~][K-~][L-~][M-~][N-~][O-~][P-~][Q-~][0-9]+"
            ),
        ] {
            for flags in [Flag::empty(), Flag::SINGLEMATCH] {
                let mut native =
                    Native::compile_ids(&[(expr, flags, Ext::default())], &[0x5618], mode).unwrap();
                let bytes = archive(&native);
                let queue = 32 + word(&bytes, 32 + 236);
                let nfa = 32 + word(&bytes, queue);
                let db = CompiledDatabase::deserialize(&bytes).unwrap_or_else(|err| {
                    panic!("{expr} {mode:?} {flags:?} type {}: {err:?}", bytes[nfa + 8])
                });
                let saved = db.serialize();
                assert_eq!(db.serialized_size(), saved.len());
                let copy = CompiledDatabase::deserialize(&saved).unwrap();
                for width in [1, 13, 137, data.len()] {
                    let chunks: Vec<&[u8]> = data.chunks(width).collect();
                    let expected = if mode == ScanMode::BLOCK {
                        native.scan_ordered(&[&data], mode)
                    } else {
                        native.scan_ordered(&chunks, mode)
                    };
                    assert!(!expected.is_empty());
                    assert_eq!(events(&db, &data, width), expected);
                    assert_eq!(events(&copy, &data, width), expected);
                    if mode == ScanMode::STREAM {
                        let mut scanner = db.scanner();
                        let mut hits = Vec::new();
                        for chunk in chunks {
                            scanner.scan(chunk, |id, from, to, flags| {
                                hits.push((id, from, to, flags));
                                Scan::Continue
                            });
                            scanner = copy.expand(&scanner.compress().unwrap()).unwrap();
                        }
                        assert_eq!(hits, expected);
                    }
                }
                if matches!(bytes[nfa + 8], 6 | 19 | 23) {
                    assert_eq!(word(&bytes, nfa + 20), 256);
                    continue;
                }
                let first_sparse = nfa + word(&bytes, nfa + 64 + 16);
                let end = nfa + word(&bytes, nfa + 4);
                if first_sparse < end {
                    if matches!(bytes[nfa + 8], 20 | 24) {
                        reject_word(
                            &bytes,
                            first_sparse,
                            word(&bytes, first_sparse) as u32 & 0xffff,
                        );
                    }
                    reject_word(&bytes, first_sparse, u32::MAX);
                    reject_word(&bytes, first_sparse + 4, u32::MAX);
                }
                let header = match bytes[nfa + 8] {
                    7 => 308,
                    20 => 4400,
                    24 => 16704,
                    ty => panic!("expected 16-bit outfix, got type {ty}"),
                };
                reject_word(&bytes, nfa + 64 + header, u32::MAX);
                for offset in [24, 28, 64 + 8, 64 + 12, 64 + 16, 64 + 20] {
                    reject_word(&bytes, nfa + offset, u32::MAX);
                }
            }
        }
    }
}

#[test]
fn imported_sheng_assertions_report_before_lookahead_and_at_close() {
    for mode in [ScanMode::BLOCK, ScanMode::VECTORED, ScanMode::STREAM] {
        for expr in [
            "a[0-9]+c$",
            "[a-z]$",
            "[a-z]+$",
            r"a[0-9]+c\b",
            r"a[0-9]+c\B",
            r"a[0-9]+!\B",
            r"[A-Za-z!_]+\b",
            r"[A-Za-z!_]+\B",
        ] {
            for flags in [
                Flag::empty(),
                Flag::SINGLEMATCH,
                Flag::MULTILINE,
                Flag::SINGLEMATCH | Flag::MULTILINE,
            ] {
                let mut native =
                    Native::compile_ids(&[(expr, flags, Ext::default())], &[39], mode).unwrap();
                let raw = archive(&native);
                let db = CompiledDatabase::deserialize(&raw)
                    .unwrap_or_else(|e| panic!("{mode:?} {expr} {flags:?}: {e:?}"));
                let serialized = db.serialize();
                assert_eq!(db.serialized_size(), serialized.len());
                let copy = CompiledDatabase::deserialize(&serialized).unwrap();
                for input in [
                    &b""[..],
                    b"\n",
                    b"a123c",
                    b"a123c\n",
                    b"abc\n\n",
                    b"a1c\na2c\na3c\n",
                    b"a1c\na2c",
                    b"a12c!",
                    b"a12c_x",
                    b"a12c\xff",
                    b"a12! a3!",
                    b"!_!a",
                    b"ab!_\x00z",
                ] {
                    for width in [1, 2, 9] {
                        let chunks: Vec<_> = input.chunks(width).collect();
                        let expected = if mode == ScanMode::BLOCK {
                            native.scan_ordered(&[input], mode)
                        } else {
                            native.scan_ordered(&chunks, mode)
                        };
                        assert_eq!(
                            events(&db, input, width),
                            expected,
                            "{mode:?} {expr} {flags:?} {input:?} {width}"
                        );
                        assert_eq!(events(&copy, input, width), expected);
                        if mode == ScanMode::STREAM {
                            let mut scanner = db.scanner();
                            let mut hits = Vec::new();
                            let mut record = |id, from, to, flags| {
                                hits.push((id, from, to, flags));
                                Scan::Continue
                            };
                            for chunk in chunks {
                                scanner.scan(chunk, &mut record);
                                scanner = copy.expand(&scanner.compress().unwrap()).unwrap();
                            }
                            scanner.finish(record);
                            assert_eq!(hits, expected);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn reject_invalid_end_programs_and_report_adjustments() {
    for flags in [Flag::empty(), Flag::SINGLEMATCH] {
        let native = Native::compile_ids(
            &[("a[0-9]+c$", flags, Ext::default())],
            &[39],
            ScanMode::STREAM,
        )
        .unwrap();
        let bytes = archive(&native);
        let eod = 32 + word(&bytes, 32 + 184);
        let key = 32 + word(&bytes, 32 + 52);
        let iter = 32 + word(&bytes, eod + 4);
        let queue = 32 + word(&bytes, 32 + 236);
        let nfa = 32 + word(&bytes, queue);
        let stride = match bytes[nfa + 8] {
            17 => 16,
            21 | 22 => 64,
            _ => panic!("expected a Sheng outfix"),
        };
        let meta = nfa + 64 + stride * 256;
        let aux = nfa + word(&bytes, meta + 4);
        let lists = nfa + word(&bytes, meta + 8);
        let actual = 32 + word(&bytes, lists + 4);
        for offset in [
            32 + 20,
            32 + 44,
            32 + 52,
            32 + 136,
            32 + 184,
            nfa,
            eod,
            eod + 4,
            eod + 8,
            key,
            iter,
            aux + 4,
            lists,
            lists + 4,
            actual,
            actual + 4,
            actual + 8,
        ] {
            reject_word(&bytes, offset, u32::MAX);
        }
        if flags.is_empty() {
            reject_word(&bytes, actual + 12, 1);
            reject_word(&bytes, actual + 16, 16);
        } else {
            for field in [16, 20, 24, 28, 32, 36, 40, 44] {
                reject_word(&bytes, actual + field, 0xFFFF_FFFE);
            }
        }
    }
}

#[test]
fn imported_compressed_tables_preserve_final_newline_reports() {
    for (expr, n) in [
        ("[a-z]{67}[0-9]+$", 67),
        ("[a-z]{311}[0-9]+$", 311),
        (r"[a-z]{68}[0-9]+\b", 68),
        (r"[a-z]{311}[0-9]+\b", 311),
        (r"[a-z]{68}[0-9]+\B", 68),
        (r"[a-z]{311}[0-9]+\B", 311),
        (r"[a-z]{68}[0-9!_]+\b", 68),
        (r"[a-z]{311}[0-9!_]+\B", 311),
    ] {
        let mut data = vec![b'a'; n];
        data.extend_from_slice(b"123\n");
        data.extend_from_within(..);
        let repeated = data.len();
        data.extend_from_within(..n);
        data.extend_from_slice(b"1!_");
        for mode in [ScanMode::BLOCK, ScanMode::VECTORED, ScanMode::STREAM] {
            for flags in [
                Flag::empty(),
                Flag::MULTILINE,
                Flag::SINGLEMATCH,
                Flag::MULTILINE | Flag::SINGLEMATCH,
            ] {
                let mut native =
                    Native::compile_ids(&[(expr, flags, Ext::default())], &[39], mode).unwrap();
                let raw = archive(&native);
                let db = CompiledDatabase::deserialize(&raw)
                    .unwrap_or_else(|e| panic!("{mode:?} {expr} {flags:?}: {e:?}"));
                let bytes = db.serialize();
                assert_eq!(db.serialized_size(), bytes.len());
                let copy = CompiledDatabase::deserialize(&bytes).unwrap();
                assert_eq!(copy.serialize(), bytes);
                for len in [
                    0,
                    n,
                    n + 1,
                    n + 4,
                    repeated - 1,
                    repeated,
                    data.len() - 1,
                    data.len(),
                ] {
                    let input = &data[..len];
                    for width in [1, n + 3, data.len()] {
                        let chunks: Vec<_> = input.chunks(width).collect();
                        let expected = if mode == ScanMode::BLOCK {
                            native.scan_ordered(&[input], mode)
                        } else {
                            native.scan_ordered(&chunks, mode)
                        };
                        assert_eq!(
                            events(&db, input, width),
                            expected,
                            "{mode:?} {expr} {flags:?} {len} {width}"
                        );
                        assert_eq!(events(&copy, input, width), expected);
                        if mode == ScanMode::STREAM {
                            let mut scanner = db.scanner();
                            let mut hits = Vec::new();
                            let mut collect = |id, from, to, f| {
                                hits.push((id, from, to, f));
                                Scan::Continue
                            };
                            let split = input.len().saturating_sub(1);
                            scanner.scan(&input[..split], &mut collect);
                            scanner = copy.expand(&scanner.compress().unwrap()).unwrap();
                            scanner.scan(&input[split..], &mut collect);
                            scanner = copy.expand(&scanner.compress().unwrap()).unwrap();
                            scanner.finish(collect);
                            assert_eq!(hits, expected);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn two_eod_offsets_keep_native_order_and_stop_on_exhaustion() {
    // The class includes LF. At close the last state accepts both
    // the current end and the previous end, in that order.
    for (expr, n) in [
        ("[^a]{4}$", 4),
        ("[^a]{81}$", 81),
        ("[^a]{256}$", 256),
        (r"^[^\d]{2,4}[^a]{256}$", 258),
    ] {
        let mut input = vec![b'x'; n];
        input.push(b'\n');
        for mode in [ScanMode::STREAM, ScanMode::VECTORED, ScanMode::BLOCK] {
            for flag in [Flag::empty(), Flag::SINGLEMATCH] {
                let mut native =
                    Native::compile_ids(&[(expr, flag, Ext::default())], &[91], mode).unwrap();
                let raw = archive(&native);
                let db = CompiledDatabase::deserialize(&raw).unwrap();
                let copy = CompiledDatabase::deserialize(&db.serialize()).unwrap();
                for width in [1, 17, 256, 512] {
                    let chunks = if mode == ScanMode::BLOCK {
                        vec![input.as_slice()]
                    } else {
                        input.chunks(width).collect()
                    };
                    let expected = native.scan_ordered(&chunks, mode);
                    assert_eq!(expected.len(), if flag.is_empty() { 2 } else { 1 });
                    assert_eq!(expected[0].2, (n + 1) as u64);
                    if flag.is_empty() {
                        assert_eq!(expected[1].2, n as u64);
                    }
                    assert_eq!(events(&db, &input, width), expected);
                    assert_eq!(events(&copy, &input, width), expected);
                }
                if mode == ScanMode::STREAM && flag.is_empty() {
                    let mut scanner = db.scanner();
                    scanner.scan(&input, |_, _, _, _| panic!("report before close"));
                    let mut restored = copy.expand(&scanner.compress().unwrap()).unwrap();
                    let mut hits = Vec::new();
                    let stop = restored.finish(|_, _, to, _| {
                        hits.push(to);
                        Scan::Terminate
                    });
                    assert!(matches!(stop, Scan::Terminate));
                    assert_eq!(hits, [(n + 1) as u64]);
                }
                let nfa = 32 + word(&raw, 32 + word(&raw, 32 + 236));
                let header = match raw[nfa + 8] {
                    17 => 16 * 256 + 4,
                    21 | 22 => 64 * 256 + 4,
                    _ => 12,
                };
                let aux = nfa + word(&raw, nfa + 64 + header);
                let list = (0..word(&raw, nfa + 20))
                    .map(|q| nfa + word(&raw, aux + 16 * q + 4))
                    .find(|&p| p != nfa && word(&raw, p) == 2)
                    .unwrap();
                reject_word(&raw, list, 3);
                reject_word(&raw, list + 4, word(&raw, list + 8) as u32);
                reject_word(&raw, list + 8, word(&raw, list + 4) as u32);
            }
        }
    }
}

#[test]
fn reject_invalid_compressed_table_end_lists() {
    for expr in ["[a-z]{67}[0-9]+$", "[a-z]{311}[0-9]+$"] {
        let native = Native::compile_ids(
            &[(expr, Flag::MULTILINE, Ext::default())],
            &[39],
            ScanMode::STREAM,
        )
        .unwrap();
        let bytes = archive(&native);
        let queue = 32 + word(&bytes, 32 + 236);
        let nfa = 32 + word(&bytes, queue);
        let table = nfa + 64;
        assert!(matches!(bytes[nfa + 8], 6 | 7 | 19 | 20 | 23 | 24));
        let aux = nfa + word(&bytes, table + 12);
        let count = word(&bytes, nfa + 20);
        let current = (0..count)
            .map(|q| aux + 16 * q)
            .find(|&at| word(&bytes, at) == 0 && word(&bytes, at + 4) != 0)
            .unwrap();
        let list = nfa + word(&bytes, current + 4);
        let adjusting = (0..count)
            .map(|q| aux + 16 * q)
            .find(|&at| word(&bytes, at) != 0)
            .unwrap();
        reject_word(&bytes, current + 4, 1);
        reject_word(&bytes, current + 4, u32::MAX);
        reject_word(&bytes, current + 4, word(&bytes, adjusting) as u32);
        reject_word(&bytes, adjusting, word(&bytes, current + 4) as u32);
        reject_word(&bytes, list, 2);
        reject_word(&bytes, list + 4, u32::MAX);
        reject_word(&bytes, aux + 4, word(&bytes, current + 4) as u32);
    }
}

#[test]
fn import_native_anchored_table_and_resume() {
    let examples: &[(&str, &[u8])] = &[
        ("^abCd", b"abCd"),
        (r"\Aabc", b"abc"),
        (r"^\x00\xff", b"\x00\xff"),
        ("^[a-z]{2,5}", b"abcde"),
        ("^abc(?:def)?", b"abcdef"),
        ("^foo|^bar", b"bar"),
        ("^(?:GET|POST|HEAD) ", b"HEAD "),
        ("^[0-9]{4}-[0-9]{2}-[0-9]{2}", b"2026-12-14"),
    ];
    check_single_regex(examples);
}

#[test]
fn import_anchored_prefix_omitted_by_native_compiler() {
    check_single_regex(&[
        (r"(?s)^.{4}abCd", b"\n\0\xff!abCd"),
        (r"\A[\x00-\xff]{2}\d{2,3}", b"\n\xff123"),
        (r"(?s)^...abc\z", b"\0\n\xffabc"),
        (r"(?s)^.{2}foo$", b"\n\0foo"),
        (r"(?s)^.{2}\d{2,3}$", b"\n!112"),
        (r"(?s)^.{12}(?:GET|POST) ", b"0123456789abPOST "),
        (r"(?s)^.{62}a", &[b'a'; 63]),
    ]);
}

#[test]
fn import_anchored_absolute_som_and_resume() {
    check_regex_modes(
        &[
            ("^abCd", b"abCd"),
            (r"\A\x00\xff", b"\0\xff"),
            ("^[a-z]{2,5}", b"abcde"),
            ("^foo|^bar", b"bar"),
            ("^(?:GET|POST|HEAD) ", b"HEAD "),
            (r"(?s)^.{4}\d{2,3}", b"\0\n\xff!123"),
            ("^[A-Z]{1,63}", &[b'Z'; 63]),
            ("^abc$", b"abc"),
            (r"^abc\z", b"abc"),
            ("^[a-z]{2,5}$", b"abcde"),
            (r"^[a-z]{2,5}\z", b"abc"),
            ("(?s)^.{2}foo$", b"\0\nfoo"),
        ],
        &[
            ScanMode::BLOCK,
            ScanMode::VECTORED,
            ScanMode::STREAM | ScanMode::SOM_SMALL,
            ScanMode::STREAM | ScanMode::SOM_MEDIUM,
            ScanMode::STREAM | ScanMode::SOM_LARGE,
        ],
        &[Flag::SOM_LEFTMOST, Flag::SOM_LEFTMOST | Flag::CASELESS],
    );
}

#[test]
fn anchored_absolute_som_stops_during_the_matching_write_or_at_close() {
    let mode = ScanMode::STREAM | ScanMode::SOM_SMALL;
    let import = |expr: &str| {
        let native = Native::compile(&[(expr, Flag::SOM_LEFTMOST, Ext::default())], mode).unwrap();
        CompiledDatabase::deserialize(&archive(&native)).unwrap()
    };
    let mut direct = import("^[a-z]{1,60}").scanner();
    let mut hits = Vec::new();
    direct.scan(b"a", |id, from, to, flags| {
        hits.push((id, from, to, flags));
        Scan::Continue
    });
    assert_eq!(hits, [(1, 0, 1, 0)]);
    let status = direct.scan(b"bcde", |id, from, to, flags| {
        hits.push((id, from, to, flags));
        Scan::Terminate
    });
    assert!(matches!(status, Scan::Terminate));
    assert_eq!(hits, [(1, 0, 1, 0), (1, 0, 2, 0)]);

    let db = import("^[a-z]{2,5}$");
    let mut closing = db.scanner();
    for part in [b"ab".as_slice(), b"c\n", b""] {
        closing.scan(part, |_, _, _, _| panic!("report before close"));
        closing = db.expand(&closing.compress().unwrap()).unwrap();
    }
    hits.clear();
    let status = closing.finish(|id, from, to, flags| {
        hits.push((id, from, to, flags));
        Scan::Terminate
    });
    assert!(matches!(status, Scan::Terminate));
    assert_eq!(hits, [(1, 0, 3, 0)]);
}

#[test]
fn reject_bad_anchored_absolute_som_programs() {
    let stream = ScanMode::STREAM | ScanMode::SOM_SMALL;
    let compile = |expr: &str, mode| {
        let native = Native::compile(&[(expr, Flag::SOM_LEFTMOST, Ext::default())], mode).unwrap();
        let raw = archive(&native);
        CompiledDatabase::deserialize(&raw).unwrap();
        let table = 32 + word(&raw, 32 + 88) + 128;
        let pc = 32 + word(&raw, table + 292);
        (raw, pc)
    };
    let (raw, pc) = compile("^[a-z]{2,5}", stream);
    reject_word(&raw, 32 + 4, 0); // missing SOM flag
    reject_word(&raw, 32 + 8, 0); // missing stream precision
    reject_word(&raw, 32 + 132, 512);
    for (at, value) in [
        (0, 38),
        (8, 1),
        (12, 2),
        (16, 1),
        (20, 1),
        (24, 0),
        (28, 0),
        (32, u32::MAX),
        (36, 24),
        (40, 38),
        (44, 2),
        (48, u32::MAX),
        (56, 1),
    ] {
        reject_word(&raw, pc + at, value);
    }
    let (raw, pc) = compile("^foo|^bar", stream);
    let key = 32 + word(&raw, 32 + 52);
    reject_word(&raw, key, 2);
    reject_word(&raw, 32 + 52, (pc + 44 - 32) as u32); // key aliases report ID
    reject_word(&raw, pc + 28, u32::MAX);

    let (raw, pc) = compile("^abc$", ScanMode::BLOCK);
    let second = pc + word(&raw, pc + 4) + 8;
    reject_word(&raw, pc + 4, 32);
    reject_word(&raw, second + 8 + 16, 1);
    reject_word(&raw, second + 8 + 32, 0);
    reject_word(&raw, second + 8 + 48, 0);
    let mut matching_adjustments = raw;
    matching_adjustments[second + 8 + 32..second + 8 + 36].fill(0);
    reject_word(&matching_adjustments, second + 8 + 48, 0);
    let (raw, _) = compile("^[a-z]{2,5}$", stream);
    let eod = 32 + word(&raw, 32 + 184);
    reject_word(&raw, eod + 16 + 56, 0); // missing next role
}

#[test]
fn reject_inconsistent_anchored_start_offsets() {
    for (expr, skip) in [(r"(?s)^.{4}abCd", 4u32), (r"(?s)^.{62}a", 62)] {
        let native =
            Native::compile(&[(expr, Flag::empty(), Ext::default())], ScanMode::BLOCK).unwrap();
        let mut raw = archive(&native);
        let anchor = 32 + word(&raw, 32 + 88);
        let small = word(&raw, 32 + 84);
        assert_eq!(word(&raw, anchor + 8), skip as usize);
        reject_word(&raw, anchor + 8, word(&raw, 32 + 112) as u32);
        reject_word(&raw, anchor + 8, skip - 1);
        if skip == 4 {
            assert_ne!(small, 0);
            let short = 32 + small + 4;
            assert_eq!(word(&raw, short), skip as usize);
            reject_word(&raw, short, skip - 1);
            // Even two matching start offsets must fit the Rose widths.
            raw[short..short + 4].copy_from_slice(&(skip - 1).to_le_bytes());
            reject_word(&raw, anchor + 8, skip - 1);
        } else {
            assert_eq!(small, 0);
            reject_word(&raw, 32 + word(&raw, 32 + 132), 0);
        }
    }
}

#[test]
fn import_end_literal_table_and_resume() {
    let long = "aB2!".repeat(27);
    check_single_regex(&[
        (r"a\z", b"a"),
        (r"\.exe\z", b".exe"),
        (r"(?i:token)\z", b"Token"),
        (r"\x00\xff\z", b"\x00\xff"),
        (r"aaaaa\z", b"aaaaa"),
        (r"abababab\z", b"abababab"),
        (r"abcdefghi\z", b"abcdefghi"),
        (r"(?i:abc123abc123abc)\z", b"Abc123ABC123aBc"),
        (&format!(r"{long}\z"), long.as_bytes()),
    ]);
}

#[test]
fn import_literal_and_final_lf_as_one_end_table() {
    let long = "Ab2!".repeat(27);
    check_single_regex(&[
        ("a$", b"a"),
        (r"\.exe\Z", b".exe"),
        ("(?i:token)$", b"Token"),
        (r"\x00\xff$", b"\x00\xff"),
        ("aaaaa$", b"aaaaa"),
        ("abababab$", b"abababab"),
        (r"end\n$", b"end\n"),
        ("(?i:abc123abc123abc)$", b"Abc123ABC123aBc"),
        (&format!("{long}$"), long.as_bytes()),
    ]);
}

#[test]
fn import_anchored_end_programs() {
    check_single_regex(&[
        (r"\Atoken\z", b"token"),
        ("^abCd$", b"abCd"),
        (r"^\x00\xff$", b"\x00\xff"),
        (r"^[0-9]{4}-[0-9]{2}-[0-9]{2}\Z", b"2026-12-14"),
        (r"^(?:foo|bar)$", b"bar"),
        (r"^[a-z]{2,5}\z", b"abc"),
        ("^[a-z]{2,5}$", b"abcde"),
        ("^abCd?$", b"abCd"),
        ("^a{4,8}$", b"aaaaa"),
        (r"^[a-z]{40}\z", &[b'a'; 40]),
        (r"^[a-z]{62}$", &[b'a'; 62]),
    ]);
}

#[test]
fn variable_width_roles_expire_after_a_later_write() {
    for expr in [r"^[a-z]{2,5}\z", "^[a-z]{2,5}$"] {
        let mut native =
            Native::compile(&[(expr, Flag::empty(), Ext::default())], ScanMode::STREAM).unwrap();
        let raw = archive(&native);
        let db = CompiledDatabase::deserialize(&raw).unwrap();
        let copy = CompiledDatabase::deserialize(&db.serialize()).unwrap();
        for input in [
            &b"ab!"[..],
            b"ab\n!",
            b"abc\n",
            b"ab\n\n",
            b"abcde\n",
            b"abcdef",
        ] {
            for split in 0..=input.len() {
                let chunks = [&input[..split], b"", &input[split..]];
                let expected = native.scan_ordered(&chunks, ScanMode::STREAM);
                let mut scanner = db.scanner();
                for chunk in chunks {
                    scanner.scan(chunk, |_, _, _, _| panic!("expected reports only at EOD"));
                    scanner = copy.expand(&scanner.compress().unwrap()).unwrap();
                }
                let mut got = Vec::new();
                scanner.finish(|id, from, to, f| {
                    got.push((id, from, to, f));
                    Scan::Continue
                });
                assert_eq!(got, expected, "{expr} {input:?} split {split}");
            }
        }
        // Omitting a role from the reset iterator could leave a stale
        // match after the next write, even with a valid transport CRC.
        let reset = 32 + word(&raw, 32 + 196);
        assert!(reset > 32);
        reject_word(&raw, 32 + 196, 0);
        reject_word(&raw, reset, 0);
    }
}

#[test]
fn reject_bad_anchored_role_bits_and_end_jumps() {
    for flags in [Flag::empty(), Flag::SINGLEMATCH] {
        for expr in [r"^hello\z", "^hello$"] {
            let native =
                Native::compile(&[(expr, flags, Ext::default())], ScanMode::STREAM).unwrap();
            let raw = archive(&native);
            CompiledDatabase::deserialize(&raw).unwrap();
            let table = 32 + word(&raw, 32 + 88);
            let pc = 32 + word(&raw, table + 128 + 292);
            let eod = 32 + word(&raw, 32 + 184);
            for at in [
                32 + 64,
                32 + 124,
                32 + 184,
                32 + 208,
                pc + 4,
                pc + 8,
                pc + 12,
                eod,
                eod + 4,
                eod + 8,
            ] {
                reject_word(&raw, at, u32::MAX);
            }
            if expr.ends_with('$') {
                let iter = 32 + word(&raw, eod + 4);
                let jumps = 32 + word(&raw, eod + 8);
                reject_word(&raw, iter, 1);
                reject_word(&raw, jumps + 4, 16);
                reject_word(&raw, eod + 24, 4);
                reject_word(&raw, pc + 24 + 12, 0);
            }
        }
    }
}

fn guarded_word(n: usize) -> String {
    "Ab1_def=-M/".repeat(n / 11 + 1)[..n].to_string()
}

#[test]
fn import_anchored_prefix_with_fixed_infix() {
    for (n, mode) in [
        (80, ScanMode::STREAM),
        (97, ScanMode::VECTORED),
        (300, ScanMode::BLOCK),
        (300, ScanMode::STREAM | ScanMode::SOM_LARGE),
    ] {
        let expr = guarded_word(n);
        let word = expr.as_bytes();
        for min_offset in [0, n as u64 + 10] {
            let ext = Ext {
                min_offset,
                max_offset: Some(n as u64 + 42),
                ..Ext::default()
            };
            for flags in [
                Flag::empty(),
                Flag::SINGLEMATCH,
                Flag::CASELESS,
                Flag::SINGLEMATCH | Flag::CASELESS,
            ] {
                let mut native =
                    Native::compile_ids(&[(&expr, flags, ext)], &[0x81234567], mode).unwrap();
                let raw = archive(&native);
                let db = CompiledDatabase::deserialize(&raw).unwrap();
                let saved = db.serialize();
                let copy = CompiledDatabase::deserialize(&saved).unwrap();
                assert_eq!(copy.serialize(), saved);
                // Hit both inclusive bounds and put a valid prefix in
                // front of a suffix whose exact infix lag no longer fits.
                let shifted = [&word[..16], b"!", &word[16..]].concat();
                let mut rows = vec![
                    shifted,
                    word.to_ascii_lowercase(),
                    [&word[..11], word].concat(),
                ];
                for k in [0, 9, 10, 42, 43] {
                    rows.push([vec![b'!'; k], word.to_vec()].concat());
                }
                for (i, input) in rows.iter().enumerate() {
                    for width in [1, 13, 64, 400] {
                        let chunks = if mode == ScanMode::BLOCK {
                            vec![input.as_slice()]
                        } else {
                            input.chunks(width).collect()
                        };
                        let expected = native.scan_ordered(&chunks, mode);
                        if i == 0 {
                            assert!(expected.is_empty());
                        }
                        assert_eq!(events(&db, input, width), expected);
                        assert_eq!(events(&copy, input, width), expected);
                        if mode.contains(ScanMode::STREAM) && width == 13 {
                            let mut scanner = db.scanner();
                            let mut hits = Vec::new();
                            let mut record = |a, b, c, d| {
                                hits.push((a, b, c, d));
                                Scan::Continue
                            };
                            for chunk in chunks {
                                scanner.scan(chunk, &mut record);
                                scanner = copy.expand(&scanner.compress().unwrap()).unwrap();
                            }
                            scanner.finish(record);
                            assert_eq!(hits, expected);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn import_wide_trigger_with_64_byte_infix() {
    // All the prefixes overlap here. A broken last byte of a suffix
    // must expire its own trigger without affecting the next one.
    let expr = "a".repeat(80);
    let ext = Ext {
        min_offset: 90,
        max_offset: Some(122),
        ..Ext::default()
    };
    for mode in [ScanMode::STREAM, ScanMode::VECTORED] {
        for flags in [Flag::CASELESS, Flag::SINGLEMATCH | Flag::CASELESS] {
            let mut native = Native::compile(&[(&expr, flags, ext)], mode).unwrap();
            let raw = archive(&native);
            let db = CompiledDatabase::deserialize(&raw).unwrap();
            let copy = CompiledDatabase::deserialize(&db.serialize()).unwrap();
            let mut data = b"aA".repeat(65);
            for seed in [None, Some(15), Some(89)] {
                if let Some(x) = seed {
                    data[x] = b'!';
                }
                for width in [1, 16, 63, 64, 65, 512] {
                    let expected =
                        native.scan_ordered(&data.chunks(width).collect::<Vec<_>>(), mode);
                    assert_eq!(events(&db, &data, width), expected);
                    assert_eq!(events(&copy, &data, width), expected);
                }
            }
            let infix = 32 + word(&raw, 32 + word(&raw, 32 + 236));
            assert_eq!(word(&raw, infix + 72), 6);
            reject_word(&raw, infix + 64 + 36, 6);
            reject_word(&raw, infix + 64 + 40, 63);
        }
    }
}

#[test]
fn triggered_suffixes_preserve_bounds_and_overlapping_tops() {
    // The last run is in a separate output queue. Cover a single-byte
    // guard, short and long lookahead masks, and an active MPV at a
    // stream checkpoint during the tail of a long overlapping run.
    for (n, flags, max_start) in [
        (70, Flag::CASELESS, 46),
        (73, Flag::empty(), 42),
        (129, Flag::empty(), 42),
        (300, Flag::CASELESS, 42),
        (73, Flag::SINGLEMATCH, 42),
        (300, Flag::SINGLEMATCH | Flag::CASELESS, 42),
    ] {
        let expr = "a".repeat(n);
        let ext = Ext {
            max_offset: Some((n + max_start) as u64),
            ..Ext::default()
        };
        for mode in [ScanMode::STREAM, ScanMode::VECTORED] {
            let mut native =
                Native::compile_ids(&[(&expr, flags, ext)], &[0xba987654], mode).unwrap();
            let raw = archive(&native);
            let db = CompiledDatabase::deserialize(&raw).unwrap();
            let copy = CompiledDatabase::deserialize(&db.serialize()).unwrap();
            for offset in [0, max_start, max_start + 1] {
                let mut input = vec![b'!'; offset];
                input.resize(offset + n + 50, b'a');
                if flags.contains(Flag::CASELESS) {
                    input[offset + n - 1] = b'A';
                }
                for width in [1, 17, 105, 122, 512] {
                    let chunks: Vec<&[u8]> = input.chunks(width).collect();
                    let expected = native.scan_ordered(&chunks, mode);
                    let count = (1 + max_start).saturating_sub(offset);
                    assert_eq!(
                        expected.len(),
                        if flags.contains(Flag::SINGLEMATCH) {
                            count.min(1)
                        } else {
                            count
                        }
                    );
                    assert_eq!(events(&db, &input, width), expected);
                    assert_eq!(events(&copy, &input, width), expected);
                    if mode == ScanMode::STREAM && width == 17 {
                        let mut s = db.scanner();
                        let mut out = Vec::new();
                        let mut hit = |id, from, to, flag| {
                            out.push((id, from, to, flag));
                            Scan::Continue
                        };
                        for chunk in chunks {
                            s.scan(chunk, &mut hit);
                            s = copy.expand(&s.compress().unwrap()).unwrap();
                        }
                        s.finish(hit);
                        assert_eq!(out, expected);
                    }
                }
            }
            let mut broken = vec![b'a'; n + max_start];
            broken[n - 1] = b'!';
            assert!(events(&db, &broken, 1).is_empty());
            assert!(native
                .scan_ordered(&broken.chunks(1).collect::<Vec<_>>(), mode)
                .is_empty());
        }
    }
}

#[test]
fn reject_inconsistent_suffixes_lookahead_and_trigger_programs() {
    for flag in [Flag::empty(), Flag::SINGLEMATCH] {
        let expr = "a".repeat(73);
        let ext = Ext {
            max_offset: Some(115),
            ..Ext::default()
        };
        let native = Native::compile(&[(&expr, flag, ext)], ScanMode::STREAM).unwrap();
        let raw = archive(&native);
        CompiledDatabase::deserialize(&raw).unwrap();
        assert_eq!(word(&raw, 32 + 156), 2);
        let q = 32 + word(&raw, 32 + 236);
        let suffix = 32 + word(&raw, q);
        let infix = 32 + word(&raw, q + 20);
        let table = 32 + word(&raw, 32 + 96);
        let literal = 32 + word(&raw, table + 256);
        for at in [
            32 + 132,
            32 + 200,
            32 + 232,
            32 + 404,
            q,
            q + 20,
            suffix + 4,
            suffix + 36,
            infix + 16,
            literal + 48,
        ] {
            reject_word(&raw, at, u32::MAX);
        }
        if flag.is_empty() {
            assert_eq!(raw[suffix + 8], 13);
            reject_word(&raw, suffix + 64 + 8, u32::from(b'b')); // conflicting NVERM byte
            reject_word(&raw, literal + 56, 0); // missing lookahead
            reject_word(&raw, literal + 92, 0); // wrong infix queue
            reject_word(&raw, literal + 120, 4); // wrong suffix event
        } else {
            assert_eq!(raw[suffix + 8], 10);
            reject_word(&raw, suffix + 64 + 28, 0); // ordinary top must not fire
            reject_word(&raw, suffix + 64 + 164, 4);
            reject_word(&raw, literal + 76, 2);
            reject_word(&raw, literal + 80, 1); // squashing changes the trigger set
        }
    }
}

#[test]
fn import_exactly_adjacent_prefix_and_suffix() {
    let prefix = "ApiKeyHeaderName";
    let suffix = "f9a021b47ceffdce".repeat(4);
    let expr = format!("{prefix}{suffix}");
    let ext = Ext {
        min_offset: 90,
        max_offset: Some(122),
        ..Ext::default()
    };
    for mode in [ScanMode::STREAM, ScanMode::VECTORED] {
        for flags in [Flag::empty(), Flag::SINGLEMATCH | Flag::CASELESS] {
            let mut native = Native::compile(&[(&expr, flags, ext)], mode).unwrap();
            let raw = archive(&native);
            let db = CompiledDatabase::deserialize(&raw).unwrap();
            let copy = CompiledDatabase::deserialize(&db.serialize()).unwrap();
            let first = "!".repeat(10);
            for (gap, count) in [("", 1), ("!", 0)] {
                let input = format!("{first}{prefix}{gap}{suffix}");
                for width in [1, 26, 27, 95] {
                    let expected = native
                        .scan_ordered(&input.as_bytes().chunks(width).collect::<Vec<_>>(), mode);
                    assert_eq!(expected.len(), count);
                    assert_eq!(events(&db, input.as_bytes(), width), expected);
                    assert_eq!(events(&copy, input.as_bytes(), width), expected);
                }
            }
            let infix = 32 + word(&raw, 32 + word(&raw, 32 + 236));
            assert_eq!(raw[infix + 8], 0); // LimEx32
            let m = infix + 64;
            for at in [
                m + 256,
                m + 292,
                m + 316,
                m + 332,
                m + 340,
                m + 380,
                m + 644,
                m + 676,
                infix + 768,
            ] {
                reject_word(&raw, at, 2);
            }
        }
    }
}

#[test]
fn reject_guarded_prefix_links_masks_and_lag() {
    let expr = guarded_word(80);
    let ext = Ext {
        min_offset: 90,
        max_offset: Some(122),
        ..Ext::default()
    };
    let native = Native::compile(&[(&expr, Flag::SINGLEMATCH, ext)], ScanMode::STREAM).unwrap();
    let raw = archive(&native);
    CompiledDatabase::deserialize(&raw).unwrap();
    let anchor = 32 + word(&raw, 32 + 88);
    let mc = anchor + 128;
    let trigger = 32 + word(&raw, mc + 292);
    let noodle = 32 + word(&raw, 32 + 96) + 256;
    let pc = 32 + word(&raw, noodle);
    let infix = 32 + word(&raw, 32 + word(&raw, 32 + 236));
    assert_eq!(raw[infix + 8], 11);
    for at in [
        32 + 112,
        32 + 212,
        32 + 220,
        32 + 224,
        anchor + 8,
        trigger + 8,
        trigger + 24,
        trigger + 36,
        pc + 12,
        pc + 20,
        pc + 36,
        pc + 56,
        pc + 60,
        pc + 64,
        infix + 36,
        infix + 76,
        infix + 80,
    ] {
        reject_word(&raw, at, u32::MAX);
    }
    // A second byte in the column for 'A' makes the recognized prefix
    // a byte class. The DFA and all its transitions are still well formed.
    let map = mc + 36;
    let mut first = raw[map..map + 4].to_vec();
    first[0] = raw[map + b'A' as usize];
    reject_word(&raw, map, u32::from_le_bytes(first.try_into().unwrap()));
}

#[test]
fn import_native_literal_bounds_and_start_checks() {
    // Long anchored literals can use a floating Noodle table with an
    // end-offset check instead of the anchored DFA.
    check_single_regex(&[("^a{64}", &[b'a'; 64]), ("^a{300}", &[b'a'; 300])]);
    let word = "AbCde123".repeat(3);
    let earlier = word.as_bytes();
    let data = [earlier, earlier, earlier, earlier].concat();
    for mode in [
        ScanMode::BLOCK,
        ScanMode::STREAM | ScanMode::SOM_SMALL,
        ScanMode::VECTORED,
    ] {
        for flags in [
            Flag::empty(),
            Flag::SINGLEMATCH,
            Flag::SOM_LEFTMOST,
            Flag::CASELESS | Flag::SINGLEMATCH,
        ] {
            for (min_offset, max_offset) in [(48, None), (0, Some(72)), (48, Some(72))] {
                let ext = Ext {
                    min_offset,
                    max_offset,
                    ..Ext::default()
                };
                let mut native =
                    Native::compile_ids(&[(&word, flags, ext)], &[0x8293_4567], mode).unwrap();
                let raw = archive(&native);
                let db = CompiledDatabase::deserialize(&raw)
                    .unwrap_or_else(|err| panic!("{mode:?} {flags:?} {ext:?} {err}"));
                let saved = db.serialize();
                assert_eq!(db.serialized_size(), saved.len());
                let copy = CompiledDatabase::deserialize(&saved).unwrap();
                assert_eq!(copy.serialize(), saved);
                for width in [1, 23, 50, 128] {
                    let chunks = if mode == ScanMode::BLOCK {
                        vec![data.as_slice()]
                    } else {
                        data.chunks(width).collect()
                    };
                    let expected = native.scan_ordered(&chunks, mode);
                    assert!(!expected.is_empty());
                    assert_eq!(events(&db, &data, width), expected);
                    assert_eq!(events(&copy, &data, width), expected);
                }
            }
        }
    }
}

#[test]
fn import_anchored_literal_with_absolute_start() {
    let mode = ScanMode::STREAM | ScanMode::SOM_SMALL;
    let mut native =
        Native::compile(&[("^a{64}", Flag::SOM_LEFTMOST, Ext::default())], mode).unwrap();
    let raw = archive(&native);
    let db = CompiledDatabase::deserialize(&raw).unwrap();
    let copy = CompiledDatabase::deserialize(&db.serialize()).unwrap();
    for input in [&[b'a'; 130][..], &[&b"!"[..], &[b'a'; 130]].concat()] {
        let expected = native.scan_ordered(&input.chunks(5).collect::<Vec<_>>(), mode);
        assert_eq!(events(&db, input, 5), expected);
        assert_eq!(events(&copy, input, 5), expected);
    }
    let noodle = 32 + word(&raw, 32 + 96) + 256;
    let guard = 32 + word(&raw, noodle) + 16;
    let report = guard + 32;
    assert_eq!(raw[guard], 5);
    assert_eq!(raw[report + 8], 12);
    reject_word(&raw, guard + 8, 1);
    reject_word(&raw, report + 16, 1);
    reject_word(&raw, report + 8, 1);
}

#[test]
fn reject_malformed_literal_guard_jumps_and_bounds() {
    let expr = "AbCde123".repeat(3);
    let ext = Ext {
        min_offset: 34,
        max_offset: Some(66),
        ..Ext::default()
    };
    let native = Native::compile(&[(&expr, Flag::SINGLEMATCH, ext)], ScanMode::BLOCK).unwrap();
    let raw = archive(&native);
    CompiledDatabase::deserialize(&raw).unwrap();
    let noodle = 32 + word(&raw, 32 + 96) + 256;
    let pc = 32 + word(&raw, noodle);
    let early = pc + 16;
    let bounds = early + 16;
    assert_eq!(raw[early], 2);
    assert_eq!(raw[bounds], 5);
    for at in [
        32 + 220,
        32 + 224,
        pc + 12,
        early + 4,
        early + 8,
        bounds + 8,
        bounds + 16,
        bounds + 24,
        bounds + 32,
    ] {
        reject_word(&raw, at, 1);
    }
}

#[test]
fn import_limex_ring_and_sparse_repeats() {
    let run = [b'z'; 256];
    let sparse = [b"AAAbbbbbbb".as_slice(), &run].concat();
    check_single_regex(&[
        (
            "^[0-9]+[^a]{256}[a-z]",
            &[b"91".as_slice(), &run, b"q"].concat(),
        ),
        (
            "[0-9]+[^a]{256}[a-z]+",
            &[b"6".as_slice(), &run, b"qzz"].concat(),
        ),
        (r"[a-z]{2}[^a]{256}\b", &[b"by".as_slice(), &run].concat()),
        (
            "(?:[a-z]|[A-Z]){5}[^a]{256}(?:[a-z]{15}|[0-9]{12})",
            &[b"Hello".as_slice(), &run, &[b'8'; 12]].concat(),
        ),
        (
            "[A-Z]{3}[a-z]{7}[^a]{256}[a-z]",
            &[sparse.as_slice(), b"j"].concat(),
        ),
    ]);
}

#[test]
fn limex_history_survives_escape_and_restore() {
    let mode = ScanMode::STREAM;
    let expr = "[a-z]{2}[^a]{256}";
    let mut native =
        Native::compile_ids(&[(expr, Flag::empty(), Ext::default())], &[73], mode).unwrap();
    let raw = archive(&native);
    let queue = 32 + word(&raw, 32 + 236);
    let nfa = 32 + word(&raw, queue);
    assert_eq!(raw[nfa + 8], 0);
    let db = CompiledDatabase::deserialize(&raw).unwrap();
    let copy = CompiledDatabase::deserialize(&db.serialize()).unwrap();
    let chunks: [&[u8]; 9] = [
        b"zz",
        &[b'x'; 255],
        b"",
        b"a",
        b"zz",
        &[0xff; 254],
        b"\x00",
        b"!",
        &[b'x'; 300],
    ];
    let expected = native.scan_ordered(&chunks, mode);
    let mut scanner = db.scanner();
    let mut hits = Vec::new();
    let mut record = |id, from, to, flags| {
        hits.push((id, from, to, flags));
        Scan::Continue
    };
    for chunk in chunks {
        scanner.scan(chunk, &mut record);
        scanner = copy.expand(&scanner.compress().unwrap()).unwrap();
    }
    scanner.finish(record);
    assert_eq!(hits, expected);
    assert!(hits.len() > 30);
}

#[test]
fn fixed_limex_chain_reports_each_overlapping_end_and_honors_stop() {
    let expr = "[a-z]{2}[^a]{2048}[a-z]";
    let mut input = [b"0az".as_slice(), &[b'!'; 2048], b"a"].concat();
    input.extend_from_slice(&[b'z'; 2200]);
    input.extend_from_slice(b"aa!");
    input.extend_from_slice(&[0xff; 2049]);
    input.extend_from_slice(b"zz");
    for mode in [ScanMode::BLOCK, ScanMode::STREAM, ScanMode::VECTORED] {
        for flags in [Flag::empty(), Flag::SINGLEMATCH] {
            let mut native =
                Native::compile_ids(&[(expr, flags, Ext::default())], &[67], mode).unwrap();
            let db = CompiledDatabase::deserialize(&archive(&native)).unwrap();
            let copy = CompiledDatabase::deserialize(&db.serialize()).unwrap();
            let expected = native.scan_ordered(&[&input], mode);
            assert_eq!(expected.first().unwrap().2, 2052);
            assert_eq!(expected.len() == 1, flags == Flag::SINGLEMATCH);
            for width in [1, 63, 128, 2048, input.len()] {
                assert_eq!(events(&copy, &input, width), expected);
            }
            if mode != ScanMode::STREAM {
                continue;
            }
            for width in [19, 2051, input.len()] {
                let mut scanner = db.scanner();
                let mut hits = Vec::new();
                let limit = expected.len().min(2);
                for chunk in input.chunks(width) {
                    let status = scanner.scan(chunk, |id, from, to, f| {
                        hits.push((id, from, to, f));
                        if hits.len() == limit {
                            Scan::Terminate
                        } else {
                            Scan::Continue
                        }
                    });
                    scanner = copy.expand(&scanner.compress().unwrap()).unwrap();
                    if matches!(status, Scan::Terminate) {
                        break;
                    }
                }
                assert_eq!(hits, expected[..limit]);
                let status = scanner.scan(&input, |_, _, _, _| panic!("reentered stopped stream"));
                assert!(matches!(status, Scan::Terminate));
            }
        }
    }
}

#[test]
fn reject_inconsistent_limex_transitions_and_histories() {
    for (expr, kind, flags) in [
        ("[a-z]{2}[^a]{256}", 0, Flag::empty()),
        (r"[a-z]{2}[^a]{256}\b", 0, Flag::SINGLEMATCH),
        (
            "(?:[a-z]|[A-Z]){5}[^a]{256}(?:[a-z]{15}|[0-9]{12})",
            1,
            Flag::empty(),
        ),
        (
            "[A-Z]{3}[a-z]{7}[^a]{256}(?:[a-z]{15}|[0-9]{12})",
            1,
            Flag::SINGLEMATCH,
        ),
    ] {
        let native = Native::compile(&[(expr, flags, Ext::default())], ScanMode::STREAM).unwrap();
        let raw = archive(&native);
        CompiledDatabase::deserialize(&raw).unwrap();
        let q = 32 + word(&raw, 32 + 236);
        let n = 32 + word(&raw, q);
        assert_eq!(raw[n + 8], kind);
        let m = n + 64;
        let (size, fields, reach) = if kind == 0 {
            (4, 332, 640)
        } else {
            (8, 336, 704)
        };
        let first = m + fields;
        let accept = m + word(&raw, m + 280);
        let exception = m + word(&raw, m + 296);
        let repeat_list = m + word(&raw, m + 304);
        let history = m + word(&raw, repeat_list);
        let tug = history + word(&raw, history + 20);
        assert_eq!(word(&raw, m + 300), 1);
        for at in [
            32 + 16,
            32 + 52,
            32 + 132,
            32 + 200,
            32 + 236,
            32 + 372,
            32 + 464,
            32 + 512,
            q,
            q + 4,
            q + 12,
            n + 4,
            n + 20,
            n + 28,
            n + 36,
            m,
            m + 256,
            m + 272,
            m + 280,
            m + 296,
            m + 300,
            m + 304,
            m + 324,
            first,
            first + 2 * size,
            first + 9 * size,
            first + 10 * size,
            first + 12 * size,
            first + 20 * size,
            first + 20 * size + 4,
            m + reach,
            accept + 4,
            accept + 8,
            exception + size,
            exception + 2 * size + 4,
            exception + 2 * size + 8,
            repeat_list,
            history,
            history + 12,
            history + 20,
            history + 24,
            history + 28,
            history + 32,
            history + 36,
            history + 40,
            history + 72,
            tug,
        ] {
            reject_word(&raw, at, u32::MAX);
        }
        if raw[history + 24] == 5 {
            reject_word(&raw, history + 80, u32::MAX);
        }
    }
}

#[test]
fn import_unrolled_limex_chains_across_lane_boundaries() {
    // The 255-byte case forks across a lane boundary. One exception
    // must deliver both the forward edge and the word-side branch.
    for (count, kind) in [(64, 2u8), (128, 3), (255, 4), (256, 4), (400, 5)] {
        let expr = format!(r"[0-9]+[^a]{{{count}}}\b");
        let mode = ScanMode::STREAM;
        let mut native = Native::compile(&[(&expr, Flag::empty(), Ext::default())], mode).unwrap();
        let raw = archive(&native);
        let queue = 32 + word(&raw, 32 + 236);
        let n = 32 + word(&raw, queue);
        assert_eq!(raw[n + 8], kind);
        let db = CompiledDatabase::deserialize(&raw).unwrap();
        let copy = CompiledDatabase::deserialize(&db.serialize()).unwrap();
        let mut input = vec![b'4', b'5'];
        input.extend(vec![b'z'; count]);
        input.extend(b"\xff8");
        input.extend(vec![b'9'; count]);
        for width in [1, 63, 128, 257] {
            let expected = native.scan_ordered(&input.chunks(width).collect::<Vec<_>>(), mode);
            assert!(!expected.is_empty());
            assert_eq!(events(&db, &input, width), expected);
            assert_eq!(events(&copy, &input, width), expected);
        }
        let m = n + 64;
        let lane = 16 * usize::from(kind - 1);
        // Exercise both layouts even if the reference compiler only
        // emits one on this CPU. Rebuild the VBMI tables from the
        // serialized exception mask, independent of the graph decoder.
        let reach = [896, 1216, 1536, 1920][usize::from(kind - 2)];
        let table = m + reach - 192;
        let mask = m + [336, 352, 336, 384][usize::from(kind - 2)] + 9 * lane;
        let mut vbmi = raw.clone();
        vbmi[m + 328] = 12;
        vbmi[table..table + 192].fill(0);
        vbmi[table + 64..table + 128].fill(0xff);
        let mut index = 0;
        for (i, &value) in raw[mask..mask + lane].iter().enumerate() {
            let mut bits = value;
            while bits != 0 {
                let bit = bits & bits.wrapping_neg();
                vbmi[table + index] = i as u8;
                vbmi[table + 64 + index] = bit;
                vbmi[table + 128 + index] = bit;
                bits &= bits - 1;
                index += 1;
            }
        }
        update_crc(&mut vbmi);
        let expected = events(&db, &input, 17);
        for flags in [12, 4] {
            let mut variant = vbmi.clone();
            variant[m + 328] = flags;
            update_crc(&mut variant);
            let other = CompiledDatabase::deserialize(&variant).unwrap();
            assert_eq!(events(&other, &input, 17), expected);
        }
        for at in [0, 64, 128, 64 + index, 128 + index] {
            reject_word(&vbmi, table + at, 0x0101_0101);
        }
        let first = m + word(&raw, m + 296);
        for at in [
            m + 260,
            m + 288,
            m + 292,
            m + 300,
            m + 328,
            first + lane,
            first + 2 * lane + 8,
        ] {
            reject_word(&raw, at, u32::MAX);
        }
    }
}

#[test]
fn import_limex_dollar_in_native_end_order() {
    let mode = ScanMode::STREAM;
    let expr = "[A-Z]{3}[a-z]{7}[^a]{256}$";
    let input = [b"ABCdefghij".as_slice(), &[b'x'; 256], b"\n"].concat();
    let mut native = Native::compile(&[(expr, Flag::empty(), Ext::default())], mode).unwrap();
    let db = CompiledDatabase::deserialize(&archive(&native)).unwrap();
    let expected = native.scan_ordered(&input.chunks(1).collect::<Vec<_>>(), mode);
    assert_eq!(expected.len(), 1);
    assert_eq!(events(&db, &input, 1), expected);
    // A final LF can complete two overlapping matches and the current
    // offset must then be delivered before the preceding offset.
    let mut native = Native::compile(
        &[("[a-z]{2}[^a]{256}$", Flag::empty(), Ext::default())],
        mode,
    )
    .unwrap();
    let raw = archive(&native);
    let hits = native.scan_ordered(&[&[b'z'; 258], b"\n"], mode);
    assert_eq!(hits.iter().map(|e| e.2).collect::<Vec<_>>(), [259, 258]);
    assert!(CompiledDatabase::valid_archive(&raw));
    let db = CompiledDatabase::deserialize(&raw).unwrap();
    let input = [&[b'z'; 258][..], b"\n"].concat();
    assert_eq!(events(&db, &input, 1), hits);
    let queue = 32 + word(&raw, 32 + 236);
    let nfa = 32 + word(&raw, queue);
    let m = nfa + 64;
    let ends = m + word(&raw, m + 288);
    assert_eq!(word(&raw, m + 284), 2);
    for at in [m + 284, m + 288, ends + 4, ends + 8, ends + 16, ends + 20] {
        reject_word(&raw, at, u32::MAX);
    }
}

#[test]
fn final_limex_pair_survives_stop_exhaustion_and_checkpoint() {
    for mode in [ScanMode::BLOCK, ScanMode::STREAM, ScanMode::VECTORED] {
        for (expr, fill) in [("[a-z]{2}[^a]{256}$", b'z'), ("^[0-9]+[^a]{256}$", b'8')] {
            for flags in [
                Flag::empty(),
                Flag::SINGLEMATCH,
                Flag::CASELESS,
                Flag::SINGLEMATCH | Flag::CASELESS,
            ] {
                let mut native =
                    Native::compile_ids(&[(expr, flags, Ext::default())], &[77], mode).unwrap();
                let db = CompiledDatabase::deserialize(&archive(&native)).unwrap();
                let bytes = db.serialize();
                assert_eq!(&bytes[..8], b"VSRD\x01\0\0\0");
                let copy = CompiledDatabase::deserialize(&bytes).unwrap();
                let mut input = vec![fill; 300];
                input.push(b'\n');
                let expected = native.scan_ordered(&[&input], mode);
                assert_eq!(expected[0], (77, 0, 301, 0));
                assert_eq!(
                    expected.len(),
                    if flags.contains(Flag::SINGLEMATCH) {
                        1
                    } else {
                        2
                    }
                );
                assert_eq!(events(&db, &input, 1), expected);
                assert_eq!(events(&copy, &input, 64), expected);
                let mut scanner = copy.scanner();
                let mut seen = Vec::new();
                let stop = |id, from, to, flags| {
                    seen.push((id, from, to, flags));
                    Scan::Terminate
                };
                let status = if mode == ScanMode::BLOCK {
                    scanner.scan(&input, stop)
                } else if mode == ScanMode::VECTORED {
                    scanner.scan_vectored(input.chunks(1), stop).unwrap()
                } else {
                    for chunk in [&input[..300], &input[300..]] {
                        scanner.scan(chunk, |_, _, _, _| panic!("premature final report"));
                        scanner = db.expand(&scanner.compress().unwrap()).unwrap();
                    }
                    let status = scanner.finish(stop);
                    assert!(matches!(
                        scanner.finish(|_, _, _, _| panic!("callback after stop")),
                        Scan::Terminate
                    ));
                    status
                };
                assert!(matches!(status, Scan::Terminate));
                assert_eq!(seen, expected[..1]);
            }
        }
    }
}

#[test]
fn narrow_final_class_keeps_its_original_callback_order() {
    // The same repetition shape over a narrow class can compile to
    // literal-triggered queues with the preceding endpoint first.
    let expr = r"[a-z][z\n]{65}[z\n][z\n]$";
    let input = [&[b'z'; 174][..], b"\n"].concat();
    for mode in [ScanMode::BLOCK, ScanMode::STREAM, ScanMode::VECTORED] {
        for flags in [Flag::empty(), Flag::SINGLEMATCH] {
            let mut native =
                Native::compile_ids(&[(expr, flags, Ext::default())], &[42], mode).unwrap();
            let expected = native.scan_ordered(&[&input], mode);
            let pattern =
                kingfisher_vectorscan::Pattern::new(expr.as_bytes().to_vec(), flags, Some(42));
            let db = CompiledDatabase::compile(vec![pattern], vec![], mode, false).unwrap();
            assert_eq!(events(&db, &input, 33), expected);
        }
    }
}

#[test]
fn import_minimum_and_exact_limex_runs_at_final_lf() {
    // The first prefix needs a FIRST history as well as the exact
    // ring. The shorter block form crosses bit 63 in LimEx128.
    for (p, r) in [(48, 254), (2, 65)] {
        let expr = format!("{}[^a]{{{r}}}[^a][^a]$", "[a-z]".repeat(p));
        let min = p + r + 2;
        let mut dense = vec![b'z'; min];
        dense.push(b'\n');
        let mut isolated = vec![b'z'; p];
        isolated.extend(vec![0xff; r + 2]);
        isolated.push(b'\n');
        let mut restart = vec![b'z'; min * 2];
        restart.extend_from_slice(b"!!aa!");
        restart.extend_from_slice(&isolated);
        for mode in [ScanMode::BLOCK, ScanMode::STREAM, ScanMode::VECTORED] {
            for flags in [
                Flag::empty(),
                Flag::SINGLEMATCH,
                Flag::CASELESS,
                Flag::CASELESS | Flag::SINGLEMATCH,
            ] {
                let mut native =
                    Native::compile_ids(&[(&expr, flags, Ext::default())], &[75], mode).unwrap();
                let db = CompiledDatabase::deserialize(&archive(&native)).unwrap();
                let bytes = db.serialize();
                assert_eq!(&bytes[..8], b"VSRD\x01\0\0\0");
                let copy = CompiledDatabase::deserialize(&bytes).unwrap();
                for input in [
                    &dense[1..],
                    &dense[..min],
                    &dense,
                    &isolated,
                    &isolated[1..],
                    &restart,
                ] {
                    let expected = native.scan_ordered(&[input], mode);
                    assert_eq!(events(&db, input, 1), expected);
                    assert_eq!(events(&copy, input, 63), expected);
                }
                let expected = native.scan_ordered(&[&dense], mode);
                assert_eq!(expected[0], (75, 0, dense.len() as u64, 0));
                assert_eq!(
                    expected.len(),
                    if flags.contains(Flag::SINGLEMATCH) {
                        1
                    } else {
                        2
                    }
                );
                let mut scanner = db.scanner();
                let mut seen = Vec::new();
                let stop = |id, from, to, flags| {
                    seen.push((id, from, to, flags));
                    Scan::Terminate
                };
                let result = if mode == ScanMode::BLOCK {
                    scanner.scan(&dense, stop)
                } else if mode == ScanMode::VECTORED {
                    scanner.scan_vectored(dense.chunks(7), stop).unwrap()
                } else {
                    for chunk in [
                        &dense[..p - 1],
                        &dense[p - 1..p + 1],
                        &dense[p + 1..min],
                        &dense[min..],
                    ] {
                        scanner.scan(chunk, |_, _, _, _| panic!("early report"));
                        scanner = copy.expand(&scanner.compress().unwrap()).unwrap();
                    }
                    scanner.finish(stop)
                };
                assert!(matches!(result, Scan::Terminate));
                assert_eq!(seen, expected[..1]);
            }
        }
    }
}

#[test]
fn import_final_limex_with_broad_prefix_and_optional_acceleration() {
    for (p, r, body, mode) in [
        (1, 65, r"[\x00-\x7f]", ScanMode::BLOCK),
        (4, 98, r"[^\x00]", ScanMode::BLOCK),
        (55, 127, r"[\x00-\x7f]", ScanMode::STREAM),
    ] {
        let expr = format!("{}{body}{{{r}}}{body}{body}$", "[^a]".repeat(p));
        let mut native = Native::compile(&[(&expr, Flag::empty(), Ext::default())], mode).unwrap();
        let raw = archive(&native);
        let db = CompiledDatabase::deserialize(&raw).unwrap();
        let n = 32 + word(&raw, 32 + word(&raw, 32 + 236));
        let m = n + 64;
        let friends = m + if raw[n + 8] == 0 {
            332 + 7 * 4
        } else {
            336 + 7 * 16
        };
        for at in [m + 260, m + 268, m + 272, friends] {
            reject_word(&raw, at, u32::MAX);
        }
        let mut data = vec![b'z'; p + r + 2];
        data.push(b'\n');
        let expected = native.scan_ordered(&[&data], mode);
        assert_eq!(expected.len(), 2);
        assert_eq!(events(&db, &data, 7), expected);
    }
}

#[test]
fn reject_inconsistent_limex_history_pairs_and_final_lane_bridges() {
    for (p, r) in [(48, 254), (2, 65)] {
        let expr = format!("{}[^a]{{{r}}}[^a][^a]$", "[a-z]".repeat(p));
        let native = Native::compile(
            &[(&expr, Flag::SINGLEMATCH, Ext::default())],
            ScanMode::BLOCK,
        )
        .unwrap();
        let raw = archive(&native);
        let db = CompiledDatabase::deserialize(&raw).unwrap();
        let queue = 32 + word(&raw, 32 + 236);
        let n = 32 + word(&raw, queue);
        let m = n + 64;
        let ends = m + word(&raw, m + 288);
        let exc = m + word(&raw, m + 296);
        let list = m + word(&raw, m + 304);
        let squash = m + word(&raw, m + 308);
        for at in [
            n + 20,
            n + 24,
            n + 28,
            n + 32,
            n + 36,
            m + 260,
            m + 284,
            m + 292,
            m + 300,
            m + 304,
            m + 312,
            m + 328,
            ends + 4,
            ends + 8,
            ends + 16,
            ends + 20,
        ] {
            reject_word(&raw, at, u32::MAX);
        }
        for at in [squash, exc] {
            reject_word(&raw, at, word(&raw, at) as u32 ^ 1);
        }
        if p == 48 {
            assert_eq!(raw[n + 8], 0);
            assert_eq!(word(&raw, m + 300), 2);
            let ring = m + word(&raw, list);
            let first = m + word(&raw, list + 4);
            for at in [
                list,
                list + 4,
                ring,
                ring + 28,
                ring + 80,
                first,
                first + 4,
                first + 8,
                first + 12,
                first + 16,
                first + 20,
                first + 24,
                first + 28,
                first + 32,
                first + 36,
                first + 80,
            ] {
                reject_word(&raw, at, u32::MAX);
            }
            for i in 0..4 {
                let edge = exc + 20 * i;
                for at in [edge, edge + 4, edge + 12, edge + 16] {
                    reject_word(&raw, at, u32::MAX);
                }
                reject_word(&raw, edge + 8, 512);
            }
            reject_word(&raw, exc + 12, (ring - m) as u32);
            reject_word(&raw, exc + 52, (first - m) as u32);
        } else {
            assert_eq!(raw[n + 8], 2);
            let table = m + 896 - 192;
            let mut variant = raw.clone();
            variant[m + 328] = 12;
            variant[table..table + 192].fill(0);
            variant[table + 64..table + 128].fill(0xff);
            variant[table] = 7;
            variant[table + 64] = 128;
            variant[table + 128] = 128;
            update_crc(&mut variant);
            let vbmi = CompiledDatabase::deserialize(&variant).unwrap();
            let mut input = vec![b'z'; 128];
            input.push(b'\n');
            assert_eq!(events(&db, &input, 1), events(&vbmi, &input, 1));
            for at in [
                table,
                table + 64,
                table + 128,
                table + 129,
                exc + 16,
                exc + 24,
            ] {
                reject_word(&variant, at, 0x0101_0101);
            }
        }
    }
}

#[test]
fn import_rose_with_two_final_limex_prefixes() {
    for (prefix, body, fill) in [("[a-z]", r"[z\n]", b'z'), (r"[\x10-\x2f]", r"[*\n]", b'*')] {
        for p in [1, 2, 26] {
            let expr = format!("{}{body}{{65}}{body}{body}$", prefix.repeat(p));
            let dense = [vec![fill; 200], vec![b'\n']].concat();
            let previous = [vec![fill; p], vec![b'\n'; 68]].concat();
            let current = [vec![fill; p], vec![b'\n'; 67]].concat();
            let interrupted = [dense.clone(), vec![0], vec![fill; 66]].concat();
            for mode in [ScanMode::BLOCK, ScanMode::STREAM, ScanMode::VECTORED] {
                for flags in [Flag::empty(), Flag::SINGLEMATCH] {
                    let mut native =
                        Native::compile_ids(&[(&expr, flags, Ext::default())], &[143], mode)
                            .unwrap();
                    let db = CompiledDatabase::deserialize(&archive(&native)).unwrap();
                    let bytes = db.serialize_source();
                    assert_eq!(&bytes[..8], b"VSRD\x01\0\0\0");
                    let copy = CompiledDatabase::deserialize(&bytes).unwrap();
                    for input in [&dense, &previous, &current, &interrupted] {
                        let width = if mode == ScanMode::BLOCK {
                            input.len()
                        } else {
                            7
                        };
                        let expected =
                            native.scan_ordered(&input.chunks(width).collect::<Vec<_>>(), mode);
                        assert_eq!(events(&db, input, 1), expected);
                        assert_eq!(events(&copy, input, 33), expected);
                    }
                    let mut both = vec![(143, 0, 200, 0), (143, 0, 201, 0)];
                    if flags.contains(Flag::SINGLEMATCH) {
                        both.truncate(1);
                    }
                    assert_eq!(events(&db, &dense, 64), both);
                    if mode == ScanMode::STREAM {
                        let mut scanner = db.scanner();
                        for chunk in [&dense[..200], &dense[200..]] {
                            scanner.scan(chunk, |_, _, _, _| panic!("early report"));
                            scanner = copy.expand(&scanner.compress().unwrap()).unwrap();
                        }
                        let mut seen = Vec::new();
                        let status = scanner.finish(|id, from, to, flags| {
                            seen.push((id, from, to, flags));
                            Scan::Terminate
                        });
                        assert!(matches!(status, Scan::Terminate));
                        assert_eq!(seen, both[..1]);
                    }
                }
            }
        }
    }
}

#[test]
fn reject_inconsistent_rose_end_triggers_and_prefix_checks() {
    for mode in [ScanMode::BLOCK, ScanMode::STREAM] {
        for expr in [
            r"[a-z][a-z][z\n]{65}[z\n][z\n]$",
            r"[\x10-\x2f][*\n]{65}[*\n][*\n]$",
        ] {
            let native =
                Native::compile_ids(&[(expr, Flag::SINGLEMATCH, Ext::default())], &[143], mode)
                    .unwrap();
            let raw = archive(&native);
            CompiledDatabase::deserialize(&raw).unwrap();
            let h = 32;
            let address = |offset| h + word(&raw, h + offset);
            let flip = |at| reject_word(&raw, at, word(&raw, at) as u32 ^ 1);
            for i in [
                16, 44, 52, 76, 80, 92, 140, 156, 180, 184, 236, 280, 388, 420, 464,
            ] {
                flip(h + i);
            }
            for slot in 0..2 {
                let n = h + word(&raw, address(236) + 20 * slot);
                let m = n + 64;
                for at in [
                    n + 16,
                    n + 20,
                    n + 28,
                    n + 36,
                    m + 8,
                    m + 276,
                    m + 280,
                    m + 292,
                    m + 296,
                    m + 300,
                    m + 304,
                    m + 328,
                    m + 336,
                    m + word(&raw, m + 280) + 4,
                    m + word(&raw, m + 296) + 4,
                ] {
                    flip(at);
                }
                if mode == ScanMode::STREAM {
                    let ring = m + word(&raw, m + word(&raw, m + 304));
                    flip(ring + 28);
                }
                let left = address(176) + 32 * slot;
                flip(left + 12);
                flip(h + word(&raw, left + 12));
            }

            let index = address(140);
            let delayed = h + word(&raw, index);
            let current = index + 4;
            for i in [0, 8, 16, 20, 24] {
                flip(delayed + i);
            }
            for i in [0, 4, 8, 12, 16, 84, 88, 92, 96, 100, 104, 108, 112] {
                flip(current + i);
            }
            match raw[delayed + 24] {
                8 => {
                    flip(h + word(&raw, delayed + 28));
                    flip(h + word(&raw, delayed + 32));
                }
                67 => flip(delayed + 24 + 200),
                69 => flip(delayed + 24 + 136),
                _ => panic!("unexpected delayed predicate"),
            }
            for i in [0, 4, 8, 12, 16] {
                flip(index - 76 + i);
            }
            for report in [index - 52, current + 120] {
                for i in [0, 4, 8, 20, 24, 28, 36, 40, 44, 48] {
                    flip(report + i);
                }
            }

            let table = address(92) + 256;
            flip(table + 8);
            flip(table + 12);
            let confirm = table + word(&raw, table + 16);
            let bucket = confirm
                + (0..16)
                    .map(|i| word(&raw, confirm + i * 4))
                    .find(|&v| v != 0)
                    .unwrap();
            let record = bucket + 32 + (4 << word(&raw, bucket + 16));
            for i in [0, 4, 8, 12, 16, 24, 28] {
                flip(record + i);
            }
        }
    }
}

#[test]
fn import_fixed_som_outfix_and_resume() {
    check_regex_modes(
        &[
            (".", b"\xff"),
            ("[0-9]{8}", b"12345678"),
            ("[A-Z]{8}[0-9]{4}", b"ABCDEFGH1234"),
            ("[a-z][a-z0-9]{2}", b"abc"),
            ("[a-z][a-z0-9]{3}", b"ab12"),
            ("[a-z][a-z0-9]{4}", b"ab123"),
            (r"[\x00-\xbf][\x00-\xef]{4}", b"A\xc0\x00\xbf\xef"),
            ("(?:[^0-9][0-9]){31}", &b"A9".repeat(31)),
            ("[A-E][C-Z][A-E]", b"CDE"),
            (r"..[a-z]\d", b"\x00\xffa3"),
            (r"[\x80-\xff]{4}", &[0x80; 4]),
            (r"[A-Za-z0-9_]{16}", b"ABCDefgh0123_456"),
            (r"(?s:.{80})", &[0; 80]),
            (r"(?s:^.{80,})", &[0; 80]),
            ("[^x]{100}", &[b'!'; 100]),
            (r"[\x80-\xff]{256}", &[0xff; 256]),
            ("^[A-Z]{100}", &[b'Z'; 100]),
            ("^[a-z]{100,}", &[b'a'; 100]),
        ],
        &[
            ScanMode::BLOCK,
            ScanMode::VECTORED,
            ScanMode::STREAM | ScanMode::SOM_SMALL,
            ScanMode::STREAM | ScanMode::SOM_MEDIUM,
            ScanMode::STREAM | ScanMode::SOM_LARGE,
        ],
        &[Flag::SOM_LEFTMOST, Flag::SOM_LEFTMOST | Flag::CASELESS],
    );
}

#[test]
fn fixed_som_outfix_keeps_absolute_and_relative_starts_across_the_horizon() {
    let mode = ScanMode::STREAM | ScanMode::SOM_SMALL;
    let input = vec![b'A'; 65538];
    for (expr, last_start) in [("^[A-Z]{100,}", 0), ("[A-Z]{32767}", 65538 - 32767)] {
        let mut native =
            Native::compile(&[(expr, Flag::SOM_LEFTMOST, Ext::default())], mode).unwrap();
        let db = CompiledDatabase::deserialize(&archive(&native)).unwrap();
        let saved = CompiledDatabase::deserialize(&db.serialize()).unwrap();
        let expected = native.scan_ordered(&input.chunks(4096).collect::<Vec<_>>(), mode);
        assert_eq!(expected.last(), Some(&(1, last_start, 65538, 0)));
        assert_eq!(events(&db, &input, 4096), expected);
        assert_eq!(events(&saved, &input, 65535), expected);
    }
}

#[test]
fn reject_inconsistent_fixed_som_outfix_programs_and_tables() {
    let mode = ScanMode::STREAM | ScanMode::SOM_SMALL;
    let compile = |expr: &str| {
        let native = Native::compile(&[(expr, Flag::SOM_LEFTMOST, Ext::default())], mode).unwrap();
        archive(&native)
    };
    for expr in ["[A-Z]{4}", "[A-Z]{100}", "^[A-Z]{100,}"] {
        let raw = compile(expr);
        CompiledDatabase::deserialize(&raw).unwrap();
        let index = 32 + word(&raw, 32 + 132);
        let pc = 32 + word(&raw, index);
        let info = 32 + word(&raw, 32 + 236);
        let nfa = 32 + word(&raw, info);
        let init = 32 + word(&raw, 32 + 464);
        reject_word(&raw, 32 + 4, 2); // missing SOM
        reject_word(&raw, 32 + 8, 0); // missing stream precision
        for at in [
            32 + 56,
            32 + 84,
            32 + 132,
            32 + 136,
            32 + 200,
            32 + 204,
            32 + 396,
            info,
            nfa + 36,
            init + 4,
            index,
            pc,
            pc + 8,
            pc + 12,
            pc + 16,
            pc + 20,
            pc + 24,
            pc + 32,
            pc + 36,
            pc + 40,
            pc + 44,
            pc + 48,
            pc + 56,
        ] {
            reject_word(&raw, at, u32::MAX);
        }
        reject_word(&raw, pc + 28, 0);
        reject_word(&raw, pc + 16, 1);
    }

    // A DOT accepting every byte can omit the restart bit even when
    // the program reports a sliding window. A VERM escape cannot.
    let dot = compile("(?s:.{80})");
    let nfa = 32 + word(&dot, 32 + word(&dot, 32 + 236));
    reject_word(&dot, nfa + 152, 0x100);

    // A DFA that requires the second byte to come from the opposite
    // class has the right width but cannot use independent classes.
    assert!(CompiledDatabase::deserialize(&compile("[a-z][0-9]|[0-9][a-z]")).is_err());

    // Keep the mask flags and destinations individually valid, but
    // break the transition on Z after a member of [A-Z].
    let mut raw = compile("[A-Z]{4}");
    let nfa = 32 + word(&raw, 32 + word(&raw, 32 + 236));
    assert_eq!(raw[nfa + 8], 17);
    let lanes = nfa + 64;
    let start = usize::from(raw[lanes + 4096 + 17] & 15);
    let q = usize::from(raw[lanes + usize::from(b'A') * 16 + start] & 15);
    raw[lanes + usize::from(b'Z') * 16 + q] = raw[lanes + usize::from(b'!') * 16 + q];
    update_crc(&mut raw);
    assert!(CompiledDatabase::valid_archive(&raw));
    assert!(CompiledDatabase::deserialize(&raw).is_err());
}

#[test]
fn import_native_mpv_thresholds_and_run_restarts() {
    // Cover both packed counter sizes, the exact threshold and later
    // reports, anchored runs, auto-restarts, and each escape mask.
    check_single_regex(&[
        ("^[0-9]{64}", &[b'0'; 64]),
        ("^[a-z]{300}", &[b'z'; 300]),
        ("^[a-z]{68,}", &[b'x'; 68]),
        ("(?s:.{80})", &[0; 80]),
        ("[a-z]{80,150}", &[b'a'; 80]),
        ("[^!]{80,}", &[b'?'; 80]),
        (".{100}", &[0xff; 100]),
        (
            r"[\x01\x12\x23\x34\x45\x56\x67\x78\x89\x9a\xab\xbc\xcd\xde\xef]{100}",
            &[0xbc; 100],
        ),
    ]);
}

#[test]
fn import_dfa_triggered_mpv_runs() {
    // Anchored and floating outfixes, both counter sizes and a
    // partial run interrupted by the start of another match.
    let digits = [b'7'; 263];
    let mut mixed = vec![b'z'; 14];
    mixed.extend([b'9'; 129]);
    mixed.extend([b'Q'; 171]);
    check_single_regex(&[
        ("^[a-z][0-9]{263}", &[b"z".as_slice(), &digits].concat()),
        ("[a-z][0-9]{263}", &[b"z".as_slice(), &digits].concat()),
        ("[a-z]{2}[0-9]{263}", &[b"xz".as_slice(), &digits].concat()),
        ("^[0-9a-z]{14,18}[0-9]{129}[A-Z]{171}", &mixed),
        // Several TOPs before the first report. The first survives
        // for unbounded runs and for the finite SINGLEMATCH variant.
        (r"^[^\d]{2,4}[a-z]{258}[a-z]+", &[b'x'; 272]),
    ]);
}

#[test]
fn import_literal_triggered_mpv_runs() {
    let letters = [b'z'; 259];
    check_single_regex(&[
        (
            "[0-9]+[a-z]{258}",
            &[b"8".as_slice(), &letters[..258]].concat(),
        ),
        (
            "[0-9]+[a-z]{258}[a-z]",
            &[b"8".as_slice(), &letters].concat(),
        ),
        (
            "[0-9]+[a-z]{258}[a-z]+",
            &[b"8".as_slice(), &letters].concat(),
        ),
        ("xy[a-z]{258}[a-z]+", &[b"xy".as_slice(), &letters].concat()),
        // Only cd starts a valid run. Treating positions as independent
        // classes would introduce a spurious earlier match on ad.
        (
            "(?:ab|cd)[a-z]{258}[a-z]+",
            &[b"ad".as_slice(), &letters, b"!cd", &letters].concat(),
        ),
    ]);
}

#[test]
fn replace_interrupted_literal_mpv_runs_across_writes() {
    // The second digit cancels the first run immediately before its
    // threshold. Preserve that new trigger and an accepted run across
    // compression and restoration, including zero-length writes.
    let mode = ScanMode::STREAM;
    let expr = "[0-9]+[a-z]{258}";
    let mut native = Native::compile(&[(expr, Flag::empty(), Ext::default())], mode).unwrap();
    let db = CompiledDatabase::deserialize(&archive(&native)).unwrap();
    let copy = CompiledDatabase::deserialize(&db.serialize()).unwrap();
    let chunks: [&[u8]; 10] = [
        b"9",
        &[b'z'; 257],
        b"5",
        b"",
        &[b'a'; 257],
        b"a",
        b"zz",
        b"\xff12",
        &[b'x'; 258],
        b"",
    ];
    let expected = native.scan_ordered(&chunks, mode);
    let mut scanner = db.scanner();
    let mut hits = Vec::new();
    let mut report = |a, b, c, d| {
        hits.push((a, b, c, d));
        Scan::Continue
    };
    for chunk in chunks {
        scanner.scan(chunk, &mut report);
        scanner = copy.expand(&scanner.compress().unwrap()).unwrap();
    }
    scanner.finish(report);
    assert_eq!(hits, expected);
    assert_eq!(hits.iter().map(|h| h.2).collect::<Vec<_>>(), [517, 780]);
}

#[test]
fn reject_inconsistent_literal_to_mpv_chains() {
    for flags in [Flag::empty(), Flag::SINGLEMATCH] {
        let native = Native::compile(
            &[("[0-9]+[a-z]{258}", flags, Ext::default())],
            ScanMode::STREAM,
        )
        .unwrap();
        let raw = archive(&native);
        CompiledDatabase::deserialize(&raw).unwrap();
        let q = 32 + word(&raw, 32 + 236);
        let mpv = 32 + word(&raw, q);
        let hwlm = 32 + word(&raw, 32 + 96);
        let fdr = hwlm + 256;
        let confirm = fdr + word(&raw, fdr + 16);
        let bucket = confirm
            + (0..16)
                .map(|i| word(&raw, confirm + 4 * i))
                .find(|&x| x != 0)
                .unwrap();
        let first = bucket + 32 + (4 << word(&raw, bucket + 16));
        let pc = 32 + word(&raw, first + 24);
        let index = 32 + word(&raw, 32 + 132);
        let report = 32 + word(&raw, index);
        assert_eq!(raw[mpv + 8], 10);
        assert_eq!(raw[hwlm], 12);
        assert_eq!(raw[pc], 30);
        for at in [
            32 + 16,
            32 + 84,
            32 + 96,
            32 + 116,
            32 + 156,
            32 + 200,
            32 + 232,
            32 + 248,
            32 + 372,
            32 + 388,
            32 + 400,
            q,
            q + 4,
            q + 12,
            mpv + 92,
            mpv + 236,
            report,
            report + 8,
            index,
            hwlm,
            fdr + 4,
            first + 24,
            pc,
            pc + 4,
            pc + 8,
            pc + 12,
            pc + 16,
        ] {
            reject_word(&raw, at, u32::MAX);
        }
        reject_word(&raw, first + 24, (report - 32) as u32);
    }
}

#[test]
fn chained_multiline_escape_reactivates_the_outfix() {
    // Thousands of outfix states have the same escape on '!'. Once
    // the unbounded puff is live, additional TOPs cannot affect its
    // reports. A newline after an escape can start a new match.
    let mode = ScanMode::STREAM;
    let expr = "^[A-Za-z][^!]{128,}";
    let mut native = Native::compile(&[(expr, Flag::MULTILINE, Ext::default())], mode).unwrap();
    let raw = archive(&native);
    let db = CompiledDatabase::deserialize(&raw).unwrap();
    let copy = CompiledDatabase::deserialize(&db.serialize()).unwrap();
    let chunks: [&[u8]; 9] = [
        b"Q",
        &[b'?'; 127],
        b"",
        b"\nA",
        &[0xff; 129],
        b"!",
        b"x\n",
        b"Z",
        &[b'#'; 128],
    ];
    let expected = native.scan_ordered(&chunks, mode);
    let mut scanner = db.scanner();
    let mut hits = Vec::new();
    let mut report = |a, b, c, d| {
        hits.push((a, b, c, d));
        Scan::Continue
    };
    for chunk in chunks {
        scanner.scan(chunk, &mut report);
        scanner = copy.expand(&scanner.compress().unwrap()).unwrap();
    }
    scanner.finish(report);
    assert_eq!(hits, expected);
    assert_eq!(hits.first().unwrap().2, 129);
    assert_eq!(hits.last().unwrap().2, 391);
}

#[test]
fn chained_mpv_product_is_bounded_before_expansion() {
    let db = Native::compile(
        &[("^[a-z][0-9]{16384}", Flag::empty(), Ext::default())],
        ScanMode::STREAM,
    )
    .unwrap();
    let raw = archive(&db);
    let queue = 32 + word(&raw, 32 + 236);
    let mpv = 32 + word(&raw, queue);
    assert_eq!(raw[mpv + 8], 10);
    assert_eq!(word(&raw, mpv + 20), 16384);
    assert!(CompiledDatabase::valid_archive(&raw));
    assert!(CompiledDatabase::deserialize(&raw).is_err());
}

#[test]
fn reject_inconsistent_dfa_to_mpv_chains() {
    for flags in [Flag::empty(), Flag::SINGLEMATCH] {
        let db = Native::compile(
            &[("^[a-z][0-9]{263}", flags, Ext::default())],
            ScanMode::STREAM,
        )
        .unwrap();
        let raw = archive(&db);
        CompiledDatabase::deserialize(&raw).unwrap();
        let q = 32 + word(&raw, 32 + 236);
        let scatter = 32 + word(&raw, 32 + 464);
        let mpv = 32 + word(&raw, q);
        let dfa = 32 + word(&raw, q + 20);
        let index = 32 + word(&raw, 32 + 132);
        let report = 32 + word(&raw, index);
        let pc = 32 + word(&raw, index + 4);
        assert_eq!(raw[mpv + 8], 10);
        assert_eq!(raw[dfa + 8], 17);
        assert_eq!(raw[pc], 30);
        let meta = dfa + 64 + 256 * 16;
        let lists = dfa + word(&raw, meta + 8);
        for at in [
            32 + 84,
            32 + 156,
            32 + 200,
            32 + 312,
            32 + 400,
            scatter + 4,
            q,
            q + 4,
            q + 12,
            q + 20,
            q + 24,
            q + 28,
            q + 32,
            mpv + 92,
            mpv + 236,
            dfa + 16,
            dfa + 36,
            dfa + 64,
            meta + 16,
            meta + 20,
            lists,
            lists + 4,
            index,
            index + 4,
            report,
            report + 8,
            pc,
            pc + 4,
            pc + 8,
            pc + 12,
            pc + 16,
        ] {
            reject_word(&raw, at, u32::MAX);
        }
        // Swapping the program to a direct report would consume no run.
        reject_word(&raw, lists + 4, (report - 32) as u32);
    }
    let db = Native::compile(
        &[(
            r"^[^\d]{2,4}[a-z]{258}[a-z]+",
            Flag::empty(),
            Ext::default(),
        )],
        ScanMode::STREAM,
    )
    .unwrap();
    let raw = archive(&db);
    CompiledDatabase::deserialize(&raw).unwrap();
    let index = 32 + word(&raw, 32 + 132);
    let pc = 32 + word(&raw, index + 4);
    let queue = 32 + word(&raw, 32 + 236);
    let mpv = 32 + word(&raw, queue);
    let count = word(&raw, mpv + 20);
    // The two reachable overlapping TOPs must never be coalesced.
    assert_eq!(word(&raw, pc + 8), 0);
    reject_word(&raw, pc + 8, count as u32);
}

#[test]
fn reject_bad_mpv_counters_links_and_programs() {
    for flags in [Flag::empty(), Flag::SINGLEMATCH] {
        let db =
            Native::compile(&[("^[0-9]{255}", flags, Ext::default())], ScanMode::STREAM).unwrap();
        let raw = archive(&db);
        CompiledDatabase::deserialize(&raw).unwrap();
        let queue = 32 + word(&raw, 32 + 236);
        let nfa = 32 + word(&raw, queue);
        assert_eq!(raw[nfa + 8], 10); // MPV_NFA
        let m = nfa + 64;
        let pc = 32 + word(&raw, m + 172);
        for at in [
            32 + 132,
            32 + 396,
            32 + 464,
            queue,
            queue + 12,
            nfa + 20,
            nfa + 24,
            nfa + 28,
            nfa + 40,
            m + 4,
            m + 8,
            m + 24,
            m + 32,
            m + 68,
            m + 72,
            m + 80,
            m + 88,
            m + 128,
            m + 136,
            m + 152,
            m + 164,
            m + 168,
            m + 172,
            m + 176,
            pc,
        ] {
            reject_word(&raw, at, u32::MAX);
        }
        // A finite, anchored puff cannot restart after escaping its class.
        reject_word(&raw, m + 88, 0x201);
    }
}

fn check_single_regex(examples: &[(&str, &[u8])]) {
    check_regex_modes(
        examples,
        &[
            ScanMode::BLOCK,
            ScanMode::VECTORED,
            ScanMode::STREAM,
            ScanMode::STREAM | ScanMode::SOM_MEDIUM,
        ],
        &[Flag::empty(), Flag::SINGLEMATCH, Flag::CASELESS],
    );
}

fn check_regex_modes(examples: &[(&str, &[u8])], modes: &[ScanMode], options: &[Flag]) {
    for &mode in modes {
        for &(expr, word) in examples {
            for &flags in options {
                let mut native =
                    Native::compile_ids(&[(expr, flags, Ext::default())], &[u32::MAX], mode)
                        .unwrap();
                let db = CompiledDatabase::deserialize(&archive(&native))
                    .unwrap_or_else(|err| panic!("{expr} {mode:?} {flags:?}: {err}"));
                assert_eq!(db.mode(), mode);
                let bytes = db.serialize();
                assert_eq!(db.serialized_size(), bytes.len());
                assert_eq!(db.serialize_source(), bytes);
                let copy = CompiledDatabase::deserialize(&bytes).unwrap();
                assert_eq!(copy.serialize(), bytes);
                // Cross the small-write threshold and keep possible later
                // matches in the same buffer and in separate stream writes.
                let mut long = word.to_vec();
                long.resize(100, b'!');
                long.extend_from_slice(word);
                for input in [
                    &b""[..],
                    &word[..word.len() - 1],
                    word,
                    &word.to_ascii_uppercase(),
                    &long,
                    &[word, b"\n"].concat(),
                    &[word, word].concat(),
                    &[b"!\n".as_slice(), word].concat(),
                ] {
                    for width in [1, 3, 35, long.len()] {
                        let chunks = if mode == ScanMode::BLOCK {
                            vec![input]
                        } else {
                            input.chunks(width).collect()
                        };
                        let expected = native.scan_ordered(&chunks, mode);
                        if input == word {
                            assert!(!expected.is_empty());
                        }
                        assert_eq!(
                            events(&db, input, width),
                            expected,
                            "{expr} {flags:?} {mode:?}"
                        );
                        assert_eq!(events(&copy, input, width), expected);
                        if mode.contains(ScanMode::STREAM) {
                            let mut scanner = db.scanner();
                            let mut hits = Vec::new();
                            let mut record = |id, from, to, f| {
                                hits.push((id, from, to, f));
                                Scan::Continue
                            };
                            for chunk in chunks {
                                scanner.scan(chunk, &mut record);
                                scanner = copy.expand(&scanner.compress().unwrap()).unwrap();
                            }
                            scanner.finish(record);
                            assert_eq!(hits, expected);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn import_anchored_mcclellan16_and_resume() {
    let mut secret = vec![b'.'; 48];
    secret.extend_from_slice(b"secret");
    let mut password = vec![b'a'; 45];
    password.extend_from_slice(b"password");
    let mut suffix = vec![b'.'; 39];
    suffix.extend_from_slice(b"abcdef");
    // The final prefix crosses state 255 before accepting. A single-match
    // block compiler can shrink its small-write engine to byte states.
    check_single_regex(&[
        (r"^.{1,48}secret", &secret),
        (r"^[a-z]{1,45}password", &password),
        (r"^.{1,39}abcdef", &suffix),
        (r"^.{1,39}(abc|xyz|foo)", b".fooabcxyz"),
    ]);
    check_regex_modes(
        &[(r"^.{1,48}secret", &secret)],
        &[
            ScanMode::BLOCK,
            ScanMode::VECTORED,
            ScanMode::STREAM | ScanMode::SOM_SMALL,
            ScanMode::STREAM | ScanMode::SOM_LARGE,
        ],
        &[Flag::SOM_LEFTMOST],
    );
}

#[test]
fn reject_bad_anchored_mcclellan16_widths_and_edges() {
    let compile = |mode, flags| {
        let native = Native::compile(&[(r"^.{1,39}abcdef", flags, Ext::default())], mode).unwrap();
        let raw = archive(&native);
        CompiledDatabase::deserialize(&raw).unwrap();
        raw
    };
    let raw = compile(ScanMode::STREAM, Flag::empty());
    let anchor = 32 + word(&raw, 32 + 88);
    let nfa = anchor + 64;
    let table = nfa + 64;
    assert_eq!(raw[nfa + 8], 7);
    assert_eq!(word(&raw, 32 + 72), 2);
    for (at, value) in [
        (32 + 72, 1),
        (anchor + 8, 1),
        (nfa + 8, 6),
        (nfa + 20, 513),
        (nfa + 24, 1),
        (nfa + 28, 4),
        (table + 24, 1),
        (table + 28, 0),
        (table + 32, word(&raw, table + 32) as u32 | (1 << 24)),
        (table + 308, 1),
    ] {
        reject_word(&raw, at, value);
    }
    let stride = 2usize << raw[table + 32];
    let mut q = word(&raw, table + 8) & 0xffff;
    let mut edge = 0;
    for b in [b'.'; 39].into_iter().chain(*b"abcdef") {
        let col = raw[table + 36 + b as usize] as usize;
        edge = table + 308 + q * stride + 2 * col;
        q = word(&raw, edge) & 0x3fff;
    }
    assert!(q > 255);
    // Mismatched destination flags, an out-of-range state and a path
    // that stays live after the native anchored region.
    let pair = word(&raw, edge) as u32;
    reject_word(&raw, edge, pair ^ 0x8000);
    reject_word(&raw, edge, pair | 0x3fff);
    reject_word(&raw, table + 308 + q * stride, 1);

    let mixed = compile(ScanMode::BLOCK, Flag::SINGLEMATCH);
    let small = 32 + word(&mixed, 32 + 84);
    assert_eq!(mixed[small + 72], 6);
    let remap = small + 128 + 36;
    let at = remap + b'a' as usize;
    let wrong = (word(&mixed, at) as u32 & !255) | u32::from(mixed[remap + b'!' as usize]);
    reject_word(&mixed, at, wrong);
}

#[test]
fn import_pruned_anchored_small_writes() {
    // The small-write compiler prunes long paths and can drop continuations
    // after a consuming SINGLEMATCH. End-of-data accepts remain conditional.
    check_single_regex(&[
        (r"^[a-z]{1,60}", &[b'a'; 60]),
        (r"^[a-z]{10,50}$", &[b'a'; 50]),
        (r"^[a-z]{1,5}x", b"abxxxx"),
        (r"(?s)^.{2,5}[A-Z]", b"\0\nABCD"),
        (r"^.{1,40}abc", b"0123456789012345678901234567890abc"),
    ]);
}

#[test]
fn pruned_anchored_small_write_limit_is_exclusive() {
    let mut native = Native::compile(
        &[(r"^[a-z]{10,50}\z", Flag::SINGLEMATCH, Ext::default())],
        ScanMode::BLOCK,
    )
    .unwrap();
    let raw = archive(&native);
    let db = CompiledDatabase::deserialize(&raw).unwrap();
    let small = 32 + word(&raw, 32 + 84);
    let cutoff = word(&raw, small);
    assert!((12..50).contains(&cutoff));
    for n in [cutoff - 1, cutoff, cutoff + 1, 50, 51] {
        let data = vec![b'a'; n];
        assert_eq!(
            events(&db, &data, n),
            native.scan_ordered(&[&data], ScanMode::BLOCK)
        );
    }
    reject_word(&raw, small, u32::MAX);

    let m = small + 128;
    let aux = small + 64 + word(&raw, m + 12);
    let stride = 1usize << raw[m + 32];
    let column = raw[m + 36 + b'a' as usize] as usize;
    let mut q = word(&raw, m + 8) & 0xffff;
    for depth in 1..=cutoff {
        let edge = m + 308 + q * stride + column;
        q = raw[edge] as usize;
        if depth == 5 {
            // Going dead now misses a later match at byte ten.
            reject_word(&raw, edge, word(&raw, edge) as u32 & !0xff);
        }
        let report = aux + q * 16 + 4;
        if depth == cutoff - 1 {
            // Earlier EOD accepts cannot exhaust a longer input.
            reject_word(&raw, report, 0);
        } else if depth == cutoff {
            // This last EOD report is invisible until the cutoff increases.
            assert_ne!(word(&raw, report), 0);
            let mut trimmed = raw.clone();
            trimmed[report..report + 4].fill(0);
            update_crc(&mut trimmed);
            CompiledDatabase::deserialize(&trimmed).unwrap();
            reject_word(&trimmed, small, cutoff as u32 + 1);
        }
    }
}

#[test]
fn anchored_table_rejects_inconsistent_widths_and_small_writes() {
    let native = Native::compile(
        &[("^hello", Flag::empty(), Ext::default())],
        ScanMode::BLOCK,
    )
    .unwrap();
    let bytes = archive(&native);
    CompiledDatabase::deserialize(&bytes).unwrap();
    let small = 32 + word(&bytes, 32 + 84);
    let anchor = 32 + word(&bytes, 32 + 88);
    let pc = 32 + word(&bytes, anchor + 128 + 292);
    for at in [
        32 + 72,
        32 + 84,
        32 + 88,
        32 + 96,
        32 + 112,
        32 + 132,
        32 + 136,
        32 + 156,
        32 + 184,
        32 + 200,
        32 + 204,
        32 + 212,
        32 + 392,
        anchor,
        anchor + 4,
        anchor + 8,
        anchor + 64 + 4,
        anchor + 64 + 8,
        anchor + 128 + 292,
        pc,
        pc + 8,
        pc + 16,
        small + 4,
        small + 8,
        small + 64 + 4,
        small + 128 + 292,
    ] {
        reject_word(&bytes, at, u32::MAX);
    }
    reject_word(&bytes, 32 + 212, 4);
    reject_word(&bytes, 32 + 212, 6);
    reject_word(&bytes, small, 0);
    // Both individually legal alphabets, but only one DFA still consumes
    // 'h' in its initial state.
    let remap = small + 128 + 36;
    let column = bytes[remap + b'!' as usize];
    reject_word(
        &bytes,
        remap + b'h' as usize,
        u32::from_le_bytes([column; 4]),
    );
}

#[test]
fn anchored_table_must_die_and_keep_its_report_id() {
    let native = Native::compile(
        &[("^hello", Flag::empty(), Ext::default())],
        ScanMode::STREAM,
    )
    .unwrap();
    let bytes = archive(&native);
    let m = 32 + word(&bytes, 32 + 88) + 128;
    let accept = word(&bytes, m + 26) & 0xffff;
    let stride = 1usize << bytes[m + 32];
    // Add individually valid transitions back to the start from the
    // accepting row. A scanner without the native cap would match later.
    assert!(stride >= 4);
    reject_word(&bytes, m + 308 + accept * stride, 0x01010101);
    for flags in [Flag::empty(), Flag::SINGLEMATCH] {
        let native =
            Native::compile(&[("^foo|^bar", flags, Ext::default())], ScanMode::STREAM).unwrap();
        let bytes = archive(&native);
        let key = 32 + word(&bytes, 32 + 52);
        let table = 32 + word(&bytes, 32 + 88) + 128;
        let pc = 32 + word(&bytes, table + 292);
        assert_eq!(word(&bytes, key), 1);
        reject_word(&bytes, key, 2);
        reject_word(&bytes, 32 + 52, 0);
        reject_word(
            &bytes,
            pc + if flags.is_empty() { 12 } else { 24 },
            u32::MAX,
        );
    }
}

#[test]
fn reject_partial_word_classes_and_unsupported_adjustments() {
    for expr in [r"a[0-9]+c\b", r"a[0-9]+c\B"] {
        for flags in [Flag::empty(), Flag::SINGLEMATCH] {
            let native =
                Native::compile(&[(expr, flags, Ext::default())], ScanMode::STREAM).unwrap();
            let raw = archive(&native);
            CompiledDatabase::deserialize(&raw).unwrap();
            let queue = 32 + word(&raw, 32 + 236);
            let nfa = 32 + word(&raw, queue);
            let stride = match raw[nfa + 8] {
                17 => 16,
                21 | 22 => 64,
                _ => panic!("expected Sheng"),
            };
            let pc = 32 + word(&raw, nfa + 64 + 256 * stride + 20);
            let adjust = match raw[pc] {
                33 | 38 => 8, // REPORT or FINAL_REPORT
                37 => 12,     // DEDUPE_AND_REPORT
                39 => 24,     // CHECK_EXHAUSTED, then DEDUPE or REPORT_EXHAUST
                op => panic!("unexpected report instruction {op}"),
            };
            reject_word(&raw, pc + adjust, u32::MAX - 1);
            // Change one punctuation byte to use the underscore transitions.
            // Every lane and its report flag are still individually valid.
            let masks = nfa + 64;
            let letter = masks + usize::from(b'_') * stride;
            let punct = masks + usize::from(b'~') * stride;
            let lane = (0..stride)
                .step_by(4)
                .find(|&i| word(&raw, letter + i) != word(&raw, punct + i))
                .unwrap();
            reject_word(&raw, punct + lane, word(&raw, letter + lane) as u32);
        }
    }
}

#[test]
fn reject_partial_end_literal_programs_and_mismatched_small_writes() {
    for mode in [ScanMode::BLOCK, ScanMode::STREAM] {
        let native =
            Native::compile(&[(r"abcdefghi\z", Flag::empty(), Ext::default())], mode).unwrap();
        let raw = archive(&native);
        CompiledDatabase::deserialize(&raw).unwrap();
        let table = 32 + word(&raw, 32 + 92) + 256;
        let pc = 32 + word(&raw, table);
        let eod = 32 + word(&raw, 32 + 184);
        assert_eq!(raw[pc], 53); // CHECK_MED_LIT
        assert_eq!(raw[pc + 16], 4); // CHECK_ONLY_EOD
        for field in [
            32 + 16,
            32 + 420,
            table,
            pc + 4,
            pc + 8,
            pc + 12,
            pc + 16,
            pc + 20,
            pc + 32,
            eod,
            eod + 8,
        ] {
            reject_word(&raw, field, u32::MAX);
        }
        reject_word(&raw, table + 8, 0);
        if mode == ScanMode::BLOCK {
            let small = 32 + word(&raw, 32 + 84);
            let nfa = small + 64;
            let m = nfa + 64;
            let remap = m + 36;
            assert_eq!(raw[nfa + 8], 6); // McClellan8

            // Change the alphabet mapping to remove 'a' from the
            // small-write DFA. All transition destinations remain valid.
            let class = remap + usize::from(b'a' & !3);
            let mut changed = raw[class..class + 4].to_vec();
            changed[1] = raw[remap];
            reject_word(&raw, class, word(&changed, 0) as u32);
            let pc = 32 + word(&raw, m + 292);
            reject_word(&raw, pc + 4, u32::MAX);
            reject_word(&raw, m + 292, 0);
        }
    }
}

#[test]
fn reject_wrong_end_literal_adjustment_and_exhaustion() {
    for flag in [Flag::empty(), Flag::SINGLEMATCH] {
        for mode in [ScanMode::BLOCK, ScanMode::STREAM] {
            let native = Native::compile(&[("token$", flag, Ext::default())], mode).unwrap();
            let raw = archive(&native);
            CompiledDatabase::deserialize(&raw).unwrap();
            let key = 32 + word(&raw, 32 + 52);
            reject_word(&raw, key, u32::MAX);
            let fdr = 32 + word(&raw, 32 + 92) + 256;
            let confirm = fdr + word(&raw, fdr + 16);
            let first = (0..16)
                .map(|i| word(&raw, confirm + i * 4))
                .find(|&offset| offset != 0)
                .unwrap();
            let bucket = confirm + first;
            let index = bucket + 32;
            let end = index + (4 << word(&raw, bucket + 16));
            let chain = (index..end)
                .step_by(4)
                .find(|&i| word(&raw, i) != 0)
                .unwrap();
            let record = bucket + word(&raw, chain);
            let pc = 32 + word(&raw, record + 24);
            assert_eq!(raw[pc], 4); // CHECK_ONLY_EOD
            reject_word(&raw, pc + 4, 0);
            let adjust = if flag.is_empty() { 12 } else { 24 };
            reject_word(&raw, pc + 8 + adjust, u32::MAX - 1);
            if mode == ScanMode::BLOCK {
                let index = 32 + word(&raw, 32 + 132);
                reject_word(&raw, index + 4, word(&raw, index) as u32);
            }
        }
    }
}

const MIXED_16: &str = r"[\w-][\S_][^\x01\xff][a-z]{5}[^/]foo";
const MIXED_32: &str = r"[\w-][\S_][^\x01\xff][a-z]{16}[^/]foo";
const REACH_LIST: &str = concat!(
    r"[\x00\x11\x22\x33\x44\x55\x66\x77\x88]",
    r"[\x01\x12\x23\x34\x45\x56\x67\x78\x89]\S{12}[^/]foo",
);

#[test]
fn import_fixed_rose_lookarounds_across_writes() {
    let examples: &[(&str, &[u8], usize)] = &[
        (r"\wfoo", b"_foo", 0),
        (MIXED_16, b"-=xabcde!foo", 0),
        (MIXED_32, b"aZ#abcdefghijklmnop?foo", 1),
        (REACH_LIST, b"\x88\x89abcdefghijkl!foo", 1),
        (r"\d{2}foo", b"42foo", 1),
        (r"[A-Z]{3}foo", b"AZQfoo", 0),
        (r"\s{2}xyz", b" \txyz", 1),
        (r"[^/]\dconfig", b"x7config", 0),
        (r"[a-z]\dtokenvalue", b"z7tokenvalue", 1),
        (r"[A-Z]{3}tokenvalue", b"AZQtokenvalue", 2),
        (r"\d{3}settings", b"314settings", 0),
        (r"[^/]\dtokenvalue", b"x7tokenvalue", 0),
        (r"[^/]tokenvalue", b"xtokenvalue", 0),
        (r"hello.{2}world", b"hello--world", 6),
        (r".{10}config", b"0123456789config", 9),
        (r"[A-Z]\wconfig", b"A_config", 0),
        (r"\w{20}foo", b"01234567890123456789foo", 17),
    ];
    for mode in [
        ScanMode::BLOCK,
        ScanMode::STREAM | ScanMode::SOM_LARGE,
        ScanMode::VECTORED,
    ] {
        for &(expr, data, changed) in examples {
            for flags in [
                Flag::empty(),
                Flag::CASELESS,
                Flag::SINGLEMATCH,
                Flag::SOM_LEFTMOST,
            ] {
                let mut native =
                    Native::compile_ids(&[(expr, flags, Ext::default())], &[0xfedc_ba98], mode)
                        .unwrap();
                let db = CompiledDatabase::deserialize(&archive(&native))
                    .unwrap_or_else(|err| panic!("{expr} {flags:?} {mode:?}: {err}"));
                let copy = CompiledDatabase::deserialize(&db.serialize()).unwrap();
                // Vary all byte values, including NUL, LF and non-ASCII
                // bytes. Also split inside the key and across the guard.
                let mut input = data[1..].to_vec();
                for b in 0..=255u8 {
                    let at = input.len();
                    input.extend_from_slice(data);
                    input[at + changed] = b;
                }
                input.extend_from_slice(&data.to_ascii_uppercase());
                for width in [3, input.len()] {
                    let chunks = if mode == ScanMode::BLOCK {
                        vec![input.as_slice()]
                    } else {
                        input.chunks(width).collect()
                    };
                    let expected = native.scan_ordered(&chunks, mode);
                    assert!(!expected.is_empty(), "{expr} {flags:?} {mode:?}");
                    assert_eq!(
                        events(&db, &input, width),
                        expected,
                        "{expr} {flags:?} {mode:?}"
                    );
                    assert_eq!(events(&copy, &input, width), expected);
                    if mode == ScanMode::BLOCK {
                        break;
                    }
                }
                if mode.contains(ScanMode::STREAM) {
                    let mut scanner = db.scanner();
                    let mut hits = Vec::new();
                    let mut record = |id, from, to, f| {
                        hits.push((id, from, to, f));
                        Scan::Continue
                    };
                    let (left, right) = data.split_at(data.len() - 1);
                    scanner.scan(left, &mut record);
                    scanner = copy.expand(&scanner.compress().unwrap()).unwrap();
                    scanner.scan(right, &mut record);
                    scanner.finish(record);
                    assert_eq!(hits, native.scan_ordered(&[left, right], mode));
                }
            }
        }
    }
}

#[test]
fn reject_inconsistent_rose_lookaround_programs() {
    for (expr, op, fail) in [
        (r"\wfoo", 7, 8),
        (MIXED_16, 14, 108),
        (MIXED_32, 15, 140),
        (REACH_LIST, 8, 16),
        (r"[^/]tokenvalue", 11, 8),
        (r"hello.{2}world", 9, 36),
        (r".{10}config", 10, 76),
        (r"\w{2}foo", 12, 60),
        (r"\w{20}foo", 13, 76),
    ] {
        let native = Native::compile(
            &[(expr, Flag::SINGLEMATCH, Ext::default())],
            ScanMode::BLOCK,
        )
        .unwrap();
        let raw = archive(&native);
        CompiledDatabase::deserialize(&raw).unwrap();
        let table = 32 + word(&raw, 32 + 96) + 256;
        let pc = 32 + word(&raw, table);
        let early = if raw[pc] == 53 {
            reject_word(&raw, pc + 4, u32::MAX);
            reject_word(&raw, pc + 12, 8);
            pc + 16
        } else {
            pc
        };
        let guard = early + 16;
        assert_eq!(raw[early], 2);
        assert_eq!(raw[guard], op);
        if op == 7 {
            assert_eq!(raw[table + 24], 4);
            reject_word(&raw, table + 12, 1); // mask after the last byte
            reject_word(&raw, table + 20, 1); // comparison after the last byte
        }
        let squash = early + word(&raw, early + 8) - 16;
        assert_eq!(raw[squash], 43);
        for index in [
            32 + 16,
            32 + 132,
            32 + 224,
            early + 4,
            early + 8,
            guard + fail,
            guard + fail - 4,
            squash + 8,
        ] {
            reject_word(&raw, index, 0x8000_0000);
        }
        let invalid = match op {
            7 => (guard + 4, (pc - 32 - 1) as u32), // truncated reach table
            8 => {
                let list = 32 + word(&raw, guard + 4);
                let first = u32::from(raw[list]);
                reject_word(&raw, list, first * 0x0101_0101); // repeated offsets
                reject_word(&raw, list, first); // position at end of match
                reject_word(&raw, guard + 4, u32::MAX);
                reject_word(&raw, guard + 8, (list - 32) as u32); // overlapping pool entries
                (guard + 8, (pc - 32 - 32) as u32) // one reach set for many checks
            }
            14 => (guard + 100, u32::MAX),    // flags beyond 16 lanes
            15 => (guard + 132, 0x7fff_ffff), // active lane past end
            9 => (guard + 24, 0x7f),          // non-Boolean mask lane
            11 => (guard, 0x022f_ff0b),       // invalid negation
            12 => (guard + 52, 0xffff_ffff),  // flags beyond 16 lanes
            10 | 13 => (guard + 68, 0x8000_0000), // active lane past end
            _ => unreachable!(),
        };
        reject_word(&raw, invalid.0, invalid.1);
    }

    let native = Native::compile(
        &[(r"[^/]tokenvalue", Flag::CASELESS, Ext::default())],
        ScanMode::BLOCK,
    )
    .unwrap();
    let raw = archive(&native);
    CompiledDatabase::deserialize(&raw).unwrap();
    let table = 32 + word(&raw, 32 + 96) + 256;
    let pc = 32 + word(&raw, table);
    assert_eq!(raw[pc], 54);
    let text = 32 + word(&raw, pc + 4);
    assert_eq!(raw[text], b'T');
    // Lowercase the first confirmed byte, leaving the eight-byte key intact.
    reject_word(&raw, text, word(&raw, text) as u32 | 0x20);
}

#[test]
fn reject_inconsistent_teddy_lookaround_confirmations() {
    let native = Native::compile(
        &[(r"\d{2}foo", Flag::empty(), Ext::default())],
        ScanMode::BLOCK,
    )
    .unwrap();
    let raw = archive(&native);
    CompiledDatabase::deserialize(&raw).unwrap();
    let table = 32 + word(&raw, 32 + 96) + 256;
    assert_eq!(word(&raw, table + 8), 4);
    assert_eq!(word(&raw, table + 12), 10);
    let confirm = table + word(&raw, table + 16);
    let bucket = confirm
        + (0..16)
            .map(|i| word(&raw, confirm + i * 4))
            .find(|&n| n != 0)
            .unwrap();
    let record = bucket + 32 + (4 << word(&raw, bucket + 16));
    assert_eq!(raw[record + 28], 5);
    reject_word(&raw, 32 + 388, 11); // missing confirmation
    reject_word(&raw, table + 8, 3); // varying byte before the key
    reject_word(&raw, table + 8, 5); // prefix mask inside the literal
    reject_word(&raw, record + 24, 512); // different program
    reject_word(&raw, record + 28, word(&raw, record + 28) as u32 | 0x100);
}

#[test]
fn reject_inconsistent_medium_lookaround_branches() {
    for flag in [Flag::empty(), Flag::SINGLEMATCH, Flag::SOM_LEFTMOST] {
        let native = Native::compile(
            &[(r"[a-z]\dtokenvalue", flag, Ext::default())],
            ScanMode::BLOCK,
        )
        .unwrap();
        let raw = archive(&native);
        CompiledDatabase::deserialize(&raw).unwrap();
        let table = 32 + word(&raw, 32 + 96) + 256;
        let pc = 32 + word(&raw, table);
        assert_eq!(word(&raw, 32 + 388), 10);
        assert_eq!(raw[pc], 53);
        assert_eq!(raw[pc + 32], 7);
        let jump = word(&raw, pc + 12);
        let mut next = pc + jump;
        if flag == Flag::SINGLEMATCH {
            assert_eq!(raw[next], 55);
            reject_word(&raw, next, 0);
            next += 8;
        }
        assert_eq!(raw[next], 53);
        let text = 32 + word(&raw, next + 4);
        reject_word(&raw, 32 + 388, 9);
        reject_word(&raw, next + 4, word(&raw, pc + 4) as u32); // aliased string
        reject_word(&raw, next + 4, word(&raw, pc + 36) as u32); // reach table
        reject_word(&raw, next + 4, u32::MAX);
        reject_word(&raw, text, word(&raw, text) as u32 ^ 0x100); // second byte differs
        reject_word(&raw, next + 12, 16); // skips the guard
        reject_word(&raw, next + 40, 0); // wrong guard jump
        if flag.is_empty() {
            reject_word(&raw, next + 52, u32::MAX); // different report
            reject_word(&raw, pc + 9 * jump + 48, 33); // missing final report
        }
    }
}

#[test]
fn reject_medium_string_inside_lookaround_reach_table() {
    let prefix = REACH_LIST.strip_suffix("foo").unwrap();
    let expr = format!(r"{prefix}\dtokenvalue");
    let native =
        Native::compile(&[(&expr, Flag::empty(), Ext::default())], ScanMode::BLOCK).unwrap();
    let mut raw = archive(&native);
    CompiledDatabase::deserialize(&raw).unwrap();
    let table = 32 + word(&raw, 32 + 96) + 256;
    let pc = 32 + word(&raw, table);
    assert_eq!(raw[pc], 53);
    let guard = pc + 32;
    assert_eq!(raw[guard], 8);
    let reach_end = 32 + word(&raw, guard + 8) + 32 * word(&raw, guard + 12);
    let next = pc + word(&raw, pc + 12);
    let text = 32 + word(&raw, next + 4);
    let len = word(&raw, next + 8);
    assert!(text >= reach_end);
    // Make the tail of the last set look exactly like a valid second
    // confirmation. Its contents are valid, but a pointer into that set
    // must still fail even when the target string matches byte for byte.
    raw.copy_within(text..text + len, reach_end - len);
    update_crc(&mut raw);
    CompiledDatabase::deserialize(&raw).unwrap();
    reject_word(&raw, next + 4, (reach_end - len - 32) as u32);
}

#[test]
fn import_bounded_lookarounds_across_writes() {
    let examples: &[(&str, &[u8])] = &[
        (r"\wfoo", b"_foo"),
        (r"[^/]tokenvalue", b"xtokenvalue"),
        (r"\d{2}foo", b"42foo"),
        (r"[a-z]\dtokenvalue", b"z7tokenvalue"),
    ];
    for &(expr, data) in examples {
        let mut input = [b'/'; 176];
        let ends = [24, 48, 96, 128, 164];
        for &end in &ends {
            input[end - data.len()..end].copy_from_slice(data);
        }
        for mode in [
            ScanMode::BLOCK,
            ScanMode::STREAM | ScanMode::SOM_LARGE,
            ScanMode::VECTORED,
        ] {
            for (min_offset, max_offset) in [
                (0, Some(128)),
                (48, None),
                (48, Some(128)),
                (96, Some(128)),
                (0, Some((1u64 << 32) + 1)),
                ((1u64 << 32) + 48, Some((1u64 << 32) + 128)),
            ] {
                let ext = Ext {
                    min_offset,
                    max_offset,
                    ..Ext::default()
                };
                for flags in [
                    Flag::empty(),
                    Flag::CASELESS,
                    Flag::SINGLEMATCH,
                    Flag::SOM_LEFTMOST,
                ] {
                    let mut native = Native::compile(&[(expr, flags, ext)], mode).unwrap();
                    let db = CompiledDatabase::deserialize(&archive(&native))
                        .unwrap_or_else(|err| panic!("{expr} {flags:?} {ext:?} {mode:?}: {err}"));
                    let copy = CompiledDatabase::deserialize(&db.serialize()).unwrap();
                    let mut want: Vec<_> = ends
                        .iter()
                        .map(|&n| n as u64)
                        .filter(|&n| min_offset <= n && n <= max_offset.unwrap_or(u64::MAX))
                        .collect();
                    if flags == Flag::SINGLEMATCH {
                        want.truncate(1);
                    }
                    let width = if mode == ScanMode::BLOCK {
                        input.len()
                    } else {
                        3
                    };
                    let expected =
                        native.scan_ordered(&input.chunks(width).collect::<Vec<_>>(), mode);
                    assert_eq!(expected.iter().map(|e| e.2).collect::<Vec<_>>(), want);
                    assert_eq!(
                        events(&db, &input, width),
                        expected,
                        "{expr} {flags:?} {ext:?} {mode:?}"
                    );
                    assert_eq!(events(&copy, &input, width), expected);
                }
            }
        }
    }
}

#[test]
fn reject_inconsistent_lookaround_bounds_and_jumps() {
    for max_offset in [Some(128), None] {
        let ext = Ext {
            min_offset: 48,
            max_offset,
            ..Ext::default()
        };
        let native =
            Native::compile(&[(r"\wfoo", Flag::SINGLEMATCH, ext)], ScanMode::BLOCK).unwrap();
        let raw = archive(&native);
        CompiledDatabase::deserialize(&raw).unwrap();
        let table = 32 + word(&raw, 32 + 96) + 256;
        let pc = 32 + word(&raw, table);
        let small = 32 + word(&raw, 32 + word(&raw, 32 + 132));
        let (bounds, guard) = if max_offset.is_some() {
            reject_word(&raw, 32 + 220, 127);
            reject_word(&raw, 32 + 224, 43);
            reject_word(&raw, 32 + 228, 31);
            (pc + 16, pc + 48)
        } else {
            assert_eq!(raw[small], 5);
            reject_word(&raw, small + 8, 47); // small-write range differs
            reject_word(&raw, small + 24, 32);
            (pc + 32, pc + 16)
        };
        assert_eq!(raw[bounds], 5);
        assert_eq!(raw[guard], 7);
        reject_word(&raw, 32 + 16, u32::MAX);
        reject_word(&raw, pc + 4, 47);
        reject_word(&raw, bounds + 8, 49);
        reject_word(&raw, bounds + 12, u32::MAX);
        reject_word(&raw, bounds + 16, 47);
        reject_word(&raw, bounds + 24, u32::MAX);
        reject_word(&raw, guard + 8, 16);
    }

    // A SOM report has no duplicate small-write program to compare.
    // Enforce a sensible range and the true start distance independently.
    let ext = Ext {
        min_offset: 48,
        max_offset: Some(128),
        ..Ext::default()
    };
    let native = Native::compile(
        &[(r"\wfoo", Flag::SOM_LEFTMOST, ext)],
        ScanMode::STREAM | ScanMode::SOM_LARGE,
    )
    .unwrap();
    let raw = archive(&native);
    CompiledDatabase::deserialize(&raw).unwrap();
    let table = 32 + word(&raw, 32 + 96) + 256;
    let bounds = 32 + word(&raw, table) + 32;
    assert_eq!(raw[bounds], 5);
    assert_eq!(raw[bounds + 32], 24);
    reject_word(&raw, bounds + 16, 47);
    reject_word(&raw, bounds + 24, u32::MAX);
    reject_word(&raw, bounds + 32 + 16, 48); // start distance is four
}
