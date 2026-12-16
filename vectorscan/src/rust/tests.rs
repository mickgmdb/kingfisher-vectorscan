use super::*;

fn pattern(source: &str, flags: Flag, id: u32) -> Pattern {
    Pattern::new(source.as_bytes().to_vec(), flags, Some(id))
}

fn events(scanner: &mut BlockScanner<'_>, data: &[u8]) -> Vec<(u32, u64, u64)> {
    let mut events = Vec::new();
    let status = scanner
        .scan(data, |id, from, to, flags| {
            assert_eq!(flags, 0);
            events.push((id, from, to));
            Scan::Continue
        })
        .unwrap();
    assert!(matches!(status, Scan::Continue));
    events.sort_unstable();
    events
}

#[test]
fn byte_tables_report_distinct_ends_and_stop_immediately() {
    let db = BlockDatabase::new(vec![pattern("abc{1,3}", Flag::empty(), 17)]).unwrap();
    assert!(matches!(db.0.reports, report::Plan::Direct));
    let mut scanner = db.create_scanner().unwrap();
    let input = b"abcccabcc";
    let mut seen = Vec::new();
    let status = scanner
        .scan(input, |id, from, to, _| {
            seen.push((id, from, to));
            if to == 4 {
                Scan::Terminate
            } else {
                Scan::Continue
            }
        })
        .unwrap();
    assert!(matches!(status, Scan::Terminate));
    assert_eq!(seen, [(17, 0, 3), (17, 0, 4)]);
    assert_eq!(
        events(&mut scanner, input),
        [(17, 0, 3), (17, 0, 4), (17, 0, 5), (17, 0, 8), (17, 0, 9)]
    );

    let shared = BlockDatabase::new(vec![
        pattern("abc{1,3}", Flag::empty(), 17),
        pattern("abc{2,4}", Flag::empty(), 17),
    ])
    .unwrap();
    assert_eq!(
        events(&mut shared.create_scanner().unwrap(), b"abcccc"),
        [(17, 0, 3), (17, 0, 4), (17, 0, 5), (17, 0, 6)]
    );
}

#[test]
fn fixed_width_stream_table_retains_relative_origin() {
    let db = StreamingDatabase::with_mode(
        vec![pattern("key=[0-9]{20}end", Flag::SOM_LEFTMOST, 17)],
        ScanMode::STREAM | ScanMode::SOM_LARGE,
    )
    .unwrap();
    let scanner = db.create_scanner().unwrap();
    let mut stream = scanner.open_stream().unwrap();
    let mut seen = Vec::new();
    let mut report = |id, from, to, _| {
        seen.push((id, from, to));
        Scan::Continue
    };
    stream.scan(b"_key=0123456789", &mut report).unwrap();
    stream.scan(b"0123456789end", &mut report).unwrap();
    stream.close(&mut report).unwrap();
    assert_eq!(seen, [(17, 1, 28)]);
}

#[test]
fn snapshot_round_trip_and_corruption() {
    let db = BlockDatabase::new(vec![
        pattern(r"\bfoo\d{2}", Flag::CASELESS | Flag::SOM_LEFTMOST, 9),
        pattern("abc", Flag::SINGLEMATCH, 42),
        Pattern::new(vec![0xfe], Flag::empty(), None),
    ])
    .unwrap();
    let bytes = db.serialize().unwrap();
    let restored = BlockDatabase::deserialize(&bytes).unwrap();
    let mut s = restored.create_scanner().unwrap();
    assert_eq!(
        events(&mut s, b"abc abc FOO17\xfe"),
        [(0, 0, 14), (9, 8, 13), (42, 0, 3)]
    );
    assert!(restored.size().unwrap() > 0);
    for i in 0..bytes.len() {
        assert!(BlockDatabase::deserialize(&bytes[..i]).is_err());
        let mut changed = bytes.clone();
        changed[i] ^= 1;
        assert!(BlockDatabase::deserialize(&changed).is_err());
    }
    let mut appended = bytes;
    appended.push(0);
    assert!(BlockDatabase::deserialize(&appended).is_err());
}

#[test]
fn prefilter_reductions_preserve_candidate_ends() {
    for (source, input, end) in [
        ("foo(?=bar)", "foobaz", 3),
        ("(?<=abc)xyz", "xyz", 3),
        ("x(?!y)", "xy", 1),
        ("(?<!y)x", "yx", 2),
        (r"(ab)\1", "abab", 4),
        ("(?>ab)c", "abc", 3),
        ("a++b", "aab", 3),
        (r"foo(?=\([x)]\))", "foo", 3),
    ] {
        let db = BlockDatabase::new(vec![pattern(source, Flag::PREFILTER, 1)]).unwrap();
        assert!(
            events(&mut db.create_scanner().unwrap(), input.as_bytes()).contains(&(1, 0, end)),
            "{source}"
        );
    }
    for source in ["[", "foo(?=bar", "foo(?=bar))", r"\1"] {
        assert!(BlockDatabase::new(vec![pattern(source, Flag::PREFILTER, 1)]).is_err());
    }
}

#[test]
fn logical_exhaustion_and_user_termination_are_distinct() {
    let db = BlockDatabase::new(vec![
        pattern("a", Flag::SINGLEMATCH | Flag::QUIET, 4),
        pattern("b", Flag::SINGLEMATCH, 7),
        pattern("4 | 7", Flag::COMBINATION, 10),
    ])
    .unwrap();
    let mut scanner = db.create_scanner().unwrap();
    assert_eq!(events(&mut scanner, b"abab"), [(7, 0, 2), (10, 0, 1)]);
    let result = scanner
        .scan(b"abab", |id, _, _, _| {
            if id == 7 {
                Scan::Terminate
            } else {
                Scan::Continue
            }
        })
        .unwrap();
    assert!(matches!(result, Scan::Terminate));
    assert_eq!(events(&mut scanner, b"abab"), [(7, 0, 2), (10, 0, 1)]);
}

#[test]
fn shared_id_deduplication_and_leftmost_start() {
    for (a, b) in [("b", "ab"), ("ab", "b"), ("ab", "a+b")] {
        let db = BlockDatabase::new(vec![
            pattern(a, Flag::SOM_LEFTMOST, 1),
            pattern(b, Flag::SOM_LEFTMOST, 1),
            pattern("b", Flag::empty(), 1),
            pattern("a", Flag::QUIET, 2),
            pattern("b", Flag::empty(), 2),
        ])
        .unwrap();
        let start = if b == "a+b" { 1 } else { 3 };
        assert_eq!(
            events(&mut db.create_scanner().unwrap(), b"xaaab"),
            [(1, 0, 5), (1, start, 5)]
        );
    }
}

#[test]
fn selection_changes_and_triggers_split_across_fold_buffers() {
    let rules = (0..80)
        .map(|i| pattern(&format!("abc{i:03}x[0-9]+"), Flag::CASELESS, i))
        .collect();
    let db = BlockDatabase::new(rules).unwrap();
    assert!(db.0.groups.is_some());
    let mut s = db.create_scanner().unwrap();
    for i in [5, 78, 78, 0, 5] {
        for start in 4090..4097 {
            let mut data = vec![b'!'; start];
            data.extend_from_slice(format!("AbC{i:03}X12").as_bytes());
            let end = data.len() as u64;
            assert_eq!(events(&mut s, &data), [(i, 0, end - 1), (i, 0, end)]);
        }
        assert!(events(&mut s, b"ordinary text").is_empty());
    }
}

#[test]
fn selection_never_requires_an_optional_or_alternative_literal() {
    let mut rules: Vec<_> = (0..40)
        .map(|i| pattern(&format!("prefix{i:03}x+"), Flag::empty(), i))
        .collect();
    rules.push(pattern("(?:abc)?(?:red|green)+", Flag::empty(), 101));
    rules.push(pattern("one(?:two)+three", Flag::empty(), 102));
    rules.push(pattern("one(?:a|bb)+three", Flag::empty(), 103));
    let db = BlockDatabase::new(rules).unwrap();
    assert!(db.0.groups.is_some());
    let mut s = db.create_scanner().unwrap();
    assert_eq!(events(&mut s, b"red green"), [(101, 0, 3), (101, 0, 9)]);
    assert_eq!(events(&mut s, b"onetwotwothree"), [(102, 0, 14)]);
    assert_eq!(events(&mut s, b"oneabbthree"), [(103, 0, 11)]);
}

#[test]
fn singlematch_is_per_stream_and_close_flushes_pending_anchors() {
    let db = StreamingDatabase::new(vec![
        pattern("hello", Flag::SINGLEMATCH, 1),
        pattern(r"hello\z", Flag::empty(), 2),
    ])
    .unwrap();
    let scanner = db.create_scanner().unwrap();
    let mut stream = scanner.open_stream().unwrap();
    let mut other = scanner.open_stream().unwrap();
    let mut seen = Vec::new();
    let mut record = |id, _, end, _| {
        seen.push((id, end));
        Scan::Continue
    };
    stream.scan(b"he", &mut record).unwrap();
    other.scan(b"hello", &mut record).unwrap();
    stream.scan(b"llohello", &mut record).unwrap();
    stream.close(&mut record).unwrap();
    other.close(&mut record).unwrap();
    assert_eq!(seen, [(1, 5), (1, 5), (2, 10), (2, 5)]);
    assert!(db.stream_size().unwrap() > 0);
}

#[test]
fn compilation_reports_original_expression_index() {
    let err = BlockDatabase::new(vec![
        pattern("ok", Flag::empty(), 99),
        pattern("!99", Flag::COMBINATION, 11),
        pattern("(", Flag::empty(), 13),
    ])
    .unwrap_err();
    assert!(matches!(err, Error::HyperscanCompile(_, 2)));
    assert!(StreamingDatabase::new(vec![pattern("a", Flag::SOM_LEFTMOST, 2)]).is_err());
}

#[test]
fn edit_and_hamming_match_reference_distances() {
    fn distance(needle: &[u8], s: &[u8], hamming: bool) -> usize {
        if hamming {
            if needle.len() != s.len() {
                return usize::MAX;
            }
            return needle.iter().zip(s).filter(|(a, b)| a != b).count();
        }
        let mut row: Vec<_> = (0..=s.len()).collect();
        for (i, a) in needle.iter().enumerate() {
            let mut prev = row[0];
            row[0] = i + 1;
            for (j, b) in s.iter().enumerate() {
                let next = (row[j] + 1)
                    .min(row[j + 1] + 1)
                    .min(prev + usize::from(a != b));
                prev = std::mem::replace(&mut row[j + 1], next);
            }
        }
        row[s.len()]
    }
    for hamming in [true, false] {
        for k in [1u32, 2] {
            let ext = Ext {
                edit_distance: if hamming { 0 } else { k },
                hamming_distance: if hamming { k } else { 0 },
                ..Ext::default()
            };
            let db = CompiledDatabase::compile(
                vec![pattern("ab[ac]", Flag::empty(), 1)],
                vec![ext],
                ScanMode::BLOCK,
                false,
            )
            .unwrap();
            let mut s = db.scanner();
            for n in 0..=6 {
                for mut bits in 0..3usize.pow(n) {
                    let word: Vec<_> = (0..n)
                        .map(|_| {
                            let b = b"abc"[bits % 3];
                            bits /= 3;
                            b
                        })
                        .collect();
                    let mut actual = vec![];
                    s.scan(&word, |_, _, to, _| {
                        actual.push(to as usize);
                        Scan::Continue
                    });
                    let expected: Vec<_> = (1..=word.len())
                        .filter(|&end| {
                            (0..end).any(|start| {
                                [b"aba", b"abc"].into_iter().any(|query| {
                                    distance(query, &word[start..end], hamming) <= k as usize
                                })
                            })
                        })
                        .collect();
                    assert_eq!(actual, expected, "{word:?} {hamming} k={k}");
                }
            }
        }
    }
}

#[test]
fn floating_literals_match_across_chunk_boundaries_and_checkpoints() {
    let mut patterns: Vec<_> = (0..32)
        .map(|i| {
            pattern(
                &format!("Key{i:02}"),
                if i % 2 == 0 {
                    Flag::CASELESS
                } else {
                    Flag::empty()
                },
                i,
            )
        })
        .collect();
    patterns.push(pattern("K.*y", Flag::empty(), 99));
    let db = CompiledDatabase::compile(patterns, vec![], ScanMode::STREAM, false).unwrap();
    for i in 0..=16 {
        let data = b"key00 key01 Key01";
        let mut events = Vec::new();
        let mut s = db.scanner();
        let mut hit = |id, _, end, _| {
            events.push((id, end));
            Scan::Continue
        };
        s.scan(&data[..i], &mut hit);
        let mut s = db.expand(&s.compress().unwrap()).unwrap();
        s.scan(&data[i..], &mut hit);
        s.finish(&mut hit);
        assert_eq!(events, [(0, 5), (99, 15), (1, 17)]);
    }
}

#[test]
fn prefilter_substitutes_one_position_backreferences() {
    for (expr, data, ends) in [
        (r"([a-c])xy\1", "axybZ", vec![4]),
        (r"([a-c]+)xy\1", "aaxybbbZ", vec![5, 6, 7]),
        (r"(?<k>[0-9])xy\k<k>", "5xy6Z", vec![4]),
        (r"(?'k'[0-9])xy\g{k}", "5xy6Z", vec![4]),
        (r"(?P<k>[0-9])xy(?P=k)", "5xy6Z", vec![4]),
        (r"([a-c])xy\g{-1}", "axybZ", vec![4]),
        (r"((?i)a)xy\1", "AxyAZ", vec![4]),
        (r"(ab)cd\1", "abcdZZ", vec![4, 5, 6]),
        (r"(?:a)([cd])\1\1", "accdZ", vec![4]),
        (r"(?<r0>[cd])\1", "cdz", vec![2]),
        (r"([a-c])(\1)xy\2", "abxyZ", vec![4, 5]),
    ] {
        let db = BlockDatabase::new(vec![pattern(expr, Flag::PREFILTER, 1)]).unwrap();
        let hits = events(&mut db.create_scanner().unwrap(), data.as_bytes());
        assert_eq!(
            hits.into_iter().map(|(_, _, end)| end).collect::<Vec<_>>(),
            ends,
            "{expr}"
        );
    }
}

#[test]
fn literal_and_logical_validation_in_safe_api() {
    for flags in [
        Flag::DOTALL,
        Flag::COMBINATION,
        Flag::ALLOWEMPTY,
        Flag::QUIET,
        Flag::SINGLEMATCH | Flag::SOM_LEFTMOST,
    ] {
        let rules = vec![pattern("a", Flag::empty(), 1), pattern("b", flags, 2)];
        assert!(matches!(
            CompiledDatabase::compile(rules, vec![], ScanMode::BLOCK, true),
            Err(Error::HyperscanCompile(_, 1))
        ));
    }
    let db = CompiledDatabase::compile(
        vec![Pattern::new(b"a\0b".to_vec(), Flag::CASELESS, Some(7))],
        vec![],
        ScanMode::BLOCK,
        true,
    )
    .unwrap();
    let mut hits = vec![];
    db.scanner().scan(b"aa\0B", |id, _, to, _| {
        hits.push((id, to));
        Scan::Continue
    });
    assert_eq!(hits, [(7, 4)]);
    for invalid in [
        ScanMode::empty(),
        ScanMode::STREAM | ScanMode::BLOCK,
        ScanMode::BLOCK | ScanMode::SOM_LARGE,
        ScanMode::STREAM | ScanMode::SOM_LARGE | ScanMode::SOM_SMALL,
        ScanMode::from_bits_retain(0xffff_ffff),
    ] {
        assert!(info::validate_mode(invalid).is_err());
    }
    for invalid in [
        Ext {
            min_length: 1,
            ..Ext::default()
        },
        Ext {
            edit_distance: 1,
            ..Ext::default()
        },
        Ext {
            min_offset: 4,
            max_offset: Some(3),
            ..Ext::default()
        },
    ] {
        let rules = vec![
            pattern("a", Flag::empty(), 1),
            pattern("!1", Flag::COMBINATION, 2),
        ];
        assert!(matches!(
            CompiledDatabase::compile(rules, vec![Ext::default(), invalid], ScanMode::BLOCK, false),
            Err(Error::HyperscanCompile(_, 1))
        ));
    }
}

#[test]
fn anchored_block_key_respects_every_prefix_width_and_resets_after_stop() {
    let p = pattern(r"\A.{1,15}ab", Flag::SOM_LEFTMOST, 7);
    let db = BlockDatabase::new(vec![p.clone()]).unwrap();
    assert_eq!((db.0.anchored.first, db.0.anchored.end), (1, 17));
    let mut scanner = db.create_scanner().unwrap();
    for n in 0..=17 {
        let mut input = vec![0x80; n];
        input.extend(b"ab");
        let mut expected = vec![];
        if (1..=15).contains(&n) {
            expected.push((7, 0, (n + 2) as u64));
            assert!(matches!(
                scanner.scan(&input, |_, _, _, _| Scan::Terminate).unwrap(),
                Scan::Terminate
            ));
        }
        // A fast rejection after termination must not affect the next block.
        assert!(events(&mut scanner, b"").is_empty());
        assert!(events(&mut scanner, b"ba").is_empty());
        assert_eq!(events(&mut scanner, &input), expected);
    }
    let mut scanner = CompiledDatabase::compile(vec![p], vec![], ScanMode::BLOCK, false)
        .unwrap()
        .scanner();
    assert!(matches!(
        scanner.scan(b"xxab", |_, _, _, _| Scan::Terminate),
        Scan::Terminate
    ));
    assert!(scanner.terminated());
    assert!(matches!(
        scanner.scan(b"xxxx", |_, _, _, _| unreachable!()),
        Scan::Continue
    ));
    assert!(!scanner.terminated());
    assert_eq!(scanner.offset(), 4);
}

#[test]
fn block_key_requires_a_mandatory_literal_after_an_absolute_start() {
    for (source, flags, data) in [
        (r"^abc", Flag::MULTILINE, &b"x\nabc"[..]),
        (r"\Afoo|bar", Flag::empty(), b"xbar"),
        (r"\A(?:foo)?bar", Flag::CASELESS, b"BAR"),
        (r"\A.*bar", Flag::empty(), b"12345678901234567890bar"),
        (r"\A.{0,99}bar", Flag::empty(), b"12345678901234567890bar"),
        (r"\A.\x00\xff", Flag::empty(), b"z\0\xff"),
    ] {
        let db = BlockDatabase::new(vec![pattern(source, flags, 7)]).unwrap();
        let mut scanner = db.create_scanner().unwrap();
        assert_eq!(
            events(&mut scanner, data),
            vec![(7, 0, data.len() as u64)],
            "{source}"
        );
    }
    let rules = vec![
        pattern(r"^abc", Flag::empty(), 1),
        pattern("other", Flag::empty(), 2),
    ];
    let db = BlockDatabase::new(rules).unwrap();
    assert_eq!(
        events(&mut db.create_scanner().unwrap(), b"xxxother"),
        vec![(2, 0, 8)]
    );
    let db = StreamingDatabase::new(vec![pattern(r"^ab", Flag::empty(), 1)]).unwrap();
    assert_eq!(db.0.anchored.end, 0);
}
