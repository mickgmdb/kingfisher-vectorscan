use super::*;

fn compile(patterns: &[(&str, bool)]) -> Limex {
    let hirs: Vec<_> = patterns
        .iter()
        .map(|(pattern, _)| {
            regex_syntax::ParserBuilder::new()
                .unicode(false)
                .utf8(false)
                .build()
                .parse(pattern)
                .unwrap()
        })
        .collect();
    let patterns: Vec<_> = hirs
        .iter()
        .zip(patterns)
        .map(|(h, (_, som))| (h, *som))
        .collect();
    Limex::compile(&patterns).unwrap()
}

type Hit = (usize, u64, u64);

fn check(engine: &Limex, data: &[u8], expected: &[Hit]) {
    let mut state = engine.start();
    let mut wanted = expected.to_vec();
    wanted.sort_unstable();
    // Every split includes empty writes and a separate close.
    for split in 0..=data.len() + 1 {
        state.reset();
        let mut hits = vec![];
        let mut scan = |s: &[u8], eod| {
            assert!(!engine.scan(&mut state, s, eod, |id, from, to| {
                hits.push((id, from, to));
                false
            }));
        };
        if split > data.len() {
            scan(data, true);
        } else {
            scan(&data[..split], false);
            scan(&[], false);
            scan(&data[split..], false);
            scan(&[], true);
        }
        hits.sort_unstable();
        assert_eq!(hits, wanted, "at byte split {split}");
    }
}

#[test]
fn repeated_alternatives_have_one_leftmost_start_per_end() {
    check(
        &compile(&[("(a|aa)+", true), ("a{2,3}", false), ("(?:b?)*a", true)]),
        b"zbaaa",
        &[
            (0, 2, 3),
            (0, 2, 4),
            (0, 2, 5),
            (1, 0, 4),
            (1, 0, 5),
            (2, 1, 3),
            (2, 3, 4),
            (2, 4, 5),
        ],
    );
}

#[test]
fn masks_cross_word_boundaries_and_accept_binary() {
    let mut data = vec![255; 129];
    data.extend_from_slice(b"xyx");
    check(
        &compile(&[(r"\xFF{129}xy", false), ("x.*x", true)]),
        &data,
        &[(0, 0, 131), (1, 129, 132)],
    );
}

#[test]
fn assertions_distinguish_end_before_final_lf_and_absolute_end() {
    check(
        &compile(&[
            (r"\bcat\b", true),
            (r"(?m:^cat$)", true),
            (r"cat(?P<__kfv_eod>\z)", true),
            (r"cat\z", false),
            (r"cat(?P<__kfv_eod>\z)\n", true),
            (r"\n", false),
        ]),
        b"cat\ncat\n",
        &[
            (0, 0, 3),
            (0, 4, 7),
            (1, 0, 3),
            (1, 4, 7),
            (2, 4, 7),
            (4, 4, 8),
            (5, 0, 4),
            (5, 0, 8),
        ],
    );
}

#[test]
fn unicode_ranges_and_word_boundaries_survive_chunk_splits() {
    check(
        &compile(&[(r"(?u:\b[é-ê]+\b)", true), (r"(?u:☕.)", true)]),
        "aé éê ☕é".as_bytes(),
        &[(0, 4, 8), (0, 12, 14), (1, 9, 14)],
    );
}

#[test]
fn utf8_heads_keep_correlated_trailers() {
    // Neighboring leading bytes intentionally select different sparse
    // tails. Combining them into a Cartesian product would accept holes.
    let class = r"(?u:[a-z\x{100}-\x{113}\x{11f}\x{164}-\x{167}\x{7f0}-\x{82a}\x{900}-\x{a4d}\x{d777}-\x{e005}\x{ff09}\x{10100}-\x{10203}\x{10600}-\x{10fff}\x{10fffc}-\x{10ffff}])+";
    let engine = compile(&[(class, true)]);
    let scalar = |n| {
        matches!(n, 0x61..=0x7a | 0x100..=0x113 | 0x11f | 0x164..=0x167
        | 0x7f0..=0x82a | 0x900..=0xa4d | 0xd777..=0xe005 | 0xff09 | 0x10100..=0x10203
        | 0x10600..=0x10fff | 0x10fffc..=0x10ffff)
    };
    let mut text = String::new();
    let mut expected = vec![];
    let mut from = None;
    for n in (0..=0x12000).chain(0x10fff0..=0x10ffff) {
        let Some(c) = char::from_u32(n) else { continue };
        let start = text.len() as u64;
        text.push(c);
        if scalar(n) {
            let origin = *from.get_or_insert(start);
            expected.push((0, origin, text.len() as u64));
        } else {
            from = None;
        }
    }
    let mut state = engine.start();
    let mut hits = vec![];
    for chunk in text.as_bytes().chunks(37) {
        engine.scan(&mut state, chunk, false, |id, from, end| {
            hits.push((id, from, end));
            false
        });
    }
    engine.scan(&mut state, &[], true, |id, from, end| {
        hits.push((id, from, end));
        false
    });
    assert_eq!(hits, expected);
}

#[test]
fn empty_matches_are_deduplicated_across_writes() {
    check(
        &compile(&[("a*", true), (r"\A\z", false)]),
        b"baa",
        &[(0, 0, 0), (0, 1, 1), (0, 1, 2), (0, 1, 3)],
    );
    check(
        &compile(&[("a*", true), (r"\A\z", false)]),
        b"",
        &[(0, 0, 0), (1, 0, 0)],
    );
}

#[test]
fn streaming_reports_immediately_and_can_terminate() {
    let engine = compile(&[("abc", false), (r"abc\b", false)]);
    let mut state = engine.start();
    let mut hits = vec![];
    assert!(!engine.scan(&mut state, b"abc", false, |id, _, to| {
        hits.push((id, to));
        false
    }));
    assert_eq!(hits, [(0, 3)]);
    assert!(engine.scan(&mut state, b" abc ", false, |id, _, to| {
        hits.push((id, to));
        true
    }));
    assert_eq!(hits, [(0, 3), (1, 3)]);
    state.reset();
    assert!(!engine.scan(&mut state, b"never", true, |_, _, _| panic!()));
}

#[test]
fn excessive_repeat_rejected_before_unrolling() {
    let hir = regex_syntax::parse("a{32768}").unwrap();
    let error = Limex::compile(&[(&hir, false)]).unwrap_err();
    assert_eq!(error, (0, "Bounded repeat is too large."));
}

#[test]
fn mcclellan_cold_warm_and_streaming_reports_agree() {
    let engine = compile(&[
        (r"q{512}", false),
        (r"\bcat\b", false),
        (r"\Acat", false),
        (r"cat(?P<__kfv_eod>\z)", false),
        (r"(?m:^cat$)", false),
        (r"\z", false),
    ]);
    let mut cache = engine.start();
    for _ in 0..3 {
        for suffix in ["cat", "cat\n", "cat\n ", "xcat", " cat", "\ncat\r\n"] {
            let data = format!("cat\n{}{}", "abc def ".repeat(16), suffix);
            let mut stream = engine.start();
            let mut reference = vec![];
            let mut collect = |id, _, to| {
                reference.push((id, to));
                false
            };
            engine.scan(&mut stream, data.as_bytes(), false, &mut collect);
            engine.scan(&mut stream, b"", true, &mut collect);
            cache.reset();
            let mut block = vec![];
            engine.scan(&mut cache, data.as_bytes(), true, |id, _, to| {
                block.push((id, to));
                false
            });
            reference.sort_unstable();
            block.sort_unstable();
            assert_eq!(block, reference);
        }
    }
    cache.reset();
    assert!(engine.scan(&mut cache, b"cat cat cat", true, |_, _, _| true));
}

#[test]
fn cache_recycling_preserves_live_positions() {
    let engine = compile(&[("a{9000}b", false)]);
    let mut state = engine.start();
    let data = format!("{}b", "a".repeat(9000));
    for _ in 0..2 {
        state.reset();
        let mut matches = vec![];
        engine.scan(&mut state, data.as_bytes(), true, |_, _, to| {
            matches.push(to);
            false
        });
        assert_eq!(matches, [9001]);
        assert!(state.heap_bytes() < 10 << 20);
    }
}

#[test]
fn changing_enabled_patterns_invalidates_only_the_filtered_tables() {
    let engine = compile(&[
        ("q{512}", false),
        (r"\bcat\b", false),
        (r"cat", false),
        (r"\z", false),
        (r"(?m:^cat)", false),
    ]);
    let mut state = engine.start();
    for (enabled, expected) in [
        ([false, true, false, false, true], &[1, 4][..]),
        ([false, true, false, false, true], &[1, 4][..]),
        ([false, false, true, true, false], &[2, 3][..]),
        ([false; 5], &[][..]),
        ([true; 5], &[1, 2, 3, 4][..]),
    ] {
        state.reset();
        engine.enable(&mut state, &enabled);
        let mut hits = vec![];
        engine.scan(&mut state, b"cat abc def abc def", true, |id, _, _| {
            hits.push(id);
            false
        });
        hits.sort_unstable();
        assert_eq!(hits, expected);
    }
}

#[test]
fn remapping_preserves_assertions_between_equivalent_reaches() {
    let engine = compile(&[(r"q{500}", false), (r".\ba", false), (r"(?m:^)", false)]);
    let mut state = engine.start();
    for (data, expected) in [
        (b"xa\n".as_slice(), &[(2, 0)][..]),
        (b"-a\n", &[(2, 0), (1, 2)]),
        (b"\na\n", &[(2, 0), (2, 1)]),
    ] {
        state.reset();
        let mut hits = vec![];
        engine.scan(&mut state, data, true, |id, _, to| {
            hits.push((id, to));
            false
        });
        assert_eq!(hits, expected);
    }
    check(&engine, b"aaa\n", &[(2, 0, 0)]);
}

#[test]
fn flood_skip_tracks_offsets_and_does_not_suppress_reports() {
    let engine = compile(&[("foo.*bar", true), ("X{3}bar", true), ("q+", false)]);
    let mut state = engine.start();
    let mut hits = vec![];
    let mut collect = |id, from, to| {
        hits.push((id, from, to));
        false
    };
    engine.scan(&mut state, b"_foo", false, &mut collect);
    engine.scan(&mut state, &[b'X'; 1024], false, &mut collect);
    engine.scan(&mut state, b"bar", false, &mut collect);
    engine.scan(&mut state, &[b'q'; 32], false, &mut collect);
    engine.scan(&mut state, &[b'q'; 992], true, &mut collect);
    hits.sort_unstable();
    assert_eq!(hits.len(), 1026);
    assert_eq!(hits[0], (0, 1, 1031));
    assert_eq!(hits[1], (1, 1025, 1031));
    assert_eq!(hits[1025], (2, 0, 2055));

    let engine = compile(&[("foo.*bar", true), (r"bar(?P<__kfv_eod>\z)", false)]);
    let mut state = engine.start();
    let mut hits = vec![];
    let mut collect = |id, from, to| {
        hits.push((id, from, to));
        false
    };
    engine.scan(&mut state, b"_foo", false, &mut collect);
    for _ in 0..5 {
        engine.scan(&mut state, &[b'X'; 8192], false, &mut collect);
    }
    engine.scan(&mut state, b"bar\n", false, &mut collect);
    engine.scan(&mut state, b"", true, &mut collect);
    assert_eq!(hits, [(0, 1, 40967), (1, 0, 40967)]);
}

#[test]
fn equivalent_alternation_suffixes_fit_a_sheng_register() {
    // Each independent suffix has nine states. They share the same
    // right language, so reduction makes all three fit in 16 states.
    let engine = compile(&[("ab123456789|cd123456789|ef123456789", false)]);
    assert!(matches!(engine.dfa.as_deref(), Some(dfa::Dfa::Sheng(_))));
    assert!(engine.starts.is_empty() && engine.words.is_empty());
    check(
        &engine,
        b"ab123456789 cd123456789 ef123456789 ab12345678x",
        &[(0, 0, 11), (0, 0, 23), (0, 0, 35)],
    );
}

#[test]
fn sheng_small_tables_keep_all_intermediate_accepts() {
    let engine = compile(&[("abc{1,3}", false)]);
    let dfa::Dfa::Sheng(table) = engine.dfa.as_deref().unwrap() else {
        panic!("expected a shuffle table");
    };
    assert!(table.bytes() < 16 * 256);
    check(
        &engine,
        b"\xffabcccabcdabcccc\xff",
        &[
            (0, 0, 4),
            (0, 0, 5),
            (0, 0, 6),
            (0, 0, 9),
            (0, 0, 13),
            (0, 0, 14),
            (0, 0, 15),
        ],
    );
}

#[test]
fn terminal_anchors_limit_both_ends_of_the_search() {
    use crate::Flag;
    let mut data = b"foo123bar\nfoobar\nfoo".to_vec();
    data.extend_from_slice(&[b'a'; 64]);
    data.extend_from_slice(b"bar\n");
    for (expression, expected) in [
        ("^foo.*bar", vec![(0, 0, 9)]),
        ("^foo[^z]{2,4}", vec![(0, 0, 5), (0, 0, 6), (0, 0, 7)]),
        ("^.{1,6}bar", vec![(0, 0, 9)]),
        ("^.{1,5}bar", vec![]),
        ("foo.*bar$", vec![(0, 17, 87)]),
        (r"foo.*bar\z", vec![]),
        ("foo.*bar(?m:$)", vec![(0, 0, 9), (0, 10, 16), (0, 17, 87)]),
        ("foo.*bar|bar", vec![(0, 0, 9), (0, 10, 16), (0, 17, 87)]),
    ] {
        let hir =
            super::super::parser::parse_source(expression.as_bytes(), Flag::SOM_LEFTMOST).unwrap();
        let engine = Limex::compile(&[(&hir, true)]).unwrap();
        let rose = super::super::rose::Rose::compile(&[(&hir, true)]).unwrap();
        let mut hits = vec![];
        rose.scan(&data, |id, start, end| {
            hits.push((id, start, end));
            false
        });
        assert_eq!(hits, expected, "{expression}");
        check(&engine, &data, &expected);
    }
}

#[test]
fn sheng_selection_masks_only_requested_outputs() {
    let engine = compile(&[("a+", false), ("ba", false), ("b+", false)]);
    assert!(matches!(engine.dfa.as_deref(), Some(dfa::Dfa::Sheng(_))));
    let mut state = engine.start();
    engine.enable(&mut state, &[false, true, false]);
    let mut hits = Vec::new();
    assert!(engine.scan(&mut state, b"abbbaaaabbba", true, |id, _, to| {
        hits.push((id, to));
        hits.len() == 2
    }));
    assert_eq!(hits, [(1, 5), (1, 12)]);
}

#[test]
fn terminal_triggers_preserve_som_and_bound_repeated_bytes() {
    let data = b"aaaxbaaababaaaaabbaaabaaaabbabaaa \nfoo-bar foo\nbar foo01234bar foo012345bar foobar 12x345y\naaaabaaaaaa";
    for pattern in [
        "foo.{1,5}bar",
        "a[ab]*aaa",
        "a+ba",
        "[0-9]+[xy]",
        "[a-z].*bar",
        "a[ab]*aaa|aa",
        "a[ab]*aaa|aa[ab]?",
        "aa[ab]?|foo.*bar",
        "ab|[ab]+ab",
        "foo.*bar|foobar",
        r"foo.*bar.*\b",
        r"a[ab]*aa[^\n]{0,3}\B",
        r"ab[ab]*ba.{1,7}\b",
        "a{3}[xy]*b{2}",
        "foo.*[0-9]{3}",
        r"foo[^\r\n]*[0-9]{2}",
        r"foo.*[\n0-9]{3}",
        "(?s:foo.*[0-9]{3})",
        "a[ab]+b[ab]",
        "[ab]a[ab]+[ab]ba",
        "(?i:foo.*bar)",
    ] {
        for som in [true, false] {
            let hir = super::super::parser::parse_source(pattern.as_bytes(), crate::Flag::empty())
                .unwrap();
            let engine = Limex::compile(&[(&hir, som)]).unwrap();
            let rose = super::super::rose::Rose::compile(&[(&hir, som)]).expect(pattern);
            let mut hits = Vec::new();
            let mut state = engine.start();
            engine.scan(&mut state, data, false, |id, from, to| {
                hits.push((id, from, to));
                false
            });
            assert!(!hits.is_empty());
            check(&engine, data, &hits);
            let mut actual = vec![];
            assert!(!rose.scan(data, |id, from, to| {
                actual.push((id, from, to));
                false
            }));
            assert_eq!(actual, hits, "{pattern}");
            assert!(rose.scan(data, |id, from, to| {
                assert_eq!((id, from, to), hits[0]);
                true
            }));
        }
    }
}

#[test]
fn required_literal_only_rejects_whole_blocks() {
    let engine = compile(&[(r"\btoken[0-9]{3,9}=?[a-z]?", false)]);
    assert!(engine.mandatory.is_some());
    let mut data = b" token abc ".repeat(10);
    check(&engine, &data, &[]);
    data.extend_from_slice(b"token123=a");
    check(&engine, &data, &[(0, 0, 118), (0, 0, 119), (0, 0, 120)]);
}

#[test]
fn limex_512_crosses_word_boundaries_and_restores_packed_state() {
    use crate::{graph::build::build, Flag};
    let graph = build("a{400}", Flag::empty()).unwrap();
    let queue = queue::QueueProgram::compile(&graph, 512).unwrap();
    let mut state = vec![0; queue.scratch_size()];
    let mut packed = vec![0; queue.stream_size()];
    queue.initialize(&mut state, 0);
    assert_eq!(
        queue.run(&mut state, [b'a'; 398], |_, _| panic!()),
        (398, false)
    );
    queue.compress(&state, &mut packed);
    state.fill(255);
    queue.expand(&packed, &mut state);
    assert_eq!(queue.run(&mut state, [b'a'; 4], |_, _| true), (2, true));
    assert!(queue.current(&state, false, |id| id == 0));
}

#[cfg(feature = "internal-tests")]
#[test]
fn sheng64_replays_accepting_batches_in_order() {
    let rows = (1u8..=64).map(|i| i % 64).collect::<Vec<_>>();
    let mut reports = vec![Box::<[u32]>::default(); 64];
    reports[47] = Box::new([19]);
    reports[55] = Box::new([8, 7]);
    let dfa = sheng::Sheng::from_raw(&[0; 256], 1, &rows, reports, 0, 64).unwrap();
    let mut state = 0;
    let mut hits = Vec::new();
    assert_eq!(
        dfa.run(&mut state, &[0; 128], |id, end| {
            hits.push((id, end));
            false
        }),
        (128, false)
    );
    assert_eq!(
        hits,
        [(19, 47), (8, 55), (7, 55), (19, 111), (8, 119), (7, 119)]
    );
}

#[test]
fn compact_mcclellan_handles_reports_and_stream_resume() {
    let engine = compile(&[("Q[a-z]{16,20}!", false), ("[1-9]+X", false)]);
    assert!(matches!(
        engine.dfa.as_deref(),
        Some(dfa::Dfa::McClellan8(_))
    ));
    let data = b"Qabcdefghijklmnop!!___Qabcdef!!!123X__Qabcdefghijklmnopqrst!012X";
    check(
        &engine,
        data,
        &[(0, 0, 18), (1, 0, 36), (0, 0, 60), (1, 0, 64)],
    );
    let mut state = engine.start();
    engine.enable(&mut state, &[false, true]);
    let mut hits = Vec::new();
    assert!(engine.scan(&mut state, data, true, |id, _, to| {
        hits.push((id, to));
        true
    }));
    assert_eq!(hits, [(1, 36)]);
}

#[test]
fn expansive_subsets_remain_on_limex() {
    // Every subset of the last nine offsets is possible.
    let engine = compile(&[("a[ab]{9}z", false)]);
    assert!(engine.dfa.is_none());
    check(&engine, b"abbbababbbz", &[(0, 0, 11)]);
}

#[test]
fn multiword_mcclellan_handles_carries_exceptions_and_accelerated_loops() {
    let mut engine = compile(&[("Q[0-9]{110}END", false), ("foo.*bar", false)]);
    assert!(matches!(
        engine.dfa.as_deref(),
        Some(dfa::Dfa::McClellan8(_))
    ));
    let mut data = b"foo....".to_vec();
    data.push(b'Q');
    data.extend([b'1'; 110]);
    data.extend_from_slice(b"END_____bar");
    check(&engine, &data, &[(0, 0, 121), (1, 0, 129)]);
    let mut state = engine.start();
    let mut hits = Vec::new();
    engine.enable(&mut state, &[false, true]);
    engine.scan(&mut state, &data, true, |id, _, end| {
        hits.push((id, end));
        false
    });
    assert_eq!(hits, [(1, 129)]);

    engine = compile(&[("a{100}.*[0-9]{3}", false)]);
    assert!(matches!(
        engine.dfa.as_deref(),
        Some(dfa::Dfa::McClellan8(_))
    ));
    let mut data = vec![b'a'; 120];
    data.extend([b' '; 300]);
    data.extend_from_slice(b"1234");
    check(&engine, &data, &[(0, 0, 423), (0, 0, 424)]);
}

#[test]
fn dfa_checkpoints_resume_inside_a_later_word() {
    use crate::{CompiledDatabase, Flag, Pattern, Scan, ScanMode};
    for (expr, prefix, suffix) in [
        ("Q[0-9]{110}END", format!("Q{}", "0".repeat(110)), "END"),
        ("abc.*def", "abcxyz".to_string(), "def"),
    ] {
        let db = CompiledDatabase::compile(
            vec![Pattern::new(
                expr.as_bytes().to_vec(),
                Flag::empty(),
                Some(9),
            )],
            vec![],
            ScanMode::STREAM | ScanMode::SOM_LARGE,
            false,
        )
        .unwrap();
        let mut original = db.scanner();
        original.scan(prefix.as_bytes(), |_, _, _, _| panic!());
        let mut resumed = db.expand(&original.compress().unwrap()).unwrap();
        let mut hits = Vec::new();
        resumed.scan(suffix.as_bytes(), |id, _, end, _| {
            hits.push((id, end));
            Scan::Continue
        });
        assert_eq!(hits, [(9, (prefix.len() + suffix.len()) as u64)]);
    }
}

#[test]
fn rose_checkpoints_keep_leftmost_origins_and_crossing_literals() {
    use crate::{CompiledDatabase, Flag, Pattern, Scan, ScanMode};
    for (expr, data, hits) in [
        (
            "foo.*bar",
            "_foo_foo_barbar\nfoobar",
            vec![(1, 12), (1, 15), (16, 22)],
        ),
        ("abc[123]def", "_abc1defabc2def", vec![(1, 8), (8, 15)]),
        ("a[^b]{2,}ba", "baabaaaaaba", vec![(4, 11)]),
        ("ab[^b]*bb", "abbbabbb", vec![(0, 4), (4, 8)]),
        (
            "key=[0-9]{20}end",
            "_key=00000000001111111111end",
            vec![(1, 28)],
        ),
    ] {
        let db = CompiledDatabase::compile(
            vec![Pattern::new(
                expr.as_bytes().to_vec(),
                Flag::SOM_LEFTMOST,
                Some(9),
            )],
            vec![],
            ScanMode::STREAM | ScanMode::SOM_LARGE,
            false,
        )
        .unwrap();
        for n in 1..=data.len() {
            let mut stream = db.scanner();
            let mut actual = Vec::new();
            for chunk in data.as_bytes().chunks(n) {
                stream.scan(chunk, |id, from, to, _| {
                    assert_eq!(id, 9);
                    actual.push((from, to));
                    Scan::Continue
                });
                stream = db.expand(&stream.compress().unwrap()).unwrap();
            }
            stream.finish(|_, _, _, _| panic!());
            assert_eq!(actual, hits, "{expr} in chunks of {n}");
        }
    }
}

#[test]
fn guarded_accepts_survive_checkpoints_between_writes() {
    use crate::{CompiledDatabase, Flag, Pattern, Scan, ScanMode};
    let expressions = [r"(?m:foo$)|foo", r"foo(\b)?", r"foo|foo\b", r"foo($)?"];
    let patterns = expressions
        .iter()
        .enumerate()
        .map(|(i, expr)| Pattern::new(expr.as_bytes().to_vec(), Flag::SOM_LEFTMOST, Some(i as u32)))
        .collect();
    let db = CompiledDatabase::compile(
        patterns,
        vec![],
        ScanMode::STREAM | ScanMode::SOM_LARGE,
        false,
    )
    .unwrap();
    let mut stream = db.scanner();
    let mut hits = Vec::new();
    for (chunk, expected) in [
        (b"_foo".as_slice(), &[0, 1, 2, 3][..]),
        (b"\n", &[0, 2]),
        (b"", &[]),
    ] {
        stream.scan(chunk, |id, from, to, _| {
            assert_eq!((from, to), (1, 4));
            hits.push(id);
            Scan::Continue
        });
        hits.sort_unstable();
        assert_eq!(hits, expected);
        hits.clear();
        stream = db.expand(&stream.compress().unwrap()).unwrap();
    }
    stream.finish(|id, from, to, _| {
        assert_eq!((from, to), (1, 4));
        hits.push(id);
        Scan::Continue
    });
    hits.sort_unstable();
    assert_eq!(hits, [0, 3]);
}

#[test]
fn contradictory_zero_width_paths_do_not_preclude_som() {
    use crate::{CompiledDatabase, Flag, Pattern, Scan, ScanMode};
    let patterns = [r"\b.*\B", r"\B.*\b"]
        .iter()
        .enumerate()
        .map(|(i, expr)| Pattern::new(expr.as_bytes().to_vec(), Flag::SOM_LEFTMOST, Some(i as u32)))
        .collect();
    let db = CompiledDatabase::compile(patterns, vec![], ScanMode::BLOCK, false).unwrap();
    let mut hits = Vec::new();
    db.scanner().scan(b"foo", |id, from, to, _| {
        hits.push((id, from, to));
        Scan::Continue
    });
    assert_eq!(hits, [(0, 0, 1), (0, 0, 2), (1, 1, 3)]);
}

#[test]
fn colliding_reach_maps_do_not_share_distinct_tables() {
    let mut index = ReachMaps::new(64);
    let mut maps = Vec::new();
    for value in 0u64..48 {
        // Two consecutive words cancel in the rolling fingerprint.
        let mut row = [0; 256];
        row[..8].copy_from_slice(&value.to_le_bytes());
        row[8..16].copy_from_slice(&value.rotate_left(7).to_le_bytes());
        let id = index.intern(&mut maps, row);
        assert_eq!(maps[id as usize], row);
    }
    assert_eq!(maps.len(), 48);
    assert_eq!(index.intern(&mut maps, [0; 256]), 0);
}

#[test]
fn gough_orders_surviving_starts_across_resumes() {
    use crate::rust::checkpoint::Reader;
    let patterns = [
        ("(?:ab|ba)+c", true),
        ("[ab]+[0-9]*c", true),
        ("(?:a|ba)+b", true),
    ];
    let engine = compile(&patterns);
    assert!(matches!(engine.dfa.as_deref(), Some(dfa::Dfa::Gough(_))));
    assert!(!engine.byte_dfa());
    // A zero edit budget uses the same position graph while excluding
    // eager determinisation. Keep it as an independent runtime oracle.
    let hirs: Vec<_> = patterns
        .iter()
        .map(|&(p, _)| {
            regex_syntax::ParserBuilder::new()
                .unicode(false)
                .utf8(false)
                .build()
                .parse(p)
                .unwrap()
        })
        .collect();
    let refs: Vec<_> = hirs.iter().map(|h| (h, true)).collect();
    let reference = Limex::compile_ext(&refs, &[(0, 0); 3]).unwrap();
    assert!(reference.dfa.is_none());
    let data = b"ababcbbba112c_ababbacaa__bababbabc".repeat(5);
    let mut expected = Vec::new();
    reference.scan(&mut reference.start(), &data, true, |i, from, end| {
        expected.push((i, from, end));
        false
    });
    expected.sort_unstable();
    check(&engine, &data, &expected);
    for width in [1, 2, 7, 16, 33, 64] {
        let mut state = engine.start();
        let mut actual = Vec::new();
        for (i, chunk) in data.chunks(width).enumerate() {
            assert!(!engine.scan(&mut state, chunk, false, |i, from, to| {
                actual.push((i, from, to));
                false
            }));
            let mut storage = Vec::new();
            let mut resumed = engine.start();
            if i % 2 == 0 {
                state.pack(&mut storage);
                let mut reader = Reader(&storage);
                engine
                    .unpack(&mut resumed, &mut reader, state.offset, false)
                    .unwrap();
                assert!(reader.0.is_empty());
            } else {
                state.save_stream(&mut storage);
                let mut input = storage.as_slice();
                engine.load_stream(&mut resumed, &mut input, state.offset);
                assert!(input.is_empty());
            }
            state = resumed;
        }
        actual.sort_unstable();
        assert_eq!(actual, expected);
    }
    let mut state = engine.start();
    engine.enable(&mut state, &[false, true, false]);
    let mut first = Vec::new();
    assert!(engine.scan(&mut state, &data, true, |i, from, end| {
        first.push((i, from, end));
        true
    }));
    assert_eq!(first, [(1, 0, 5)]);
}

#[test]
fn gough_rejects_impossible_origins_and_wide_subsets() {
    use crate::rust::checkpoint::Reader;
    let engine = compile(&[("a.*b.*c", true)]);
    let mut state = engine.start();
    engine.scan(&mut state, b"ax", false, |_, _, _| panic!());
    let pos = state.current.bits[0].trailing_zeros() as usize;
    state.current.origins.write(pos, state.offset, false);
    let mut invalid = Vec::new();
    state.pack(&mut invalid);
    assert!(engine
        .unpack(
            &mut engine.start(),
            &mut Reader(&invalid),
            state.offset,
            false
        )
        .is_none());
    // Every subset of eight simultaneous starts is reachable.
    let wide = compile(&[("a[ab]{8}c", true)]);
    assert!(wide.dfa.is_none());
    check(&wide, b"aababababc", &[(0, 0, 10)]);
}

#[test]
fn tagged_loops_keep_origins_through_floods() {
    let engine = compile(&[("a.*b.*c", true)]);
    let mut input = b"aaa".to_vec();
    input.extend([b'X'; 8192]);
    input.extend(b"aba");
    input.extend([0; 8192]);
    input.extend(b"cc");
    let mut actual = Vec::new();
    engine.scan(&mut engine.start(), &input, true, |_, from, end| {
        actual.push((from, end));
        false
    });
    let end = input.len() as u64;
    assert_eq!(actual, [(0, end - 1), (0, end)]);
}

#[test]
fn tagged_required_bytes_at_vector_boundaries() {
    // A shared required byte need not occupy a common graph position.
    let engine = compile(&[("a.*b", true), ("b.*a", true)]);
    let Some(dfa::Dfa::Gough(table)) = engine.dfa.as_deref() else {
        panic!("expected a tagged DFA")
    };
    for n in [63, 64, 127, 128, 129, 255, 256, 257] {
        let mut data = vec![b'a'; n];
        assert!(!table.possible(&data));
        for pos in 0..n {
            data[pos] = b'b';
            assert!(table.possible(&data));
            data[pos] = b'a';
        }
    }
}

#[test]
fn replay_masks_reset_only_the_requested_keys_and_boundary() {
    let roles = [0, 1, 31, 32, 33, 63, 64, 127, 192, 223, 65536];
    let groups = Replay::pack(&roles);
    let mut order = Vec::new();
    for group in groups.iter() {
        group.visit(|index| order.push(index));
    }
    assert_eq!(order, roles);
    assert_eq!(groups.len(), 6);
    let mut reports = Reports {
        prior: selection::Prior::Empty,
        ready: vec![],
        from: vec![],
        resumed_at: 0,
        last: vec![[Delivered::default(); 2]; 1025],
        dirty: 0,
    };
    for id in 0..=65536 {
        assert!(reports.claim(id, 8));
        assert!(reports.claim(id, 9));
    }
    Replay::clear(&groups, &mut reports, 7);
    Replay::clear(&groups, &mut reports, 8);
    for id in 0..=65536 {
        let replay = roles.contains(&id);
        assert_eq!(Replay::contains(&groups, id), replay);
        assert_eq!(reports.claim(id, 8), replay);
        assert!(!reports.claim(id, 9));
    }
}
