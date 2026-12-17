//! Compare public callbacks against Vectorscan. Native engines can deliver
//! same-offset hits in different orders and defer assertions until close.
#![cfg(all(feature = "native", feature = "rust"))]

use kingfisher_vectorscan::{rust, BlockDatabase, Flag, Pattern, Scan, StreamingDatabase};

type Event = (u32, u64, u64, u32);

fn pat(id: u32, bytes: &[u8], flags: Flag) -> Pattern {
    Pattern::new(bytes.to_vec(), flags, Some(id))
}

fn collect(events: &mut Vec<Event>) -> impl FnMut(u32, u64, u64, u32) -> Scan + '_ {
    |id, from, to, flags| {
        events.push((id, from, to, flags));
        Scan::Continue
    }
}

fn blocks(patterns: &[Pattern], inputs: &[&[u8]]) -> Vec<Vec<Event>> {
    let native_db = BlockDatabase::new(patterns.to_vec()).unwrap();
    let rust_db = rust::BlockDatabase::new(patterns.to_vec()).unwrap();
    let mut native = native_db.create_scanner().unwrap();
    let mut port = rust_db.create_scanner().unwrap();
    let mut results = Vec::new();
    for &data in inputs {
        let mut expected = Vec::new();
        let mut actual = Vec::new();
        let n = native.scan(data, collect(&mut expected)).unwrap();
        let r = port.scan(data, collect(&mut actual)).unwrap();
        assert!(matches!((n, r), (Scan::Continue, Scan::Continue)));
        // Compare multisets, preserving repeated events and every byte offset.
        expected.sort_unstable();
        actual.sort_unstable();
        assert_eq!(actual, expected, "block of {} bytes", data.len());
        results.push(actual);
    }
    results
}

fn split_streams(patterns: &[Pattern], data: &[u8]) {
    split_streams_at(patterns, data, 0..=data.len());
}

fn split_streams_at(patterns: &[Pattern], data: &[u8], cuts: impl IntoIterator<Item = usize>) {
    let native_db = StreamingDatabase::new(patterns.to_vec()).unwrap();
    let rust_db = rust::StreamingDatabase::new(patterns.to_vec()).unwrap();
    let native = native_db.create_scanner().unwrap();
    let port = rust_db.create_scanner().unwrap();
    for split in cuts {
        let mut n = native.open_stream().unwrap();
        let mut r = port.open_stream().unwrap();
        let mut expected = Vec::new();
        let mut actual = Vec::new();
        for chunk in [&data[..split], &data[split..]] {
            n.scan(chunk, collect(&mut expected)).unwrap();
            r.scan(chunk, collect(&mut actual)).unwrap();
        }
        n.close(collect(&mut expected)).unwrap();
        r.close(collect(&mut actual)).unwrap();
        expected.sort_unstable();
        actual.sort_unstable();
        assert_eq!(actual, expected, "chunk split at {split}");
    }
}

#[test]
fn grouped_streaming_assertions_follow_ordinary_accepts() {
    // The first suffix needs the next byte to confirm its boundary.
    // The second suffix can report immediately, including at a write edge.
    let f = Flag::empty();
    let mut rules = vec![
        pat(7, br"outer.{0,16}[A-Z]{24,128}!\B", f),
        pat(8, br"inner.{0,8}[A-Z]{24,128}!", f),
        pat(9, br"[0-9]{3}[:][A-Z]{6,12}#", f),
    ];
    rules.extend((10..150).map(|i| pat(i, format!("other{i:03}[0-9]{{1,32}}!").as_bytes(), f)));
    let input = format!("outer..inner{}!..", "A".repeat(51)).into_bytes();
    let ns = StreamingDatabase::new(rules.clone()).unwrap();
    let rs = rust::StreamingDatabase::new(rules).unwrap();
    let a = ns.create_scanner().unwrap();
    let b = rs.create_scanner().unwrap();
    for width in [7, 63, 64, 65, 512] {
        let mut n = a.open_stream().unwrap();
        let mut r = b.open_stream().unwrap();
        let mut expected = Vec::new();
        let mut actual = Vec::new();
        for part in input.chunks(width) {
            n.scan(part, collect(&mut expected)).unwrap();
            r.scan(part, collect(&mut actual)).unwrap();
            assert_eq!(actual, expected);
        }
        n.close(collect(&mut expected)).unwrap();
        r.close(collect(&mut actual)).unwrap();
        assert_eq!(actual, expected);
        assert_eq!(actual, [(8, 0, 64, 0), (7, 0, 64, 0)]);
    }
}

#[test]
fn independent_literal_ranges_and_fixed_runs() {
    for suffix in ["", r"[^\n]{16}"] {
        for flags in [Flag::empty(), Flag::SOM_LEFTMOST, Flag::SINGLEMATCH] {
            let patterns = vec![
                pat(19, format!("bar[L-Z]{suffix}").as_bytes(), flags),
                pat(7, format!("aoo[A-K]{suffix}").as_bytes(), flags),
            ];
            let native = BlockDatabase::new(patterns.clone()).unwrap();
            let db = rust::CompiledDatabase::compile(
                patterns,
                vec![],
                kingfisher_vectorscan::ScanMode::BLOCK,
                false,
            )
            .unwrap();
            let restored = rust::CompiledDatabase::deserialize(&db.serialize()).unwrap();
            let mut oracle = native.create_scanner().unwrap();
            for pad in 0..32 {
                let mut input = vec![b'!'; pad];
                input.extend_from_slice(
                    b"aooAaooKaooLbarLbarZbarKbarM\naooAbarZaooAbarLaooAbarZaoo",
                );
                let mut expected = Vec::new();
                oracle.scan(&input, collect(&mut expected)).unwrap();
                assert!(!expected.is_empty());
                for bank in [&db, &restored] {
                    let mut actual = Vec::new();
                    bank.scanner().scan(&input, collect(&mut actual));
                    assert_eq!(actual, expected);
                    let mut first = Vec::new();
                    let stopped = bank.scanner().scan(&input, |id, from, to, flags| {
                        first.push((id, from, to, flags));
                        Scan::Terminate
                    });
                    assert!(matches!(stopped, Scan::Terminate));
                    assert_eq!(first, expected[..1]);
                }
            }
        }
    }
}

#[test]
fn overlaps_and_leftmost_start() {
    let patterns = [
        pat(2, br"a+", Flag::SOM_LEFTMOST),
        pat(3, br"(?:ab|aab)+", Flag::SOM_LEFTMOST),
        pat(4, br"b.*a", Flag::SOM_LEFTMOST | Flag::DOTALL),
        pat(5, br"aba", Flag::empty()),
    ];
    blocks(&patterns, &[b"", b"!aaaabaabababa", b"b\naaa", b"abaaba"]);
}

#[test]
fn bytes_case_and_assertions() {
    let patterns = [
        pat(11, br"\bfoo\b", Flag::CASELESS),
        pat(12, br"^foo$", Flag::MULTILINE),
        pat(13, br"foo$", Flag::empty()),
        pat(14, br"foo\z", Flag::empty()),
        pat(15, br"\Afoo", Flag::empty()),
        pat(16, br"\x00.\xff", Flag::DOTALL),
        pat(17, b"\xfffoo", Flag::empty()),
    ];
    let inputs: &[&[u8]] = &[
        b"foo\nFOO\0\n\xfffoo\n",
        b"\0.\xfffoo",
        b"foot Foo1",
        b"foo",
    ];
    blocks(&patterns, inputs);
    for data in inputs {
        split_streams(&patterns, data);
    }
}

#[test]
fn empty_matches_and_final_newline() {
    let patterns = [
        pat(1, br"a*", Flag::ALLOWEMPTY),
        pat(2, br"^", Flag::ALLOWEMPTY | Flag::MULTILINE),
        pat(3, br"$", Flag::ALLOWEMPTY),
        pat(4, br"\z", Flag::ALLOWEMPTY),
    ];
    let inputs: &[&[u8]] = &[b"", b"a", b"aaa\n", b"\nb\nc\n", b"\0"];
    blocks(&patterns, inputs);
    for data in inputs {
        split_streams(&patterns, data);
    }
}

#[test]
fn utf8_empty_matches_only_at_scalar_boundaries() {
    let utf8 = Flag::ALLOWEMPTY | Flag::UTF8;
    let patterns = [
        pat(1, br".*", utf8),
        pat(2, br"a*", utf8),
        pat(3, br"(?:a|)", utf8),
        pat(4, br"(*UTF8)b?", Flag::ALLOWEMPTY),
        pat(5, br"x*", Flag::ALLOWEMPTY),
    ];
    let inputs = ["".as_bytes(), "a𤭢d\néa".as_bytes(), "☕☕".as_bytes()];
    blocks(&patterns, &inputs);
    for data in inputs {
        split_streams(&patterns, data);
    }
}

#[test]
fn split_utf8_scalars_preserve_word_assertion_deduplication() {
    let flags = Flag::UTF8 | Flag::ALLOWEMPTY;
    for expression in [r"(?:\b|a)", r"(?:a|β|\b)"] {
        let patterns = [pat(1, expression.as_bytes(), flags)];
        for text in ["aβ", "aΩa", "a汉2é", "a💾a"] {
            split_streams(&patterns, text.as_bytes());
        }
    }
}

#[test]
fn shared_ids_and_singlematch_reset() {
    let patterns = [
        pat(90, b"ab", Flag::empty()),
        pat(90, b"b", Flag::empty()),
        pat(91, b"x", Flag::SINGLEMATCH),
        pat(91, b"y", Flag::SINGLEMATCH),
        Pattern::new(b"ab".to_vec(), Flag::empty(), None),
    ];
    blocks(&patterns, &[b"xyxabbab", b"yxxab", b"xyxabbab"]);
    split_streams(&patterns, b"yabxyabb");
}

#[test]
fn shared_ids_deduplicate_guarded_accepts_per_write() {
    for flags in [Flag::empty(), Flag::MULTILINE, Flag::SINGLEMATCH] {
        for (a, b) in [
            (br"foo".as_slice(), br"foo$".as_slice()),
            (br"foo\z", br"foo"),
            (br"foo", br"foo\b"),
            (br"foo", br"foo\B"),
            (br"foo\b", br"foo\Z"),
            (br"foo(\b)?", br"foo$"),
            (br"foo.*", br"foo.*$"),
        ] {
            let rules = [pat(5, a, flags), pat(5, b, flags)];
            let data: &[&[u8]] = &[b"foo", b"foofoo", b"foo\n", b"foo\nfoo\n", b"foo!"];
            blocks(&rules, data);
            for input in data {
                split_streams(&rules, input);
            }
        }
    }
}

#[test]
fn quiet_operands_and_logical_reports() {
    let patterns = [
        pat(1, b"red", Flag::QUIET),
        pat(2, b"blue", Flag::QUIET),
        pat(3, b"green", Flag::empty()),
        pat(4, b"1 & 2", Flag::COMBINATION),
        pat(5, b"(1 | 2) & !3", Flag::COMBINATION | Flag::SINGLEMATCH),
        pat(6, b"!1 & !2", Flag::COMBINATION),
    ];
    let inputs: &[&[u8]] = &[b"redbluegreenred", b"bluebluered", b"green", b""];
    blocks(&patterns, inputs);
    for data in inputs {
        split_streams(&patterns, data);
    }
}

#[test]
fn throughput_example_all_ids_and_near_misses() {
    let mut patterns = Vec::new();
    let mut dense = String::new();
    let mut misses = String::new();
    for id in 0..128 {
        let pattern = format!(r"\btoken_{id:03}_[A-Za-z0-9]{{24}}\b");
        patterns.push(pat(id, pattern.as_bytes(), Flag::empty()));
        let token = format!("token_{id:03}_a9B2c7D4e1F8g3H6i5J0k2L7");
        dense.push_str(&format!("{token}\n"));
        misses.push_str(&format!(
            "x{token}\n{token}x\n{}!\n",
            &token[..token.len() - 1]
        ));
    }
    let events = blocks(&patterns, &[dense.as_bytes(), misses.as_bytes()]);
    assert_eq!(events[0].len(), 128);
    assert!(events[1].is_empty());
}

#[test]
fn generated_mixed_patterns() {
    let mut patterns = Vec::new();
    let mut data = String::new();
    for id in 0..32 {
        let (expr, flags) = match id % 4 {
            0 => (format!(r"item{id}:[a-z]{{2,4}}"), Flag::empty()),
            1 => (format!(r"item{id}:(foo|bar)+"), Flag::CASELESS),
            2 => (format!(r"\bitem{id}:\w+\b"), Flag::empty()),
            _ => (format!(r"item{id}:f.o"), Flag::DOTALL),
        };
        patterns.push(pat(500 + id, expr.as_bytes(), flags));
        data.push_str(&format!("item{id}:foobar\nITEM{id}:BAR\nitem{id}:f\no\n"));
    }
    let events = blocks(&patterns, &[data.as_bytes()]);
    for id in 500..532 {
        assert!(events[0].iter().any(|e| e.0 == id));
    }
}

#[test]
fn termination_sticks_to_the_stream_and_resets_between_blocks() {
    let patterns = vec![pat(8, b"aa", Flag::empty())];
    let native_db = BlockDatabase::new(patterns.clone()).unwrap();
    let rust_db = rust::BlockDatabase::new(patterns.clone()).unwrap();
    let mut n = native_db.create_scanner().unwrap();
    let mut r = rust_db.create_scanner().unwrap();
    let stop = |_: u32, _: u64, _: u64, _: u32| Scan::Terminate;
    assert!(matches!(n.scan(b"aaaa", stop).unwrap(), Scan::Terminate));
    assert!(matches!(r.scan(b"aaaa", stop).unwrap(), Scan::Terminate));
    let mut expected = Vec::new();
    let mut actual = Vec::new();
    n.scan(b"aaa", collect(&mut expected)).unwrap();
    r.scan(b"aaa", collect(&mut actual)).unwrap();
    assert_eq!(expected.len(), 2);
    assert_eq!(actual, expected);

    let native_db = StreamingDatabase::new(patterns.clone()).unwrap();
    let rust_db = rust::StreamingDatabase::new(patterns).unwrap();
    let native = native_db.create_scanner().unwrap();
    let port = rust_db.create_scanner().unwrap();
    let mut n = native.open_stream().unwrap();
    let mut r = port.open_stream().unwrap();
    assert!(matches!(n.scan(b"aaaa", stop).unwrap(), Scan::Terminate));
    assert!(matches!(r.scan(b"aaaa", stop).unwrap(), Scan::Terminate));
    expected.clear();
    actual.clear();
    assert!(matches!(
        n.scan(b"aa", collect(&mut expected)).unwrap(),
        Scan::Terminate
    ));
    assert!(matches!(
        r.scan(b"aa", collect(&mut actual)).unwrap(),
        Scan::Terminate
    ));
    n.close(collect(&mut expected)).unwrap();
    r.close(collect(&mut actual)).unwrap();
    assert!(expected.is_empty());
    assert_eq!(actual, expected);
}

#[test]
fn first_stream_suffix_tie_tracks_offset_within_write() {
    let flags = Flag::empty();
    let mut rules = vec![
        pat(7, br"inner.{0,8}[A-Z]{24,128}!", flags),
        pat(8, br"outer.{0,16}[A-Z]{24,128}!", flags),
        pat(9, br"[0-9]{3}[:][A-Z]{6,12}#", flags),
    ];
    rules.extend((10..150).map(|i| pat(i, format!("other{i:03}[0-9]{{1,32}}!").as_bytes(), flags)));
    let input = format!("outer..inner{}!..", "A".repeat(51)).into_bytes();
    let native = StreamingDatabase::new(rules.clone()).unwrap();
    let compiled = rust::CompiledDatabase::compile(
        rules.clone(),
        vec![],
        kingfisher_vectorscan::ScanMode::STREAM,
        false,
    )
    .unwrap();
    let archived = rust::CompiledDatabase::deserialize(&compiled.serialize()).unwrap();
    let port = rust::StreamingDatabase::new(rules).unwrap();
    let a = native.create_scanner().unwrap();
    let b = port.create_scanner().unwrap();
    // In a fresh write the first byte bypasses Rose's suffix heap.
    // The same two accepts later in a write drain in reverse order.
    for split in [0, 1, 61, 62, 63, 64, 65] {
        for stop in [false, true] {
            let mut n = a.open_stream().unwrap();
            let mut r = b.open_stream().unwrap();
            let mut restored = archived.scanner();
            let mut resumed = Vec::new();
            let mut expected = Vec::new();
            let mut actual = Vec::new();
            let next = || {
                if stop {
                    Scan::Terminate
                } else {
                    Scan::Continue
                }
            };
            for part in [&input[..split], &input[split..]] {
                n.scan(part, |id, _, to, _| {
                    expected.push((id, to));
                    next()
                })
                .unwrap();
                r.scan(part, |id, _, to, _| {
                    actual.push((id, to));
                    next()
                })
                .unwrap();
                restored.scan(part, |id, _, to, _| {
                    resumed.push((id, to));
                    next()
                });
                assert_eq!(
                    resumed, expected,
                    "restored split {split}, terminate {stop}"
                );
                if !stop {
                    restored = archived.expand(&restored.compress().unwrap()).unwrap();
                }
                assert_eq!(actual, expected, "split {split}, terminate {stop}");
            }
            restored.finish(|_, _, _, _| panic!("unexpected close"));
            n.close(|_, _, _, _| panic!("unexpected close")).unwrap();
            r.close(|_, _, _, _| panic!("unexpected close")).unwrap();
            let ids = if split == 63 {
                [(7, 64), (8, 64)]
            } else {
                [(8, 64), (7, 64)]
            };
            assert_eq!(actual, ids[..if stop { 1 } else { 2 }]);
        }
    }
}

#[test]
fn utf8_mid_codepoint_splits() {
    let patterns = [
        pat(1, "é+".as_bytes(), Flag::UTF8),
        pat(2, "a.𐍈".as_bytes(), Flag::UTF8),
        pat(3, br"\w+", Flag::UTF8),
    ];
    let data = "éé aé𐍈 𐍈é z0".as_bytes();
    blocks(&patterns, &[data]);
    split_streams(&patterns, data);
}

#[test]
fn fixed_width_literal_sets() {
    let words = [
        "ant", "cat", "dog", "eel", "fox", "gnu", "hen", "ibis", "jay", "kite", "lark", "owl",
        "yak",
    ];
    let data = b"catant cat# ibisyak ant ant kite\0owldogowl gnu fox eel hen jay lark";
    for count in [1, 8, words.len()] {
        let patterns: Vec<_> = words[..count]
            .iter()
            .enumerate()
            .map(|(i, w)| pat(i as u32, w.as_bytes(), Flag::SOM_LEFTMOST))
            .collect();
        blocks(&patterns, &[data, &data[1..], b"", b"eeling"]);
    }
}

#[test]
fn reports_end_of_data_only_when_closed() {
    let patterns = vec![pat(7, br"end\z", Flag::empty())];
    let native_db = StreamingDatabase::new(patterns.clone()).unwrap();
    let rust_db = rust::StreamingDatabase::new(patterns).unwrap();
    let native = native_db.create_scanner().unwrap();
    let port = rust_db.create_scanner().unwrap();
    let mut n = native.open_stream().unwrap();
    let mut r = port.open_stream().unwrap();
    let mut expected = Vec::new();
    let mut actual = Vec::new();
    for chunk in [b"end".as_slice(), b"", b"e", b"n", b"d"] {
        n.scan(chunk, collect(&mut expected)).unwrap();
        r.scan(chunk, collect(&mut actual)).unwrap();
        assert_eq!(actual, expected);
        assert!(actual.is_empty());
    }
    n.close(collect(&mut expected)).unwrap();
    r.close(collect(&mut actual)).unwrap();
    assert_eq!(expected, [(7, 0, 6, 0)]);
    assert_eq!(actual, expected);
}

#[test]
fn utf8_boundaries_and_ascii_posix_case_folding() {
    let patterns = [
        pat(1, br"\B", Flag::UTF8),
        pat(2, br"[[:alpha:]]", Flag::UTF8 | Flag::CASELESS),
        pat(3, br"(?i:[[:upper:]])", Flag::UTF8),
        pat(4, br"[\w]", Flag::UTF8 | Flag::CASELESS),
        pat(5, br"\w", Flag::UTF8 | Flag::UCP),
    ];
    let data = "Aé🌿BKſX".as_bytes();
    blocks(&patterns, &[data]);
    split_streams(&patterns, data);
}

#[test]
fn shared_ids_merge_som_and_use_the_first_quiet_policy() {
    let patterns = [
        pat(1, b"b", Flag::SOM_LEFTMOST),
        pat(1, b"a+b", Flag::SOM_LEFTMOST),
        pat(1, b"ab", Flag::empty()),
        pat(2, b"a", Flag::QUIET),
        pat(2, b"b", Flag::empty()),
    ];
    blocks(&patterns, &[b"xaaab", b"b", b"aba"]);
}

#[test]
fn block_reports_match_native_with_quiet_and_singlematch() {
    let combination = |s: &str, id| pat(id, s.as_bytes(), Flag::COMBINATION);
    for flags in [
        Flag::default(),
        Flag::QUIET,
        Flag::SINGLEMATCH,
        Flag::QUIET | Flag::SINGLEMATCH,
    ] {
        let patterns = vec![
            Pattern::new(b"a".to_vec(), flags, Some(1)),
            Pattern::new(b"b".to_vec(), Flag::QUIET, Some(2)),
            Pattern::new(b"ab".to_vec(), Flag::default(), Some(3)),
            combination("1 & !2", 4),
            combination("!(!1 | 2)", 5),
            combination("!3 | (1 & 2)", 6),
            combination("1 | 2 & 3", 7),
        ];
        let native = BlockDatabase::new(patterns.clone()).unwrap();
        let port = rust::BlockDatabase::new(patterns).unwrap();
        let mut native = native.create_scanner().unwrap();
        let mut port = port.create_scanner().unwrap();
        for data in [b"aaaba".as_slice(), b"baba", b"abbab", b"xxxx"] {
            let mut expected = Vec::new();
            let mut actual = Vec::new();
            native
                .scan(data, |id, _, end, _| {
                    expected.push((id, end));
                    Scan::Continue
                })
                .unwrap();
            port.scan(data, |id, _, end, _| {
                actual.push((id, end));
                Scan::Continue
            })
            .unwrap();
            expected.sort_unstable();
            actual.sort_unstable();
            assert_eq!(actual, expected, "{flags:?} on {data:?}");
        }
    }
}

#[test]
fn streaming_final_lf_runs_the_terminal_multiline_accept_again() {
    let patterns = [
        pat(1, b"abc$", Flag::MULTILINE),
        pat(2, b"abc$", Flag::MULTILINE | Flag::SINGLEMATCH),
        pat(3, b"abc$", Flag::MULTILINE | Flag::QUIET),
        pat(4, br"abc\Z", Flag::empty()),
        pat(5, b"(?m:abc$)", Flag::empty()),
    ];
    let inputs: &[&[u8]] = &[b"abc\n", b"abc\nabc\n", b"abc\nabc", b"abc\nx\n"];
    blocks(&patterns, inputs);
    for &input in inputs {
        split_streams(&patterns, input);
    }
}

#[test]
fn terminal_lf_merge_accounts_for_middle_literals() {
    let m = Flag::MULTILINE;
    // A two-byte middle run cannot form a second cut. The stronger
    // first literal still owns a cyclic suffix even with DOTALL.
    // A longer last run can instead own the bounded suffix. When
    // the middle run ties the last, an unrestricted dot-star permits
    // a second cut that would be unavailable after a class loop.
    for (expr, flags, text) in [
        (
            "prologue[a-z]*ik.*builtin[a-z]{2}$",
            m | Flag::DOTALL,
            "prologuemiknbuiltinqx\n",
        ),
        ("x.+beta[a-z]*00988[a-z]{2}$", m, "xmbetan00988qx\n"),
        (
            "prefix.*xw.*abcd[a-zA-Z]{0,5}$",
            m | Flag::DOTALL | Flag::CASELESS | Flag::UTF8,
            "prefixqxwabcdw\n",
        ),
        (
            "x[a-z]*beta.*abcd[a-z]{2}$",
            m | Flag::DOTALL,
            "xmbetanabcdqx\n",
        ),
    ] {
        let patterns = [
            pat(1, expr.as_bytes(), flags),
            pat(2, br"other[a-z]*$", m),
            pat(3, br"peer[a-z]{1,4}$", m),
        ];
        for input in [text, "otherab\n", "peerab\n"] {
            split_streams(&patterns, input.as_bytes());
        }
    }
}

#[test]
fn terminal_lf_tracks_the_last_reachable_cut_in_a_chain() {
    let m = Flag::MULTILINE;
    for (expr, flags, text) in [
        // The last run owns the bounded suffix.
        (
            "login[a-z]*a.*fixed.+preferred[a-z]{2}$",
            m | Flag::DOTALL,
            "loginaXfixedYpreferredqw\n",
        ),
        // A period-one run fails the primary literal quality test.
        (
            "abc.*000000[a-z]+value.*ok[a-z]{2}$",
            m,
            "abc000000wvalueokxy\n",
        ),
        // The unrestricted .+ permits an early split, despite
        // having no edge that skips the mandatory byte.
        (
            "verylongstart[a-z]*anything.+first[a-z]*second.+third[a-z]*last[a-z]{2}$",
            m | Flag::DOTALL,
            "verylongstartanything-firstsecond-thirdlastab\n",
        ),
        // The final .* can expose another literal after the winner.
        (
            "region.*ab.+longword.*item[a-z]{2}$",
            m | Flag::DOTALL,
            "regionab-longworditemaa\n",
        ),
    ] {
        let patterns = [
            pat(1, expr.as_bytes(), flags),
            pat(2, br"other[a-z]*$", m),
            pat(3, br"peer[a-z]{1,4}$", m),
        ];
        for input in [text, "otherab\n", "peerab\n"] {
            split_streams(&patterns, input.as_bytes());
        }
    }
}

#[test]
fn terminal_lf_charges_both_branches_of_an_interior_trigger() {
    let m = Flag::MULTILINE;
    let flags = m | Flag::CASELESS;
    // The two branches behind 'committed' jointly exceed the
    // small cyclic suffix vertex budget.
    let patterns = [
        pat(
            1,
            br"answer.+committed[^ ]*another.*critical.+load[.:!?]{2}$",
            flags,
        ),
        pat(2, br"answer.+committed.*cloud.*another[a-z]+$", flags),
        pat(3, br"other[a-z]*$", m),
        pat(4, br"peer[a-z]{1,4}$", m),
    ];
    for text in [
        "answer-committedanothercritical-load!?\n",
        "answer-committedcloudanotherx\n",
        "otherab\n",
        "peerab\n",
    ] {
        split_streams(&patterns, text.as_bytes());
    }
}

#[test]
fn terminal_lf_counts_all_accelerators_behind_each_trigger() {
    let m = Flag::MULTILINE;
    // The first three suffixes contain eight accelerable loops in
    // total. The next role cannot join their merge at that limit.
    let patterns = [
        pat(1, br"abcdefghijkl.*beta.*lime$", m),
        pat(2, br"elephant.*fox.*goat.*horn$", m),
        pat(3, br"islands.*king.*lime.*moss$", m),
        pat(4, br"other[a-z]*$", m),
        pat(5, br"peer[a-z]{1,4}$", m),
    ];
    for text in [
        "abcdefghijkl-beta-lime\n",
        "elephant-fox-goat-horn\n",
        "islands-king-lime-moss\n",
        "otherab\n",
        "peerab\n",
    ] {
        split_streams(&patterns, text.as_bytes());
    }
}

#[test]
fn terminal_lf_bounded_branch_shares_a_large_triggered_suffix() {
    let m = Flag::MULTILINE;
    // The chain exceeds the small cyclic merge limit. Its bounded
    // sibling behind the same literal cannot merge with peer alone.
    let patterns = [
        pat(1, br"another[0-9]{1,7}$", m),
        pat(2, br"another.*one.*two.*three.*four.*five.*six$", m),
        pat(3, br"peer[a-z]{1,4}$", m),
    ];
    for text in ["another3\n", "anotheronetwothreefourfivesix\n", "peerab\n"] {
        split_streams(&patterns, text.as_bytes());
    }
}

#[test]
fn direct_alternative_keeps_its_multiline_end_report() {
    let patterns = [
        pat(1, br"(?:first[0-9]{1,8}|plain)$", Flag::MULTILINE),
        pat(2, br"again[0-9]{1,8}$", Flag::MULTILINE),
    ];
    split_streams(&patterns, b"plain\n");
}

#[test]
fn terminal_multiline_reports_respect_leftfixes_and_aliases() {
    let patterns = [
        pat(1, br"^[a-z]*first$", Flag::MULTILINE),
        pat(2, br"^[a-z]*second$", Flag::MULTILINE),
    ];
    split_streams(&patterns, b"abcfirst\n");
    split_streams(&patterns, b"xyzsecond\n");

    let aliases = [
        pat(
            1,
            br"\b[^\n]*token00a\s*$",
            Flag::MULTILINE | Flag::CASELESS,
        ),
        pat(1, br"\b[^\n]*token01a\s*$", Flag::MULTILINE),
        pat(1, br"\b[^\n]*token02a\s*$", Flag::MULTILINE),
    ];
    split_streams(&aliases, b"token01a \n");

    let reduced = [
        pat(1, br"^\s+key00a\s*\b$", Flag::MULTILINE),
        pat(2, br"^key01a.*$", Flag::MULTILINE),
    ];
    split_streams(&reduced, b" key00a\n");
    split_streams(&reduced, b"key01ax\n");
}

#[test]
fn folded_multiline_suffixes_share_all_utf8_spellings() {
    let flags = Flag::MULTILINE | Flag::UTF8 | Flag::CASELESS;
    // An optional leading byte leaves a three-byte direct mask.
    let short = [
        pat(1, br"[!]?red(?:[a-z]+|.)$", flags),
        pat(2, br"second[a-z]*$", Flag::MULTILINE),
        pat(3, br"third[a-z]{2,8}$", Flag::MULTILINE),
    ];
    split_streams(&short, b"reda\n");
    for tail in ["[a-z]*$", "(?:[a-z]+|.)$", "(?:.|[a-z]+)$", "[a-z]{2,8}$"] {
        let peer = if tail.contains('{') {
            "peer[0-9]{2,8}$"
        } else {
            "peer[0-9]*$"
        };
        let rules = [
            pat(1, format!("rune{tail}").as_bytes(), flags),
            pat(2, peer.as_bytes(), flags),
        ];
        for text in ["runeab\n", "runeKſ\n", "peer01\n"] {
            split_streams(&rules, text.as_bytes());
        }
    }
}

#[test]
fn terminal_lf_merges_respect_split_ownership_and_group_limits() {
    let m = Flag::MULTILINE;
    // With a short class prefix the longer right literal can start
    // an independent suffix. Both cycles share one report before LF.
    let trailing = [
        pat(1, br"[a-c]*foo[^ ]*verylong[^ ]*$", m),
        pat(2, br"other[a-z]*$", m),
    ];
    split_streams(&trailing, b"bfooqxverylongqx\n");
    split_streams(&trailing, b"otherab\n");

    // A large later role cannot prevent the first two acyclic suffixes
    // from sharing the terminal report.
    let later = [
        pat(1, br"first[a-z]{2,8}$", m),
        pat(2, br"second[a-z]{2,8}$", m),
        pat(3, br"third[a-z]{130}$", m),
    ];
    split_streams(&later, b"secondab\n");

    // Narrow cycles cannot use LimEx accelerators.
    let mut cyclic = vec![pat(1, br"first[a-z]*$", m), pat(2, br"second[0-9]*$", m)];
    cyclic.extend((3..11).map(|i| pat(i, format!("other{i}[a-z]*z").as_bytes(), m)));
    split_streams(&cyclic, b"second99\n");

    // A loop beside a short literal arm is not a folded UTF-8
    // scalar, even when its exit skips the same number of positions.
    let branches = [
        pat(1, br"(?:![: -]|#+)k07(?m:\b$)", Flag::UTF8),
        pat(2, br"(?:![: -]|#+)k50(?:_ab)?--(?m:$)", Flag::UTF8),
        pat(3, br"peer[0-9]{2,8}$", m),
    ];
    split_streams(&branches, b"! k07\n");
    split_streams(&branches, b"! k50--\n");

    // A stronger earlier head can split off the last literal. Its
    // direct report does not own a suffix to merge with the first rule.
    let split = [
        pat(1, br"(?i:tag004)[a-z]{2,8}$", m | Flag::UTF8),
        pat(
            2,
            br"(?i:TESTHEAD).*tag006$",
            m | Flag::CASELESS | Flag::DOTALL,
        ),
    ];
    split_streams(&split, b"tag004ab\n");
}

#[test]
fn terminal_utf8_dot_gap_owns_the_correct_suffix() {
    let m = Flag::MULTILINE;
    let utf = m | Flag::UTF8;
    let cyclic = [pat(1, br"anchor.*k001$", utf), pat(2, br"other[a-z]*$", m)];
    split_streams(&cyclic, "anchor🐾k001\n".as_bytes());
    split_streams(&cyclic, b"otherabc\n");
    let floating = [
        pat(1, br"(?i:first).*k001$", utf | Flag::DOTALL),
        pat(2, br"other[a-z]{2,8}$", m),
    ];
    split_streams(&floating, "firſt\n🐾k001\n".as_bytes());
    split_streams(&floating, b"otherabc\n");
    let competing = [
        pat(1, br"(?i:first)[a-z]*tag01$", utf),
        pat(2, br"peer[0-9]{2,8}$", m),
        pat(3, br"other[a-z]*$", m),
    ];
    split_streams(&competing, b"otherabc\n");
}

#[test]
fn multiline_competing_literal_cuts() {
    let flags = Flag::MULTILINE | Flag::UTF8;
    for (expr, input) in [
        (r"(?i:first).*k01$", "firſtxk01\n"),
        (r"(?i:first).*k123$", "firſtxk123\n"),
        (r"(?i:first).*(?i:k01)[a-z]{2,8}$", "firſtxK01ab\n"),
        (r"(?i:first).*(?:k01|z0990)[a-z]{2,8}$", "firstxz0990ab\n"),
    ] {
        let patterns = [
            pat(1, expr.as_bytes(), flags),
            pat(2, br"peer[0-9]{2,8}$", Flag::MULTILINE),
            pat(3, br"other[a-z]*$", Flag::MULTILINE),
        ];
        for text in [input, "peer123\n", "otherxyz\n"] {
            split_streams(&patterns, text.as_bytes());
        }
        let mut data = vec![b'-'; 65_533];
        data.extend_from_slice(input.as_bytes());
        split_streams_at(&patterns, &data, 65_533..=data.len());
    }
}

#[test]
fn multiline_interior_pivots_keep_separate_close_reports() {
    let m = Flag::MULTILINE;
    for (expr, input) in [
        (
            r"[0-9]+usernames[a-z]*prefix[a-z]{1,4}$",
            "42usernamesqprefixa\n",
        ),
        (r"token123(?:ab|bc)*tag[a-z]{1,4}$", "token123abtagabc\n"),
        (r"(?:foo)?AB.{1,4}x[^ ]$", "ABaxZ\n"),
    ] {
        let patterns = [pat(1, expr.as_bytes(), m), pat(2, br"peer[a-z]{1,4}$", m)];
        for text in [input, "peera\n"] {
            split_streams(&patterns, text.as_bytes());
        }
    }
    let patterns = [
        pat(1, br"(?:prefix)?Id.+xy[!?~_.]$", m | Flag::UTF8),
        pat(2, br"other[a-z]*$", m),
    ];
    for text in ["prefixIdaxy!\n", "Idaxy!\n", "otherabc\n"] {
        split_streams(&patterns, text.as_bytes());
    }
}

#[test]
fn multiline_wide_terminal_class_leaves_the_loop_in_the_suffix() {
    let m = Flag::MULTILINE;
    for (expr, input) in [
        (
            r"[0-9]+usernames[a-z]*prefix[a-z]{1,4}$",
            "42usernamesqprefixa\n",
        ),
        (r"ordername[a-z]+status[a-z]{1,3}$", "ordernamexstatusz\n"),
        (r"longtrigger.*second[a-z]$", "longtriggerqseconda\n"),
    ] {
        let patterns = [pat(1, expr.as_bytes(), m), pat(2, br"other[a-z]*$", m)];
        for text in [input, "otherabc\n"] {
            split_streams(&patterns, text.as_bytes());
        }
    }
    // An all-byte, nullable gap permits a second pivot instead.
    let independent = [
        pat(1, br".*usernames.*prefix[a-z]{1,4}$", m | Flag::DOTALL),
        pat(2, br"peer[a-z]{1,4}$", m),
    ];
    for text in ["usernamesqprefixa\n", "peera\n"] {
        split_streams(&independent, text.as_bytes());
    }
}

#[test]
fn multiline_shared_roles_merge_before_acyclic_suffixes() {
    let m = Flag::MULTILINE;
    let patterns = [
        pat(1, br"peer[a-z]{1,4}$", m),
        pat(2, br"critical[a-z]{1,4}$", m | Flag::CASELESS),
        pat(3, br"other[a-z]*$", m),
        pat(
            4,
            br"critical.*another[^ ]*bank[a-z]*star$",
            m | Flag::CASELESS,
        ),
    ];
    for text in [
        "peerabc\n",
        "Criticalaz\n",
        "otherxyz\n",
        "CRITICAL-another:bankabcstar\n",
    ] {
        split_streams(&patterns, text.as_bytes());
    }
}

#[test]
fn multiline_short_nullable_unicode_class_has_a_direct_role() {
    let m = Flag::MULTILINE;
    let patterns = [
        pat(1, br"mgr.*$", m | Flag::UTF8),
        pat(2, br"other[a-z]*$", m),
        pat(3, br"peer[a-z]{1,4}$", m),
    ];
    for text in [
        "mgr\n",
        "mgr🐾\n",
        "otherxyz\n",
        "peerabc\n",
        "mgr\nmgrabc\n",
    ] {
        split_streams(&patterns, text.as_bytes());
    }
}

#[test]
fn multiline_successive_scalar_loops_share_the_vertex_budget() {
    let m = Flag::MULTILINE;
    let patterns = [
        pat(1, br"prefix.+z.*xyz[a-z]{2}$", m | Flag::UTF8),
        pat(2, br"other[a-z]*$", m),
        pat(3, br"peer[a-z]{1,4}$", m),
    ];
    for text in ["prefix🐾zéxyzab\n", "otherabc\n", "peerabc\n"] {
        split_streams(&patterns, text.as_bytes());
    }
}

#[test]
fn multiline_folded_siblings_share_a_suffix_budget() {
    let m = Flag::MULTILINE;
    let folded = m | Flag::CASELESS | Flag::UTF8;
    // Combining the returning arm and the bounded Unicode class at
    // the shared literal takes the graph over the small-merge limit.
    // The two unrelated roles then have no independent partner.
    let patterns = [
        pat(1, br"ace[^ ]*$", folded),
        pat(2, br"ace[0-9A-Z]{0,5}$", folded),
        pat(3, br"other[a-z]*$", m),
        pat(4, br"peer[a-z]{1,4}$", m),
    ];
    for text in ["ace\n", "ACEk5\n", "Aceſ42\n", "otherxy\n", "peera\n"] {
        split_streams(&patterns, text.as_bytes());
    }
}

#[test]
fn multiline_folded_component_has_an_independent_short_tail() {
    let m = Flag::MULTILINE;
    // The two spellings of K sit between the three-byte head and
    // the tail that includes the final LF.
    let patterns = [
        pat(
            1,
            br"bank[acdf]{1,2}$",
            m | Flag::CASELESS | Flag::UTF8 | Flag::DOTALL,
        ),
        pat(2, br"other[a-z]*$", m),
        pat(3, br"peer[a-z]{1,4}$", m),
    ];
    for text in ["banka\n", "banKdf\n", "otherxy\n", "peera\n"] {
        split_streams(&patterns, text.as_bytes());
    }
}

#[test]
fn multiline_short_pivot_follows_a_folded_head() {
    let m = Flag::MULTILINE;
    let folded = m | Flag::CASELESS | Flag::UTF8 | Flag::DOTALL;
    let patterns = [
        pat(1, br"connection.*ab[0-9]+$", folded),
        pat(2, br"connection.*ab[a-z]{1,4}$", folded),
        pat(3, br"other[a-z]*$", m),
    ];
    for text in ["connection-ab1\n", "connection-abz\n", "otherab\n"] {
        split_streams(&patterns, text.as_bytes());
    }
}

#[test]
fn multiline_scalar_delimiters_keep_their_excluded_byte() {
    let m = Flag::MULTILINE;
    let patterns = [
        pat(
            1,
            br"major[^,]*prefix[^;]+suffix[a-z]{1,4}$",
            m | Flag::UTF8,
        ),
        pat(2, br"other[a-z]*$", m),
        pat(3, br"peer[a-z]{1,4}$", m),
    ];
    for text in [
        "majorxprefixxsuffixxy\n",
        "majoréprefix,🐾suffixa\n",
        "major,prefixxsuffixxy\n",
        "majorprefix;suffixxy\n",
        "otherxy\n",
        "peera\n",
    ] {
        split_streams(&patterns, text.as_bytes());
    }
}

#[test]
fn multiline_narrow_loop_after_a_stronger_pivot() {
    let m = Flag::MULTILINE;
    // The middle literal owns a returning suffix. Treating the
    // shorter final literal as its own cut would incorrectly merge
    // the two bounded tails and drop both close reports.
    let patterns = [
        pat(1, br"id.*transaction[x-z]+end[0-9]{0,5}$", m),
        pat(2, br"peer[0-9]{1,4}$", m),
    ];
    for text in ["id-transactionxend345\n", "peer99\n"] {
        split_streams(&patterns, text.as_bytes());
    }
}

#[test]
fn multiline_long_terminal_literal_handles_the_final_lf_directly() {
    let m = Flag::MULTILINE;
    for (rule, text) in [
        (
            r"inscription[a-z]+bounce.*position.+connect$",
            "inscriptionabounce-position-connect\n",
        ),
        (
            r"inscription[a-z]+bounce.*position.+connect[?!]$",
            "inscriptionabounce-position-connect?\n",
        ),
    ] {
        let patterns = [pat(1, rule.as_bytes(), m), pat(2, br"peer[0-9]{1,4}$", m)];
        for input in [text, "peer99\n"] {
            split_streams(&patterns, input.as_bytes());
        }
    }
}

#[test]
fn multiline_end_literal_must_be_long_enough_without_lf() {
    let m = Flag::MULTILINE;
    let patterns = [
        pat(1, br"field.*z.+00988$", m | Flag::UTF8 | Flag::DOTALL),
        pat(2, br"other[a-z]*$", m),
        pat(3, br"peer[a-z]{1,4}$", m),
    ];
    for text in ["field-z!00988\n", "otherab\n", "peerab\n"] {
        split_streams(&patterns, text.as_bytes());
    }
}

#[test]
fn multiline_narrow_loops_leave_accelerator_slots_available() {
    let m = Flag::MULTILINE;
    let d = m | Flag::DOTALL;
    let patterns = [
        pat(1, br"peer[0-9]{1,4}$", m),
        pat(2, br"red[a-z]+tag.*go[a-z]+$", d | Flag::CASELESS),
        pat(3, br"red[a-z]+tag.*go.*$", d | Flag::CASELESS),
        pat(4, br"red[a-z]+tag.*go[^ ]*$", d),
    ];
    for text in ["peer99\n", "redxtag-gox\n", "redxtag-goz\n"] {
        split_streams(&patterns, text.as_bytes());
    }
}

#[test]
fn multiline_folded_gap_keeps_its_returning_suffix() {
    let m = Flag::MULTILINE;
    let folded = m | Flag::UTF8 | Flag::CASELESS;
    // Long s and the Kelvin sign both return to the same class
    // heads. The following literal is reached only after a complete
    // spelling, even if the write cuts through a multibyte sequence.
    let loops = [
        pat(1, br"alpha[a-z]+abc[a-z]+golf[a-z]+$", folded),
        pat(2, br"other[a-z]*$", m),
    ];
    for input in ["alphaſabcKgolfx\n", "alphaXabcxgolfZ\n", "otherx\n"] {
        split_streams(&loops, input.as_bytes());
    }
    let optional = [
        pat(
            1,
            br"alpha[A-Z]*abc[a-z]+golf[a-z]*$",
            folded | Flag::DOTALL,
        ),
        pat(2, br"other[a-z]*$", m),
    ];
    split_streams(&optional, b"alphaabcxgolf\n");
    split_streams(&optional, b"otherx\n");
}

#[test]
fn multiline_mixed_scalar_gap_keeps_acyclic_peers_together() {
    let m = Flag::MULTILINE;
    let folded = m | Flag::CASELESS;
    // A free split across the scalar dot can give the first rule
    // a different owner of "builtin". The other two acyclic tails
    // must still merge with one another.
    let rules = [
        pat(
            1,
            br"field[a-z]*xo.*builtin[a-z]+$",
            folded | Flag::UTF8 | Flag::DOTALL,
        ),
        pat(2, br"test.*543243.*builtin[a-z]{1,4}$", folded),
        pat(3, br"peer[a-z]{1,4}$", m),
    ];
    for input in ["testm543243nbuiltinb\n", "peerab\n"] {
        split_streams(&rules, input.as_bytes());
    }
}

#[test]
fn multiline_terminal_class_must_reach_six_bytes_without_lf() {
    let m = Flag::MULTILINE;
    // A mandatory final byte extends "field" to six bytes. If it
    // can be skipped, the EOD branch has only five literal bytes.
    for (rule, input) in [
        (r"foreground[a-z]+field[3-6]$", "foregroundxfield5\n"),
        (r"foreground[a-z]+field[3-6]?$", "foregroundxfield\n"),
        (r"foreground[a-z]+natural[!?]?$", "foregroundxnatural\n"),
        (r"foreground[a-z]+natural[!?]?$", "foregroundxnatural!\n"),
    ] {
        let patterns = [pat(1, rule.as_bytes(), m), pat(2, br"peer[0-9]{1,4}$", m)];
        split_streams(&patterns, input.as_bytes());
        split_streams(&patterns, b"peer4\n");
    }
}

#[test]
fn multiline_terminal_class_counts_bytes_before_case_folding() {
    let m = Flag::MULTILINE | Flag::CASELESS;
    // The initial literal queue admits up to eleven bytes. Five
    // caseless letters fit. Six need twelve, so the suffix remains.
    for suffix in ["[abcde]?$", "[abcdef]?$"] {
        let single = [pat(
            1,
            format!("foreground[a-z]+natural{suffix}").as_bytes(),
            m,
        )];
        for text in ["foregroundxnatural\n", "foregroundxnaturala\n"] {
            split_streams(&single, text.as_bytes());
        }
        // An infix can be selected before any clean cuts around
        // the scalar dot and the returning case-folded class.
        let mixed = [pat(
            1,
            format!("foreground[^,]*roll.*zone[a-z]+natural{suffix}").as_bytes(),
            m | Flag::UTF8,
        )];
        for text in [
            "foreground-roll-zoneſnatural\n",
            "foreground-roll-zoneſnaturala\n",
        ] {
            split_streams(&mixed, text.as_bytes());
        }
    }
}

#[test]
fn multiline_terminal_literal_beyond_a_narrow_loop() {
    let m = Flag::MULTILINE;
    // The gap may extend the earlier literal into several spellings.
    // The minimum terminal width is still measured from the EOD path.
    for (pattern, text) in [
        (r"foreground[0-9]+natural$", "foreground12natural\n"),
        (r"foreground[01]*natural[!?]?$", "foregroundnatural\n"),
        (r"foreground[0-9]+natural[!?]?$", "foreground3natural!\n"),
        (r"foreground[01]+field[0-9]$", "foreground01field7\n"),
        (r"foreground[01]+field[0-9]?$", "foreground01field7\n"),
    ] {
        split_streams(&[pat(1, pattern.as_bytes(), m)], text.as_bytes());
    }
}

#[test]
fn multiline_narrow_gap_keeps_unrelated_suffixes_separate() {
    let m = Flag::MULTILINE;
    // Even with an acyclic peer, a six-letter folded class exceeds
    // the initial raw literal budget. Its close report must remain.
    for suffix in ["[abcde]$", "[abcdef]$"] {
        let rule = format!("foreground[.?*]+counter[a-z]+natural{suffix}");
        let bank = [
            pat(1, rule.as_bytes(), m | Flag::CASELESS),
            pat(2, br"peer[0-9]{1,4}$", m),
        ];
        split_streams(&bank, b"foreground*counterznaturala\n");
        split_streams(&bank, b"peer123\n");
    }
}

#[test]
fn multiline_independent_head_before_a_later_narrow_loop() {
    let m = Flag::MULTILINE;
    // The optional terminal byte can be skipped at EOD. The wide
    // gap keeps the first cut separate from the narrow digit loop.
    for tail in ["[ab]?", "[ab]"] {
        let rule = format!("foreground[a-z]+roll.+zone[0-9]+field{tail}$");
        let bank = [
            pat(1, rule.as_bytes(), m),
            pat(2, br"peer[0-9]{1,4}$", m),
            pat(3, br"other[a-z]+$", m),
        ];
        split_streams(&bank, b"foregroundmrollXzone3fielda\n");
        split_streams(&bank, b"peer1\n");
        split_streams(&bank, b"otherz\n");
    }
}

#[test]
fn multiline_shared_interior_head_preserves_peer_callbacks() {
    let m = Flag::MULTILINE;
    let ci = m | Flag::CASELESS;
    // An interior occurrence of the head can own a different
    // suffix. Treating the chain as independent changes the peer's
    // close event even though it has no common starting byte.
    let bank = [
        pat(
            1,
            br"foreground[a-zA-Z0-9]*part[ab]+amber[^#]*stool[1234]+amber[abcde]?$",
            ci,
        ),
        pat(2, br"peer[0-9]{1,4}$", m),
        pat(3, br"other[a-z]+$", m),
        pat(4, br"potential[a-z]*foreground[0-9]{1,3}$", ci),
        pat(5, br"lease[a-z]*foreground[0-9]+$", ci),
    ];
    split_streams(&bank, b"otherxyz\n");
    split_streams(&bank, b"leaseforeground3\n");
}

#[test]
fn multiline_cyclic_branches() {
    let m = Flag::MULTILINE;
    let patterns = [
        pat(1, br"order(?:abc|xy)*$", m),
        pat(2, br"key(?:aa|bb)*$", m),
        pat(3, br"other[a-z]*$", m),
        pat(4, br"user(?:a|ab)+$", m),
    ];
    for text in [
        "orderxyabc\n",
        "keybbaa\n",
        "otherxyz\n",
        "key\norderxy\n",
        "useraab\n",
    ] {
        split_streams(&patterns, text.as_bytes());
    }
}

#[test]
fn multiline_large_fold_set_keeps_independent_reports() {
    let m = Flag::MULTILINE;
    let patterns = [
        pat(1, br"other[a-z]*$", m),
        pat(
            2,
            br"(?i:tkskkttk).*312[a-z]{0,7}$",
            m | Flag::UTF8 | Flag::DOTALL | Flag::CASELESS,
        ),
        pat(3, br"peer[0-9]{2,8}$", m),
    ];
    for text in ["tkskkttkX312abc\n", "otherxyz\n", "peer123\n"] {
        split_streams(&patterns, text.as_bytes());
    }
}

#[test]
fn multiline_prefix_paths_and_direct_masks() {
    let m = Flag::MULTILINE;
    let folded = m | Flag::UTF8 | Flag::CASELESS;
    for (expr, flags, input) in [
        (r"\ba{0,4}t004$", m, "aat004\n"),
        (r"[!?][a-z]{0,4}k053$", folded, "!Kſk053\n"),
        (r"\b[!?]*node01$", m, "a!node01\n"),
        (r"^x{1,2}(?:log00|start0)\b$", m | Flag::UTF8, "xlog00\n"),
        (r"(?:\A|[!?])[!?]*pool00$", folded, "!!pool00\n"),
    ] {
        let patterns = [
            pat(1, expr.as_bytes(), flags),
            pat(2, br"peer[0-9]{2,8}$", m),
            pat(3, br"other[a-z]*$", m),
        ];
        for text in [input, "peer123\n", "otherxyz\n"] {
            split_streams(&patterns, text.as_bytes());
        }
    }
}

#[test]
fn equivalent_multiline_heads_share_the_same_cut() {
    let m = Flag::MULTILINE;
    let patterns = [
        pat(1, br"first[0-9]{1,8}$", m),
        pat(2, br"(?:k023|z023)[0-9]{1,8}$", m),
        pat(3, br"padding[0-9]{130}$", m),
    ];
    for text in [b"k0231\n", b"z0235\n"] {
        split_streams(&patterns, text);
    }
    let mut data = b"unrelated record\n".repeat(4096);
    data.extend_from_slice(b"first123\nz0235\n");
    let end = data.len();
    split_streams_at(
        &patterns,
        &data,
        [0, 1, 4095, 4096, 65535, 65536, end - 4, end - 1, end],
    );
}

#[test]
fn terminal_trigger_windows_and_reduced_alternations() {
    let data =
        b"aaabaabb aaaab foo1234bar fooafoobar 12x345y ab123456789 cd123456789 ef123456789\n"
            .repeat(5);
    for expr in [
        br"foo.{1,5}bar".as_slice(),
        br"^.{1,10}flibble",
        br"^foo.*bar",
        br"^foobar[^z]{20,}",
        br"foo|foo.*bar$",
        br"foo.*bar$",
        br"foo.*bar\z",
        br"foo.*bar(?m:$)",
        br".{2,3}bar$",
        br"^a{1,3}b$",
        br"a[ab]*aaa",
        br"[0-9]+[xy]",
        br"[a-z].*foo",
        br"ab123456789|cd123456789|ef123456789",
    ] {
        for flags in [Flag::empty(), Flag::SOM_LEFTMOST] {
            let mut lines = b"foobar".to_vec();
            lines.extend_from_slice(&data);
            lines.extend_from_slice(b"foo-bar\nfoo-bar\n");
            let mut anchored = b" flibble".to_vec();
            anchored.extend_from_slice(&lines);
            blocks(
                &[pat(22, expr, flags)],
                &[
                    &data,
                    &[b'a'; 128],
                    &lines,
                    &lines[..lines.len() - 1],
                    &anchored,
                ],
            );
        }
        split_streams(&[pat(22, expr, Flag::empty())], &data[..90]);
    }
}

#[test]
fn small_masks_cover_cross_vector_hits_and_shared_suffixes() {
    let payload=b"abc1def abc2def abc?def ABC3DEF cAt bat Vat sat at rat mat pat fat Xat hat \nfoo xfoo xxfoo aafoo xbar foobar zbar xabar \0ab\xffcd ooobarAaooJbarX\n".repeat(4);
    let mut inputs: Vec<_> = (0..=32).map(|shift| &payload[shift..]).collect();
    inputs.extend((0..=32).map(|end| &payload[..end]));
    for expr in [
        br"abc[123]def".as_slice(),
        br"bat|cat|mat|rat|fat|sat|pat|hat|vat",
        br"ab[\x00\xff]cd",
        br"foo|oo|xfoo|xxfoo|aafoo|bar|xbar|foobar",
        br"xfoo|aafoo|rfoo|xbar|zbar|xabar",
        br"foo|xoo|xar",
        br"^.{1,10}foo",
        br"^[^\n]{0,3}abc",
    ] {
        for flags in [
            Flag::empty(),
            Flag::SOM_LEFTMOST,
            Flag::CASELESS | Flag::SOM_LEFTMOST,
            Flag::SINGLEMATCH,
        ] {
            blocks(&[pat(1, expr, flags)], &inputs);
        }
    }
    for id in [1, 2] {
        blocks(
            &[
                pat(1, br"aoo[A-K]", Flag::empty()),
                pat(id, br"bar[L-Z]", Flag::empty()),
            ],
            &inputs,
        );
    }
}

#[test]
fn anchored_repeat_intersections_and_som_banks() {
    let fixtures: &[&[u8]] = &[
        b"",
        b"a",
        b"testabcpattern",
        b"\ntestabcpattern",
        b"testabcpattern\n",
        b"testabcpattern\n\n",
        b"testxyzpattern...testabcpattern",
        b"aabca",
        b"abccc",
        b"abccc\n",
        b"aabcccc\n",
        b"badabcc",
        b"aaabaaab",
        b"foo__bar-baz___foo__bar\nfoo\nbar",
        b"foo-bar___foo-barbaz",
        b"barfoo____barbaz__bar\n",
        b"bazbarfoofooxbar___barbaz\n",
    ];
    for expr in [
        br"^.*test[a-f]{3}pattern.*$".as_slice(),
        br"(?s:^.*test[a-f]{3}pattern.*$)",
        br"^a{0,2}bc{1,3}$",
        br"^a{1,2}bc{1,3}\z",
        br"^[^d]*abc[^d]*$",
        br"foo.*(bar|baz\z)",
        br"foo.*(bar|ar)",
        br"foo.*bar.*\b",
        br"a[ab]*aa[^\n]{0,3}\B",
        br"ab[ab]*ba.{1,7}\b",
    ] {
        for flags in [Flag::empty(), Flag::SOM_LEFTMOST] {
            blocks(&[pat(1, expr, flags)], fixtures);
        }
    }
    let rules = [
        pat(1, br"foo.*bar", Flag::SOM_LEFTMOST),
        pat(2, br"bar.{0,8}foo", Flag::SOM_LEFTMOST),
        pat(3, br"baz.*bar", Flag::empty()),
        pat(4, br"foo.*(bar|baz\z)", Flag::SOM_LEFTMOST),
    ];
    blocks(&rules, fixtures);
    blocks(&rules, &[&fixtures.concat().repeat(8)]);
}

#[test]
fn multiword_automata_match_at_every_stream_split() {
    let rules = [
        pat(1, br"Q[0-9]{110}END", Flag::empty()),
        pat(2, br"foo.*bar", Flag::empty()),
    ];
    let mut data = b"foo____Q".to_vec();
    data.extend_from_slice(&[b'1'; 110]);
    data.extend_from_slice(b"END_____bar");
    assert_eq!(blocks(&rules, &[&data])[0].len(), 2);
    split_streams(&rules, &data);

    // Repeated and optional endpoints must merge with the same leftmost
    // origin in the block trigger path and the streaming automaton.
    let mut input = b"token9FOO".to_vec();
    input.extend_from_slice(&[b'9'; 100]);
    input.extend_from_slice(b"BAR\n");
    input.extend_from_slice(&[b'a'; 120]);
    input.extend_from_slice(b"token12345");
    for expr in [
        br"FOO[0-9]{100}BAR|token[0-9]?".as_slice(),
        br"a{100}.*[0-9]{3}",
        br"a{100}.*[0-9]{3}|token12[0-9]?",
    ] {
        for flags in [Flag::empty(), Flag::SOM_LEFTMOST] {
            let rules = [pat(7, expr, flags)];
            blocks(&rules, &[&input, &data, &[b'a'; 256]]);
            if flags.is_empty() {
                split_streams(&rules, &input);
            }
        }
    }
}

#[test]
fn mpv_restarts_anchored_expiration_and_floating_som() {
    let data = b"aaaaaaaabbbabca\xff\0ZZZZaaaaa\n".repeat(3);
    for flags in [Flag::empty(), Flag::SOM_LEFTMOST] {
        let rules = [
            pat(1, br"\A[a-z]{2,13}", flags),
            pat(2, br"[a-z]{3,7}", flags),
            pat(3, br"[^c]{5,}", flags),
            pat(4, br"(?s:.){2,19}", flags),
            pat(5, br"aaa", flags),
            pat(6, br"[a-z]{2,}", flags),
        ];
        blocks(&rules, &[&data, &[b'a'; 400], b"\xff"]);
        if flags.is_empty() {
            split_streams(&rules, &data);
        }
    }
}

#[test]
fn castle_overlapping_tops_and_shared_escape() {
    let data = b"aaaabcdeftabcdeftabcdeftabcbad".repeat(3);
    let mut escaped = data.clone();
    escaped.extend_from_slice(b"!abcdeftaaaab\0aabbbaaa");
    for flags in [Flag::empty(), Flag::SOM_LEFTMOST] {
        let rules = [
            pat(1, br"a[a-z]{3,7}", flags),
            pat(2, br"aa[a-z]{2,68}", flags),
            pat(3, br"abcdeft[a-z]{4,67}", flags),
            pat(4, br"abcdeft[a-z]{5,}", flags),
            pat(5, br"deft[a-z]{4,9}", flags),
            pat(6, br"b[a-z]{3,5}", flags),
        ];
        blocks(&rules, &[&data, &escaped, &[b'a'; 512]]);
        if flags.is_empty() {
            split_streams(&rules, &escaped);
        }
    }
}

#[test]
fn shared_rose_suffixes_preserve_per_report_classes() {
    // The same literal can activate several independently matching
    // suffixes. A digit from one path cannot complete another path.
    let data = b"key=aa1;key=bb2;key=ab2;key=ba1;key=aa1;alt=ab2;alt=ab1";
    let suffixes = [
        br"[ab]a[12]".as_slice(),
        br"[ab]b[23]",
        br"[ac]a[13]",
        br"[bc]b[12]",
    ];
    for som in [false, true] {
        let mut rules = Vec::new();
        for prefix in [b"key=", b"alt="] {
            for suffix in suffixes {
                let flags = if som {
                    Flag::SOM_LEFTMOST
                } else if rules.is_empty() {
                    Flag::SINGLEMATCH
                } else {
                    Flag::empty()
                };
                let expr = [prefix.as_slice(), suffix].concat();
                rules.push(pat(rules.len() as u32 + 1, &expr, flags));
            }
        }
        blocks(&rules, &[data, b"key=cb2alt=cc3", b"alt=ab1key=ab1"]);
        if !som {
            split_streams(&rules, data);
        }
    }
}

#[test]
fn shared_quiet_ids_separate_adjusted_reports_from_eod() {
    let data = b"a!ba\naba\nabab\na\n";
    for (left, right) in [
        (b"ab".as_slice(), br"a\b".as_slice()),
        (b"ab", br"a\B"),
        (br"a\z", br"a$"),
        (br"ba", br"ab|a\b"),
        (br"(a$)?", br"a$"),
        (br"ba", br"(?m:a$)"),
        (br"a", br"(a$)?"),
    ] {
        for quiet_first in [true, false] {
            let quiet = Flag::ALLOWEMPTY | Flag::QUIET;
            let visible = Flag::ALLOWEMPTY;
            let patterns = [
                pat(47, left, if quiet_first { quiet } else { visible }),
                pat(47, right, if quiet_first { visible } else { quiet }),
            ];
            let inputs: &[&[u8]] = &[data, b"a", b"ab", b"a!", b"abba\n", b"\naa\n"];
            blocks(&patterns, inputs);
            for &input in inputs {
                split_streams(&patterns, input);
            }
        }
    }
}

#[test]
fn singlematch_competing_adjusted_and_ordinary_accepts() {
    // Both accepts examine the second byte. The small-write DFA gives
    // the ordinary report priority, unlike separate stream engines.
    let flag = Flag::SINGLEMATCH;
    type Case<'a> = (&'a [u8], &'a [u8], &'a [u8], Flag);
    let cases: &[Case<'_>] = &[
        (br"ab", br"a\B", b"ab", flag),
        (br"ab|a$", br"a\B", b"ab", flag),
        (br"^ab", br"^a\B", b"ab", flag),
        (br"a.", br"a\B", b"ab", flag),
        (br"a[a-z]", br"a\B", b"aB", flag | Flag::CASELESS),
        (br"a[b-z]", br"a\B", b"ab", flag),
        (br"b", br"a\B", b"ab", flag),
        (br"foo.", br"foo\b", b"foo!", flag),
        (br"a\n", br"a$", b"a\n", flag | Flag::MULTILINE),
    ];
    for &(direct, assertion, data, flags) in cases {
        let mut patterns = [pat(53, direct, flags), pat(53, assertion, flags)];
        for _ in 0..2 {
            let mut padded = data.to_vec();
            padded.resize(100, b'%');
            blocks(
                &patterns,
                &[
                    b"",
                    data,
                    &padded[..34],
                    &padded[..35],
                    &padded[..69],
                    &padded[..70],
                    &padded,
                    b"aab",
                    b"a!ab",
                ],
            );
            split_streams(&patterns, data);
            patterns.reverse();
        }
    }
}

#[test]
fn rose_delays_wrap_and_interleave_shorter_hits() {
    let dense = b"aababa".repeat(28);
    let mut inputs: Vec<_> = (0..=68).map(|len| &dense[..len]).collect();
    inputs.extend([&dense[..], b"ba!ab\naababa", b"ab\nab!!a"]);
    for flags in [Flag::empty(), Flag::SOM_LEFTMOST, Flag::SINGLEMATCH] {
        let patterns = [
            pat(10, br"a[ab]{31}", flags),
            pat(11, br"a[ab]{8}", flags),
            pat(12, br"ab", flags),
            pat(13, br"ba[ab]", flags),
            pat(14, br"a[ab]{5}\b", flags),
        ];
        blocks(&patterns, &inputs);
    }
    let logical = [
        pat(0, br"a[ab]{31}", Flag::QUIET),
        pat(1, br"ba", Flag::QUIET),
        pat(2, br"0&1", Flag::COMBINATION),
        pat(3, br"!0&1", Flag::COMBINATION),
    ];
    blocks(&logical, &inputs);
}

#[test]
fn rose_anchored_intervals_and_exhaustible_classes() {
    let inputs: &[&[u8]] = &[
        b"",
        b"a",
        b"ab",
        b"abb",
        b"abbbb",
        b"ababababb\n",
        b"bab",
        b"a\nb",
        b"a!bbbbb",
        b"b!b",
        b"aaabaaa!aaaab",
        b"zzzzaaa",
    ];
    for flags in [Flag::empty(), Flag::SOM_LEFTMOST, Flag::SINGLEMATCH] {
        let patterns = [
            pat(0, br"^a.*b", flags),
            pat(1, br"^b[^!]*b", flags),
            pat(2, br"^a[ab]{1,5}bb$", flags),
            pat(3, br"^a[ab]{0,3}b\z", flags),
        ];
        blocks(&patterns, inputs);
    }
    let flags = Flag::QUIET | Flag::SINGLEMATCH;
    let patterns = [
        pat(0, b"a", flags),
        pat(1, b"b", flags),
        pat(2, b"0|1", Flag::COMBINATION),
        pat(3, b"!0&!1", Flag::COMBINATION),
    ];
    blocks(&patterns, inputs);
}

#[test]
fn quiet_aliases_prefer_ordinary_ends_over_word_assertions() {
    for (plain, guarded, data) in [
        (r".", r"\B", "aa"),
        (r"a", r"\b", "aΩa"),
        (r"\b.{1,2}", r".{1,2}\b", "a汉2é"),
        (r".{1,2}", r".*\b", "💾e\u{301}a"),
    ] {
        let f = Flag::UTF8 | Flag::ALLOWEMPTY;
        for (normal, adjusted) in [(f | Flag::QUIET, f), (f, f | Flag::QUIET)] {
            let patterns = [
                pat(17, plain.as_bytes(), normal),
                pat(17, guarded.as_bytes(), adjusted),
            ];
            blocks(&patterns, &[data.as_bytes()]);
            split_streams(&patterns, data.as_bytes());
        }
    }
}

#[test]
fn singlematch_aliases_with_utf8_triggers() {
    for (literal, guarded, data) in [
        ("ab", r"a\B", "ab"),
        ("a.", r"a\B", "ab"),
        ("β.", r"β\b", "βa"),
        ("β.", r"β\B", "β!"),
        (r"β\n", r"β$", "β\n"),
    ] {
        for flags in [Flag::UTF8, Flag::UTF8 | Flag::CASELESS | Flag::MULTILINE] {
            let flags = flags | Flag::SINGLEMATCH;
            let mut patterns = [
                pat(11, literal.as_bytes(), flags),
                pat(11, guarded.as_bytes(), flags),
            ];
            for _ in 0..2 {
                let padded = [34, 35, 69, 70]
                    .map(|width| format!("{}{data}", " ".repeat(width - data.len())));
                blocks(
                    &patterns,
                    &padded.iter().map(|s| s.as_bytes()).collect::<Vec<_>>(),
                );
                split_streams(&patterns, data.as_bytes());
                patterns.reverse();
            }
        }
    }
}

#[test]
fn singlematch_quiet_aliases_share_exhaustion_and_priority() {
    for (plain, adjusted, text) in [
        ("ab", r"a\B", "ab"),
        ("β.", r"β\b", "βa"),
        ("β", r"\b", "Ⅻβx!"),
        (r"\b.{1,2}", r".{1,2}\b", "a汉2é"),
    ] {
        let f = Flag::SINGLEMATCH | Flag::UTF8 | Flag::ALLOWEMPTY;
        for (plain_flags, adjusted_flags) in [(f | Flag::QUIET, f), (f, f | Flag::QUIET)] {
            let patterns = [
                pat(3, plain.as_bytes(), plain_flags),
                pat(3, adjusted.as_bytes(), adjusted_flags),
            ];
            let padded = format!("{text}{}", " ".repeat(80));
            blocks(&patterns, &[text.as_bytes(), padded.as_bytes()]);
            split_streams(&patterns, text.as_bytes());
        }
    }
}

#[test]
fn singlematch_quiet_aliases_with_som_leftmost() {
    for (extra, extra_flags) in [
        (b"zzz".as_slice(), Flag::SOM_LEFTMOST),
        (b"zzz".as_slice(), Flag::SOM_LEFTMOST | Flag::CASELESS),
        (b"a".as_slice(), Flag::SOM_LEFTMOST),
        (b"z+".as_slice(), Flag::SOM_LEFTMOST),
        (b"a[bc]".as_slice(), Flag::SOM_LEFTMOST),
    ] {
        for (plain, adjusted, text) in [
            ("ab", r"a\B", "ab"),
            ("β.", r"β\b", "βa"),
            ("β", r"\b", "Ⅻβx!"),
            (r"\b.{1,2}", r".{1,2}\b", "a汉2é"),
        ] {
            let f = Flag::SINGLEMATCH | Flag::UTF8 | Flag::ALLOWEMPTY;
            for (plain_flags, adjusted_flags) in [(f | Flag::QUIET, f), (f, f | Flag::QUIET)] {
                let patterns = [
                    pat(3, plain.as_bytes(), plain_flags),
                    pat(3, adjusted.as_bytes(), adjusted_flags),
                    pat(9, extra, extra_flags),
                ];
                let padded = format!("{text}{}", " ".repeat(80));
                blocks(&patterns, &[text.as_bytes(), padded.as_bytes()]);
                let mode = kingfisher_vectorscan::ScanMode::STREAM
                    | kingfisher_vectorscan::ScanMode::SOM_LARGE;
                let nsdb = StreamingDatabase::with_mode(patterns.to_vec(), mode).unwrap();
                let rsdb = rust::StreamingDatabase::with_mode(patterns.to_vec(), mode).unwrap();
                let nsd = nsdb.create_scanner().unwrap();
                let rsd = rsdb.create_scanner().unwrap();
                let bytes = text.as_bytes();
                for split in 0..=bytes.len() {
                    let mut expected = Vec::new();
                    let mut actual = Vec::new();
                    let mut ns = nsd.open_stream().unwrap();
                    let mut rs = rsd.open_stream().unwrap();
                    for chunk in [&bytes[..split], &bytes[split..]] {
                        ns.scan(chunk, collect(&mut expected)).unwrap();
                        rs.scan(chunk, collect(&mut actual)).unwrap();
                    }
                    ns.close(collect(&mut expected)).unwrap();
                    rs.close(collect(&mut actual)).unwrap();
                    expected.sort_unstable();
                    actual.sort_unstable();
                    assert_eq!(actual, expected, "stream split at {split}");
                }
            }
        }
    }
    // Also combine SOM_LEFTMOST aliases on one ID with SINGLEMATCH|QUIET aliases on another.
    let f = Flag::SINGLEMATCH | Flag::UTF8 | Flag::ALLOWEMPTY;
    let mixed = [
        pat(3, b"ab", f | Flag::QUIET),
        pat(3, br"a\B", f),
        pat(9, b"ab", Flag::SOM_LEFTMOST),
        pat(9, b"b", Flag::SOM_LEFTMOST),
    ];
    blocks(&mixed, &[b"ab", format!("ab{}", " ".repeat(80)).as_bytes()]);
}

#[test]
fn singlematch_boundary_and_optional_consuming_arm() {
    for flags in [Flag::empty(), Flag::UTF8] {
        for expr in [
            r"\b.*",
            r"\B.*",
            r"\b(a*)",
            r"\b(?:a|)",
            r"\b.*a?",
            r"(?:\b|a)",
            r"(?:.?\b|.)",
        ] {
            let flags = flags | Flag::ALLOWEMPTY | Flag::SINGLEMATCH;
            let patterns = [pat(21, expr.as_bytes(), flags)];
            let inputs: &[&[u8]] = &[
                b"",
                b"a",
                b"aa",
                b"a\n",
                b"x\r\n",
                "Ⅻβx!".as_bytes(),
                "💾e\u{301}a".as_bytes(),
            ];
            blocks(&patterns, inputs);
            for data in inputs {
                split_streams(&patterns, data);
            }
        }
    }
}

#[test]
fn single_class_runs_preserve_origin_across_boundaries() {
    use rust::{CompiledDatabase, ScanMode};
    let input = b"!abc___abcdefghijk!zabcdef";
    for flags in [Flag::empty(), Flag::SOM_LEFTMOST, Flag::SINGLEMATCH] {
        for expr in [&br"[a-z]{3,7}"[..], br"[a-z]{3,}", br"^[a-z]{1,4}"] {
            let patterns = [pat(73, expr, flags)];
            let expected = blocks(&patterns, &[input, b"abcdefgh", b"ab", b""]).remove(0);
            let mode = ScanMode::STREAM | ScanMode::SOM_SMALL;
            let native_db = StreamingDatabase::with_mode(patterns.to_vec(), mode).unwrap();
            let native = native_db.create_scanner().unwrap();
            let db = CompiledDatabase::compile(
                patterns.to_vec(),
                vec![],
                ScanMode::STREAM | ScanMode::SOM_SMALL,
                false,
            )
            .unwrap();
            for split in [0, 3, 12, 15, input.len()] {
                let mut scanner = db.scanner();
                let mut reference = Vec::new();
                let mut stream = native.open_stream().unwrap();
                stream
                    .scan(&input[..split], collect(&mut reference))
                    .unwrap();
                stream
                    .scan(&input[split..], collect(&mut reference))
                    .unwrap();
                stream.close(collect(&mut reference)).unwrap();
                assert_eq!(reference, expected);
                let mut got = Vec::new();
                scanner.scan(&input[..split], collect(&mut got));
                let mut scanner = db.expand(&scanner.compress().unwrap()).unwrap();
                scanner.scan(&input[split..], collect(&mut got));
                scanner.finish(collect(&mut got));
                assert_eq!(got, expected);
            }
            let mut scanner = db.scanner();
            let mut got = Vec::new();
            scanner.scan(input, |i, from, to, flags| {
                got.push((i, from, to, flags));
                Scan::Terminate
            });
            assert_eq!(got, expected[..expected.len().min(1)]);
        }
    }
}

#[test]
fn delayed_class_masks_precede_literal_repeats_after_small_writes() {
    for flags in [Flag::empty(), Flag::CASELESS] {
        let rules = [
            pat(7, br"abc{1,3}", flags),
            pat(8, br"ab[cde]{2,6}", Flag::empty()),
        ];
        let nb = BlockDatabase::new(rules.to_vec()).unwrap();
        let rb = rust::BlockDatabase::new(rules.to_vec()).unwrap();
        let restored = rust::BlockDatabase::deserialize(&rb.serialize().unwrap()).unwrap();
        let mut a = nb.create_scanner().unwrap();
        let mut b = rb.create_scanner().unwrap();
        let mut c = restored.create_scanner().unwrap();
        let mut data = b"abccc abccc abcc abccc".to_vec();
        data.resize(72, b' ');
        for width in [5, 34, 35, 36, 72] {
            let input = &data[..width];
            let mut expected = Vec::new();
            a.scan(input, collect(&mut expected)).unwrap();
            for scanner in [&mut b, &mut c] {
                let mut actual = Vec::new();
                scanner.scan(input, collect(&mut actual)).unwrap();
                assert_eq!(actual, expected);
                for stop in 1..=expected.len() {
                    let mut hits = Vec::new();
                    let result = scanner
                        .scan(input, |id, from, to, f| {
                            hits.push((id, from, to, f));
                            if hits.len() == stop {
                                Scan::Terminate
                            } else {
                                Scan::Continue
                            }
                        })
                        .unwrap();
                    assert!(matches!(result, Scan::Terminate));
                    assert_eq!(hits, &expected[..stop]);
                }
            }
        }
        let ns = StreamingDatabase::new(rules.to_vec()).unwrap();
        let rs = rust::StreamingDatabase::new(rules.to_vec()).unwrap();
        let a = ns.create_scanner().unwrap();
        let b = rs.create_scanner().unwrap();
        for width in [1, 4, 5, 7, 35, 72] {
            let mut n = a.open_stream().unwrap();
            let mut r = b.open_stream().unwrap();
            let mut expected = Vec::new();
            let mut actual = Vec::new();
            for part in data.chunks(width) {
                n.scan(part, collect(&mut expected)).unwrap();
                r.scan(part, collect(&mut actual)).unwrap();
                assert_eq!(actual, expected);
            }
            n.close(collect(&mut expected)).unwrap();
            r.close(collect(&mut actual)).unwrap();
            assert_eq!(actual, expected);
        }
    }
}

#[test]
fn identical_acyclic_suffixes_share_a_queue_and_its_top_limit() {
    let cases = [
        (2, format!("z00z01{}:", "A".repeat(29))),
        (3, format!("z01z00z02{}:", "A".repeat(29))),
        // The ninth combined TOP for roles zero and one forces a cut
        // just before a delimiter. The queue reports at that delimiter
        // before competing for another tie with the second merged pair.
        (
            8,
            format!(
                "z06{}:z00z01z00z01z00z01{}z00z01z00:z02z03{}:",
                "A".repeat(29),
                "A".repeat(18),
                "A".repeat(40)
            ),
        ),
    ];
    for (count, data) in cases {
        let patterns = (0..count)
            .map(|id| {
                pat(
                    500 - id,
                    format!("z{id:02}.{{0,28}}[A-Za-z0-9]{{29,30}}:").as_bytes(),
                    Flag::empty(),
                )
            })
            .collect::<Vec<_>>();
        let native = BlockDatabase::new(patterns.clone()).unwrap();
        let db = rust::BlockDatabase::new(patterns).unwrap();
        let copy = rust::BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
        let mut expected = Vec::new();
        native
            .create_scanner()
            .unwrap()
            .scan(data.as_bytes(), collect(&mut expected))
            .unwrap();
        assert_eq!(expected.len(), if count == 8 { 7 } else { count as usize });
        for db in [&db, &copy] {
            let mut scanner = db.create_scanner().unwrap();
            for stop in 1..=expected.len() + 1 {
                let mut actual = Vec::new();
                let status = scanner
                    .scan(data.as_bytes(), |id, from, to, flags| {
                        actual.push((id, from, to, flags));
                        if actual.len() == stop {
                            Scan::Terminate
                        } else {
                            Scan::Continue
                        }
                    })
                    .unwrap();
                assert_eq!(actual, &expected[..stop.min(expected.len())]);
                assert_eq!(matches!(status, Scan::Terminate), stop <= expected.len());
            }
        }
    }
}

#[test]
fn a_later_suffix_changes_the_owner_of_an_earlier_tie() {
    // Popping the earliest queue moves the last one to the heap root.
    // With a later acceptance, the left child wins the tie instead.
    let patterns = [
        pat(97, br"outer.{0,16}[A-Z]{24,128}!", Flag::empty()),
        pat(41, br"prior[A-Z]{24,128}!", Flag::empty()),
        pat(13, br"inner.{0,8}[A-Z]{24,128}!", Flag::empty()),
        pat(29, br"later[A-Z]{24,128}!", Flag::empty()),
    ];
    let native = BlockDatabase::new(patterns.to_vec()).unwrap();
    let db = rust::BlockDatabase::new(patterns.to_vec()).unwrap();
    let copy = rust::BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
    let mut oracle = native.create_scanner().unwrap();
    for db in [&db, &copy] {
        let mut scanner = db.create_scanner().unwrap();
        // The ninth trigger forces an intermediate catch-up.
        for prior in [1, 9] {
            for last in ["?", "!"] {
                let data = format!(
                    "{}outer..inner{}!.later{}{last}",
                    format!("prior{}!.", "A".repeat(32)).repeat(prior),
                    "A".repeat(30),
                    "A".repeat(30)
                );
                let mut expected = Vec::new();
                oracle
                    .scan(data.as_bytes(), collect(&mut expected))
                    .unwrap();
                let tie = &expected[prior..prior + 2];
                assert_eq!(tie[0].2, tie[1].2);
                assert_eq!(tie[0].0, if last == "?" { 13 } else { 97 });
                for stop in 1..=expected.len() + 1 {
                    let mut actual = Vec::new();
                    let status = scanner
                        .scan(data.as_bytes(), |i, from, to, flags| {
                            actual.push((i, from, to, flags));
                            if actual.len() == stop {
                                Scan::Terminate
                            } else {
                                Scan::Continue
                            }
                        })
                        .unwrap();
                    assert_eq!(actual, &expected[..stop.min(expected.len())]);
                    assert_eq!(matches!(status, Scan::Terminate), stop <= expected.len());
                }
            }
        }
    }
}

#[test]
fn a_literal_inside_the_run_can_exhaust_the_small_write_state_budget() {
    let patterns = vec![
        pat(41, br"z00.{0,20}[A-Za-z0-9]{21,59}!", Flag::empty()),
        pat(7, br"z01.{0,3}[A-Za-z]{21,59}!", Flag::empty()),
    ];
    let native = BlockDatabase::new(patterns.clone()).unwrap();
    let rust = rust::BlockDatabase::new(patterns).unwrap();
    let loaded = rust::BlockDatabase::deserialize(&rust.serialize().unwrap()).unwrap();
    let mut oracle = native.create_scanner().unwrap();
    let mut input = format!("z00z01{}!", "A".repeat(21)).into_bytes();
    for len in [28, 34, 35, 36, 70] {
        input.resize(len, 0);
        let mut expected = Vec::new();
        oracle.scan(&input, collect(&mut expected)).unwrap();
        assert_eq!(expected, [(7, 0, 28, 0), (41, 0, 28, 0)]);
        for db in [&rust, &loaded] {
            let mut got = Vec::new();
            db.create_scanner()
                .unwrap()
                .scan(&input, collect(&mut got))
                .unwrap();
            assert_eq!(got, expected);
        }
    }
}

#[test]
fn small_write_pruning_includes_the_edge_from_the_delimiter_to_accept() {
    let patterns = vec![
        pat(41, br"k00.{0,3}[A-Z]{25,94}!", Flag::empty()),
        pat(7, br"k01.{0,5}[A-Z]{25,94}!", Flag::empty()),
        pat(19, br"k02.{0,14}[A-Z]{25,94}!", Flag::empty()),
    ];
    let input = format!("k02k00{}!", "A".repeat(25));
    let native = BlockDatabase::new(patterns.clone()).unwrap();
    let rust = rust::BlockDatabase::new(patterns).unwrap();
    let mut expected = Vec::new();
    native
        .create_scanner()
        .unwrap()
        .scan(input.as_bytes(), collect(&mut expected))
        .unwrap();
    assert_eq!(expected, [(41, 0, 32, 0), (19, 0, 32, 0)]);
    let mut got = Vec::new();
    rust.create_scanner()
        .unwrap()
        .scan(input.as_bytes(), collect(&mut got))
        .unwrap();
    assert_eq!(got, expected);
}

#[test]
fn class_reports_across_unicode_and_branching_suffixes() {
    // The ASCII branch of the last rule ends after a single byte.
    // Its other branch must resume in the full graph on the lead byte.
    for tail in ["(?:[0-9a-z]|éx)", "(?:[0-9a-z]|é+)", "(?:[0-9a-z]|é\\b)"] {
        for flags in [Flag::UTF8, Flag::UTF8 | Flag::SINGLEMATCH] {
            let bank = [
                pat(11, br"[A-Z]", flags),
                pat(44, br"A\b", flags),
                pat(77, br"\S\B", flags),
                pat(99, tail.as_bytes(), flags),
            ];
            let direct = rust::BlockDatabase::new(bank.to_vec()).unwrap();
            let stored = rust::BlockDatabase::deserialize(&direct.serialize().unwrap()).unwrap();
            let mut reload = stored.create_scanner().unwrap();
            let inputs = [
                "éx",
                "AAéxAéx",
                "xAéé!",
                "éAé",
                "A💧₿éx",
                "Aé",
                "Aééé",
                "AéxéAA",
            ];
            let data = inputs.map(str::as_bytes);
            let expected = blocks(&bank, &data);
            for (input, wanted) in data.into_iter().zip(expected) {
                let mut actual = Vec::new();
                reload.scan(input, collect(&mut actual)).unwrap();
                actual.sort_unstable();
                assert_eq!(actual, wanted, "{tail} {flags:?} {input:?}");
            }
        }
    }
}

#[test]
fn shared_class_queues_keep_native_ties_across_small_write_cutoff() {
    let normal = Flag::UTF8;
    let once = normal | Flag::SINGLEMATCH;
    // The final exhaustible class cannot join the first outfix.
    // Its two external IDs win the initial tie on a long write.
    let first = [
        (r"[A-Z]", normal),
        (r"A\b", normal),
        (r"[\x00-\x7f]", normal),
        (r"[A-Z]\b", once),
        (r"\s\B", normal),
        (r"x\B", once),
        (r"\S", once),
        (r"\s\B", once),
        (r"[\x00-\x7f]", once),
        (r"[0-9a-z]", once),
        (r"A\b", once),
        (r"\S\b", normal),
        (r"\S\b", once),
        (r"\S", normal),
        (r"x\B", normal),
        (r"[!-~]", normal),
        (r"[a-z]\B", normal),
        (r"[A-Z]", once),
        (r"[A-Z]", once),
        (r"[A-Z]", normal),
    ];
    // The word, nonword and multibyte arms of one expression can
    // reach different queues. A prior ASCII match can suppress its
    // multibyte report while still changing the next queue tie.
    let split = [
        (r"[A-Z]", once),
        (r"A\b", once),
        (r"[a-z]\B", once),
        (r"[0-9a-z]", once),
        (r"[A-Z]\b", once),
        (r"A\b", normal),
        (r"x\B", once),
        (r"[a-z]\B", normal),
        (r"[!-~]", once),
        (r"[\x00-\x7f]", normal),
        (r"\S\b", normal),
        (r"\S\b", once),
        (r"[A-Z]", normal),
        (r"[\x00-\x7f]", once),
        (r"x\B", normal),
        (r"[0-9a-z]", normal),
        (r"\s\B", once),
        (r"\s\B", normal),
        (r"\S\b", normal),
        (r"\S", once),
        (r"[A-Z]\b", normal),
        (r"[A-Z]\b", normal),
        (r"\S\b", normal),
    ];
    let mut inputs: Vec<_> = [34, 35, 36].map(|n| vec![b'A'; n]).into();
    inputs.push(
        "y🦀xé🦀\nA \t中\0A中🦀\n✈ZyA₿🦀\n\tA AZ中éé 0A@"
            .as_bytes()
            .to_vec(),
    );
    inputs.push(
        "🦀🦀\0✈A\0AA@中ǅ!\nǅ!✈!✈A0\0中\0@y00 \nǅ₿A"
            .as_bytes()
            .to_vec(),
    );
    for expressions in [&first[..], &split[..]] {
        let patterns: Vec<_> = expressions
            .iter()
            .enumerate()
            .map(|(i, &(s, f))| pat(80 - i as u32, s.as_bytes(), f))
            .collect();
        let baseline = BlockDatabase::new(patterns.clone()).unwrap();
        let mut oracle = baseline.create_scanner().unwrap();
        let compiled = rust::BlockDatabase::new(patterns).unwrap();
        let restored = rust::BlockDatabase::deserialize(&compiled.serialize().unwrap()).unwrap();
        for db in [&compiled, &restored] {
            let mut scanner = db.create_scanner().unwrap();
            for data in &inputs {
                let mut expected = vec![];
                oracle.scan(data, collect(&mut expected)).unwrap();
                for limit in [1, 2, 7, expected.len() / 2, expected.len(), usize::MAX] {
                    let mut actual = vec![];
                    let status = scanner
                        .scan(data, |id, from, to, flags| {
                            actual.push((id, from, to, flags));
                            if actual.len() == limit {
                                Scan::Terminate
                            } else {
                                Scan::Continue
                            }
                        })
                        .unwrap();
                    assert_eq!(matches!(status, Scan::Terminate), limit <= expected.len());
                    assert_eq!(actual, &expected[..limit.min(expected.len())]);
                }
            }
        }
    }
}

#[test]
fn mixed_outfix_literal_and_guarded_queues_keep_one_transition_in_order() {
    for flags in [Flag::UTF8, Flag::UTF8 | Flag::SINGLEMATCH] {
        for (width, swap) in [(16, false), (16, true), (32, false), (128, true)] {
            let mut rules: Vec<_> = [
                r"[a-z]",
                r"[A-Z]",
                r"[0-9]",
                r"x\B",
                r"x\b",
                r"\bA",
                r"X\s",
                r"YZ[0-9]",
                r"(?m:^.*q$)",
                r"^(?:[^0-9]*[0-9]){2}",
                r"^[0-9]+$",
                r"(?m:[0-9]+$)",
            ]
            .into_iter()
            .enumerate()
            .map(|(i, r)| pat(i as u32, r.as_bytes(), flags))
            .collect();
            // The larger banks exceed the small-write DFA merge limit.
            // A trailing assertion and a consuming report at the next
            // end can still belong to the very same outfix transition.
            for i in 12..width {
                let expr = match i % 7 {
                    0 => format!("key{i}:[0-9]{{1,13}}"),
                    1 => format!("(?i:lit{i}[a-f]{{3,16}})"),
                    2 => format!("(?m:^code{i}X[0-9]{{2,25}}$)"),
                    3 => format!("unit{i}[A-Za-z0-9]{{6,14}}"),
                    4 => format!("(?i:log{i})X[0-9]{{4,12}}"),
                    5 => format!("(?m:^[a-f]*word{i}$)"),
                    _ => format!("(?i:lit{i})[a-z]{{3,17}}"),
                };
                rules.push(pat(i, expr.as_bytes(), flags));
            }
            if swap {
                rules.swap(2, 9);
            }
            let native = BlockDatabase::new(rules.clone()).unwrap();
            let compiled = rust::BlockDatabase::new(rules).unwrap();
            let restored =
                rust::BlockDatabase::deserialize(&compiled.serialize().unwrap()).unwrap();
            let mut oracle = native.create_scanner().unwrap();
            for program in [&compiled, &restored] {
                let mut scanner = program.create_scanner().unwrap();
                for input in [
                    "AB89xYzAx-123ZZX 342x\n",
                    "12\n",
                    "1x2\n",
                    "x0",
                    "lit13abcdefabcdefq\n",
                    "key14:123456789\n",
                ] {
                    for len in [input.len(), 34, 35, 69, 70, 85] {
                        let mut data = input.as_bytes().to_vec();
                        data.resize(len, b'#');
                        let mut expected = vec![];
                        oracle.scan(&data, collect(&mut expected)).unwrap();
                        for at in [1, 2, 3, expected.len(), usize::MAX] {
                            let mut seen = vec![];
                            let result = scanner
                                .scan(&data, |id, from, to, f| {
                                    seen.push((id, from, to, f));
                                    if seen.len() == at {
                                        Scan::Terminate
                                    } else {
                                        Scan::Continue
                                    }
                                })
                                .unwrap();
                            assert_eq!(matches!(result, Scan::Terminate), at <= expected.len());
                            assert_eq!(
                                seen,
                                expected[..at.min(expected.len())],
                                "{width} {swap} {flags:?} {input:?} {len}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn heterogeneous_class_flags_preserve_guard_ties_and_early_termination() {
    // Report IDs deliberately disagree with declaration order. A leading
    // assertion can join the outfix with or without an exhaustion bit.
    for once in [Flag::empty(), Flag::SINGLEMATCH] {
        for reverse in [false, true] {
            let mut bank = vec![
                pat(91, br"\bA", Flag::UTF8 | once),
                pat(72, br"[A-Z]", Flag::UTF8),
                pat(45, br"[a-z]", Flag::UTF8 | Flag::CASELESS),
                pat(84, br"x\B", Flag::UTF8),
                pat(25, br"[0-9]", Flag::UTF8),
                pat(19, br"[q-z]$", Flag::UTF8 | Flag::QUIET),
                pat(32, br"^(?:[^0-9]*[0-9]){2}", Flag::UTF8),
            ];
            if reverse {
                bank.swap(0, 1);
            }
            let native = BlockDatabase::new(bank.clone()).unwrap();
            let db = rust::BlockDatabase::new(bank).unwrap();
            let image = rust::BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
            let mut oracle = native.create_scanner().unwrap();
            for candidate in [&db, &image] {
                let mut scanner = candidate.create_scanner().unwrap();
                for text in ["A", "A A ", "xK", "xKſ", "q", "A 1!2"] {
                    for len in [text.len(), 69, 70] {
                        let mut data = text.as_bytes().to_vec();
                        data.resize(len, b'!');
                        let mut expected = vec![];
                        oracle.scan(&data, collect(&mut expected)).unwrap();
                        for limit in 1..=expected.len() + 1 {
                            let mut result = vec![];
                            let status = scanner
                                .scan(&data, |id, from, to, flags| {
                                    result.push((id, from, to, flags));
                                    if result.len() == limit {
                                        Scan::Terminate
                                    } else {
                                        Scan::Continue
                                    }
                                })
                                .unwrap();
                            assert_eq!(matches!(status, Scan::Terminate), limit <= expected.len());
                            assert_eq!(
                                result,
                                expected[..limit.min(expected.len())],
                                "{once:?} {reverse} {text:?} {len}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn small_writes_track_exhaustion_of_independent_classes() {
    // Each SINGLEMATCH component can stop introducing starts after
    // its own hit. A heterogeneous bank can consequently exceed the
    // merge limit even though its unpruned position graph fits.
    let mut rules: Vec<_> = [
        r"[a-z]",
        r"[A-Z]",
        r"[0-9]",
        r"x\B",
        r"x\b",
        r"\bA",
        r"X\s",
        r"YZ[0-9]",
        r"(?m:^.*q$)",
        r"^(?:[^0-9]*[0-9]){2}",
        r"^[0-9]+$",
        r"(?m:[0-9]+$)",
    ]
    .into_iter()
    .enumerate()
    .map(|(i, r)| {
        let single = if matches!(i, 1 | 10) {
            Flag::SINGLEMATCH
        } else {
            Flag::empty()
        };
        pat(100 - i as u32, r.as_bytes(), single)
    })
    .collect();
    for r in [
        r"(?i:lit13)[a-z]{3,17}",
        r"key14:[0-9]{1,13}",
        r"(?i:lit15[a-f]{3,16})",
        r"(?m:^code16X[0-9]{2,25}$)",
        r"unit17[A-Za-z0-9]{6,14}",
        r"(?i:log18)X[0-9]{4,12}",
        r"(?m:^[a-f]*word19$)",
    ] {
        rules.push(pat(100 - rules.len() as u32, r.as_bytes(), Flag::empty()));
    }
    let native = BlockDatabase::new(rules.clone()).unwrap();
    let compiled = rust::BlockDatabase::new(rules).unwrap();
    let image = rust::BlockDatabase::deserialize(&compiled.serialize().unwrap()).unwrap();
    let mut oracle = native.create_scanner().unwrap();
    for db in [&compiled, &image] {
        let mut scanner = db.create_scanner().unwrap();
        for size in [4, 34, 35, 69, 70] {
            let mut input = b"AB12".to_vec();
            input.resize(size, b'!');
            let mut expected = vec![];
            oracle.scan(&input, collect(&mut expected)).unwrap();
            let mut seen = vec![];
            scanner.scan(&input, collect(&mut seen)).unwrap();
            assert_eq!(seen, expected, "size {size}");
        }
    }
}

fn check_mixed_transition(rules: Vec<Pattern>, texts: &[&[u8]]) {
    let native = BlockDatabase::new(rules.clone()).unwrap();
    let compiled = rust::BlockDatabase::new(rules).unwrap();
    let image = rust::BlockDatabase::deserialize(&compiled.serialize().unwrap()).unwrap();
    let mut oracle = native.create_scanner().unwrap();
    for db in [&compiled, &image] {
        let mut scanner = db.create_scanner().unwrap();
        for text in texts {
            for size in [text.len(), 69, 70, 71] {
                let mut data = text.to_vec();
                data.resize(size, b'!');
                let mut expected = vec![];
                oracle.scan(&data, collect(&mut expected)).unwrap();
                for stop in 1..=expected.len() + 1 {
                    let mut seen = vec![];
                    let status = scanner
                        .scan(&data, |id, from, to, flags| {
                            seen.push((id, from, to, flags));
                            if seen.len() == stop {
                                Scan::Terminate
                            } else {
                                Scan::Continue
                            }
                        })
                        .unwrap();
                    assert_eq!(matches!(status, Scan::Terminate), stop <= expected.len());
                    assert_eq!(
                        seen,
                        expected[..stop.min(expected.len())],
                        "{text:?} size={size} stop={stop}"
                    );
                }
            }
        }
    }
}

#[test]
fn grouped_classes_alternate_with_a_repeating_suffix() {
    let utf = Flag::UTF8;
    for (expr, flag) in [
        (br"(?i:lit)[a-z]{3,17}".as_slice(), utf | Flag::CASELESS),
        (br"(?i:lit)[a-f]{3,16}".as_slice(), utf),
    ] {
        let rules = vec![
            pat(12, br"[A-Za-z]", utf),
            pat(80, br"[a-z]", utf),
            pat(97, br"x\b", utf),
            pat(42, expr, flag),
        ];
        check_mixed_transition(rules, &[b"litabcdefgh", b"LITabcdefabcd"]);
    }
}

#[test]
fn combined_write_projects_only_confirmed_earlier_reports() {
    for reverse in [false, true] {
        let mut rules = vec![
            pat(81, br"x\B", Flag::UTF8),
            pat(62, br"[0-9]", Flag::UTF8),
            pat(58, br"^(?:[^0-9]*[0-9]){2}", Flag::UTF8),
            pat(43, br"X\s", Flag::UTF8 | Flag::CASELESS),
            pat(70, br"x\b", Flag::UTF8),
            pat(97, br"YZ[0-9]", Flag::UTF8),
        ];
        if reverse {
            rules.swap(3, 4);
        }
        check_mixed_transition(rules, &[b"x ", b"x-", b"xY", b"X ", b"1x2", b"YZ1x3"]);
    }
}

#[test]
fn small_write_merge_uses_minimized_components_and_both_starts() {
    // A full set of position masks exceeds the merge limit before
    // minimization. Merging the independent components still fits.
    let rules = [
        r"[a-z]",
        r"[A-Z]",
        r"[0-9]",
        r"x\B",
        r"x\b",
        r"\bA",
        r"X\s",
        r"YZ[0-9]",
        r"(?m:^.*q$)",
        r"^(?:[^0-9]*[0-9]){2}",
        r"^[0-9]+$",
        r"(?m:[0-9]+$)",
        r"(?i:log12)X[0-9]{4,12}",
        r"(?m:^[a-f]*word13$)",
        r"(?i:lit14)[a-z]{3,17}",
    ]
    .iter()
    .enumerate()
    .map(|(i, expr)| {
        let mut flags = Flag::UTF8;
        if matches!(i, 1 | 3 | 5 | 7 | 8 | 9 | 10 | 12 | 14) {
            flags |= Flag::SINGLEMATCH;
        }
        if matches!(i, 3 | 6 | 14) {
            flags |= Flag::CASELESS;
        }
        pat(100 - i as u32, expr.as_bytes(), flags)
    })
    .collect();
    check_mixed_transition(rules, &[b"AB12", b"x19", b"1\nx3"]);
}

#[test]
fn cached_guard_keeps_the_destination_report_on_reuse() {
    // The long unrelated repeat brings the graph into the range of
    // the learned transition cache. A guard at x and a fixed-width
    // match on A may report different ends on the same transition.
    let rules = [
        br"[b-w]".as_slice(),
        br"q",
        br"x[AB]",
        br"x\B",
        br"[0-8]{450}",
    ]
    .iter()
    .enumerate()
    .map(|(i, r)| pat(i as u32, r, Flag::empty()))
    .collect();
    check_mixed_transition(rules, &[b"xAxA", b"xAxA", b"xBxAxA", b"xq"]);
}

#[test]
fn suppressed_guard_and_live_line_report_share_the_newline_transition() {
    for flags in [Flag::empty(), Flag::SINGLEMATCH] {
        let rules = vec![
            pat(1, br"[A-Z]", Flag::empty()),
            pat(2, br"\n", Flag::empty()),
            pat(3, br"x[!\n]", Flag::empty()),
            pat(4, br"x\b", flags),
            pat(5, br"(?m:x$)", Flag::empty()),
        ];
        check_mixed_transition(rules, &[b"x! x\n", b"x! x\n!", b"x? x\n"]);
    }
}

#[test]
fn multiline_literal_at_eod_shares_the_final_guard_queue() {
    let rules = vec![
        pat(2, br"[0-9]", Flag::UTF8 | Flag::SINGLEMATCH),
        pat(11, br"(?m:[0-9]+$)", Flag::UTF8 | Flag::SINGLEMATCH),
        pat(4, br"x\b", Flag::UTF8),
        pat(7, br"YZ[0-9]", Flag::UTF8),
        pat(9, br"^(?:[^0-9]*[0-9]){2}", Flag::UTF8),
        pat(10, br"^[0-9]+$", Flag::UTF8),
    ];
    check_mixed_transition(rules, &[b"89", b"89", b"1234"]);
}

fn native_matches_host_avx2() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        let mut platform =
            std::mem::MaybeUninit::<kingfisher_vectorscan_sys::hs_platform_info_t>::zeroed();
        // SAFETY: `hs_populate_platform` initializes the caller-owned struct.
        let rv = unsafe { kingfisher_vectorscan_sys::hs_populate_platform(platform.as_mut_ptr()) };
        assert_eq!(rv, 0);
        let native_avx2 = unsafe { platform.assume_init().cpu_features }
            & u64::from(kingfisher_vectorscan_sys::HS_CPU_FEATURES_AVX2)
            != 0;
        native_avx2 == std::arch::is_x86_feature_detected!("avx2")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        true
    }
}

#[test]
fn minimum_run_and_case_expansion_order_overlapping_literals() {
    // The two reports on '9' share a destination. A separate
    // SINGLEMATCH repeat can change the size of their literal table.
    // Use the local native compiler as the oracle on each architecture.
    // Portable native builds disable AVX2 (8-bucket Teddy, cap 48) even on
    // AVX2 hosts where the Rust engine models 16-bucket AVX2 Teddy (cap 96),
    // which intentionally splits the 51-literal `lit12[a-z]{1,17}` case.
    let avx2_parity = native_matches_host_avx2();
    for run in [
        br"(?i:lit12)[a-z]{3,17}".as_slice(),
        br"(?i:lit12)[a-z]{1,17}",
        br"lit12[a-z]{1,17}",
        br"unit12[A-Za-z0-9]{6,14}",
        br"(?i:lit12)[a-f]{3,16}",
    ] {
        let rules = vec![
            pat(0, br"[A-Z]", Flag::UTF8),
            pat(1, br"[0-9]", Flag::UTF8),
            pat(2, br"a[0-9]", Flag::UTF8),
            pat(3, br"x\s", Flag::UTF8),
            pat(4, br"x\b", Flag::UTF8),
            pat(5, run, Flag::UTF8 | Flag::SINGLEMATCH),
        ];
        if !avx2_parity && run == br"lit12[a-z]{1,17}" {
            for text in [b"a9".as_slice(), b"a9a9"] {
                for size in [text.len(), 69, 70, 71] {
                    let mut data = text.to_vec();
                    data.resize(size, b'!');
                    blocks(&rules, &[&data]);
                }
            }
            let compiled = rust::BlockDatabase::new(rules).unwrap();
            let image = rust::BlockDatabase::deserialize(&compiled.serialize().unwrap()).unwrap();
            for db in [&compiled, &image] {
                let mut scanner = db.create_scanner().unwrap();
                for (text, expected) in [
                    (b"a9".as_slice(), &[(1, 0, 2, 0), (2, 0, 2, 0)][..]),
                    (
                        b"a9a9".as_slice(),
                        &[(1, 0, 2, 0), (2, 0, 2, 0), (1, 0, 4, 0), (2, 0, 4, 0)][..],
                    ),
                ] {
                    for size in [text.len(), 69, 70, 71] {
                        let mut data = text.to_vec();
                        data.resize(size, b'!');
                        for stop in 1..=expected.len() + 1 {
                            let mut seen = vec![];
                            let status = scanner
                                .scan(&data, |id, from, to, flags| {
                                    seen.push((id, from, to, flags));
                                    if seen.len() == stop {
                                        Scan::Terminate
                                    } else {
                                        Scan::Continue
                                    }
                                })
                                .unwrap();
                            assert_eq!(matches!(status, Scan::Terminate), stop <= expected.len());
                            assert_eq!(
                                seen,
                                expected[..stop.min(expected.len())],
                                "{text:?} size={size} stop={stop}"
                            );
                        }
                    }
                }
            }
            continue;
        }
        check_mixed_transition(rules, &[b"a9", b"a9a9", b"a9"]);
    }
}
