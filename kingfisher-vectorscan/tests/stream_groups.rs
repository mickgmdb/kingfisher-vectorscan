//! Compare complete callback multisets for banks with both literal-triggered
//! and unanchored starts. The native engine is linked only by this test build.
#![cfg(all(feature = "native", feature = "rust"))]

use kingfisher_vectorscan::{
    rust::{CompiledDatabase, Ext},
    Flag, Pattern, Scan, ScanMode,
};

#[path = "support/native.rs"]
mod native;
use native::Native;

#[test]
fn stream_triggers_match_at_every_split() {
    let mut expressions = Vec::new();
    let mut inputs = Vec::new();
    for i in 0..24 {
        let tag = format!("t{i:02}");
        for (prefix, suffix) in [
            (r"(?i)\b", r"undeR\w*"),
            (r"(?:\A|[^a-z])", r"under(?:[a-z]+|\d{1,5})"),
            (r"(?:a|abc)?", r"abc(?:def|ghi)"),
            (r"(?:[a-zA-Z]{1,4}|[_-])", r"abc.*?end\b"),
            (r"(?m)^", r"abc(?:def|ghi)$"),
            (r"\b(?:xyz)?", r"abc{1,2}def"),
            (r"(?:a|b){0,2}", r"ab(?:c|de)+"),
        ] {
            expressions.push(format!("{prefix}{tag}{suffix}"));
        }
        inputs.push(format!(
            "t{i:02}abcdef\n T{i:02}underA abt{i:02}abcghi end\nxyz{tag}abcdef -{tag}under1234\n"
        ));
    }
    for expr in [
        r"\b[a-z]+_\w+",
        r"\d{2,3}\b",
        r"[a-z]+\d+[a-z]+",
        r"(?m)[a-z]+$",
        r"(?i)ABC[def]+$",
        r"(?i)\b[abc]{7,9}tail(?:xx)*\b",
        r"\b(?:[a-z]{1,8}\.)+finished\b",
        r"\b(?:[a-z]{1,8}_)+finished\b",
        r"\b(?:[a-z]{1,8}\.)*finished\b",
        r"(?:abcd){2,}finished",
        r"(?:[a-z]{2,}\.)*finished",
        r"\A(?:[a-z]{1,8}\.)+finished",
    ] {
        expressions.push(expr.to_owned());
    }
    let rules: Vec<_> = expressions
        .iter()
        .map(|s| (s.as_str(), Flag::empty(), Ext::default()))
        .collect();
    let patterns: Vec<_> = expressions
        .iter()
        .enumerate()
        .map(|(i, s)| Pattern::new(s.as_bytes().to_vec(), Flag::empty(), Some(i as u32 + 1)))
        .collect();
    let long = inputs.concat().repeat(3) + " aBcAbCaBtailxx abcdef\n";
    inputs.push(long);
    inputs.push("aa.bb.cc.finished xyz_abc_finished abcda.abcd.abcd.finished".into());
    inputs.push(
        "abcdabcdabcdfinished abcdabcdfinished abcd.finished
"
        .into(),
    );
    inputs.push("abc_t00abc t00abcdef\n\0t03under234\nt01abcdef".to_owned());
    for mode in [ScanMode::STREAM, ScanMode::VECTORED] {
        let mut native = Native::compile(&rules, mode).unwrap();
        let db = CompiledDatabase::compile(patterns.clone(), vec![], mode, false).unwrap();
        let mut scanner = db.scanner();
        for input in &inputs {
            let text = input.as_bytes();
            let mut compare = |parts: &[&[u8]]| {
                let expected = native.scan(parts, mode);
                let mut matches = Vec::new();
                let mut emit = |id, from, to, flags| {
                    matches.push((id, from, to, flags));
                    Scan::Continue
                };
                if mode == ScanMode::STREAM {
                    scanner.reset();
                    for part in parts {
                        scanner.scan(part, &mut emit);
                    }
                    scanner.finish(emit);
                } else {
                    scanner.scan_vectored(parts.iter().copied(), emit).unwrap();
                }
                matches.sort_unstable();
                assert_eq!(
                    expected,
                    matches,
                    "mode={mode:?} len={} first={}",
                    text.len(),
                    parts[0].len()
                );
            };
            if text.len() < 128 {
                for split in 0..=text.len() {
                    compare(&[&text[..split], &[], &text[split..]]);
                }
            }
            for chunk in [1, 3, 7, 29, 64, 511, 512, 513, 4095, 4096, 4097] {
                compare(&text.chunks(chunk).collect::<Vec<_>>());
            }
        }
    }
}

#[test]
fn merged_suffixes_deduplicate_the_last_newline() {
    for (count, suffix, body) in [
        (1, "[a-z]*$", "x"),
        (2, "[a-z]*$", "x"),
        (2, "[a-z]{2,8}$", "abc"),
        (2, "[0-9]{0,2}$", "12"),
        (2, "[0-9]{0,3}$", "12"),
        (2, "(?:a|bc){1,4}$", "abc"),
        (2, "(?:[a-z]+|.)$", "xy"),
        (2, r".{0,24}\b$", "xyz"),
        (9, ".*$", "x"),
        (15, "[a-z]{0,8}$", "abc"),
        (31, "[a-z]{1,12}$", "abc"),
        (129, ".*$", "x"),
    ] {
        let expressions = (0..count)
            .map(|i| format!("key{i:03}{suffix}"))
            .collect::<Vec<_>>();
        let inputs = [0, count - 1].map(|i| format!("key{i:03}{body}\n"));
        compare_lf_bank(&expressions, &inputs, Flag::MULTILINE);
    }
}

#[test]
fn anchored_literal_set_limits_and_shared_trigger_tails() {
    for (prefix, before, suffix, body) in [
        ("^", "", "[abcd]?$", "a"),
        ("^", "", "[abcde]?$", "a"),
        (r"\b", "", "[abcd]?$", "a"),
        ("[!?][a-z]{0,12}", "?ab", r"\s*\b$", ""),
        ("", "", "[a-z]*$", "z"),
    ] {
        let triggers = ["abc", "zabc"];
        let expressions = triggers.map(|word| format!("{prefix}{word}{suffix}"));
        let inputs = triggers.map(|word| format!("{before}{word}{body}\n"));
        compare_lf_bank(&expressions, &inputs, Flag::MULTILINE);
    }
}

#[test]
fn mixed_start_alternatives_and_optional_middle_literals() {
    let words = ["key001", "key002"];
    for (prefix, before, suffix, body) in [
        (r"(?:\A|[!?])", "", "[a-z]{0,4}$", "ab"),
        (r"(?:\A|[!?])", "!", "[a-z]{0,4}$", "ab"),
        (r"\A", "", "[a-z]{0,4}$", "ab"),
        (r"\A", "", "[a-z]*$", "ab"),
        (r"\b", "", "(?:_ab)?--$", "--"),
        (r"\b", "", "(?:_ab)?--$", "_ab--"),
        (r"\ba{0,4}", "aa", "[a-z]*$", "xy"),
    ] {
        let expressions = words.map(|word| format!("{prefix}{word}{suffix}"));
        let inputs = words.map(|word| format!("{before}{word}{body}\n"));
        compare_lf_bank(&expressions, &inputs, Flag::MULTILINE);
    }
}

#[test]
fn alternative_heads_share_the_preceding_repeat() {
    for (prefix, before, flags) in [
        ("^\\s*", " ", Flag::MULTILINE),
        (r"\b[^\n]*", "xé", Flag::MULTILINE | Flag::UTF8),
    ] {
        for suffix in ["$", "[a-z]{0,4}$"] {
            let expressions = [1, 2].map(|i| format!("{prefix}(?:key{i}|tag{i}){suffix}"));
            let inputs = [("key", 1), ("tag", 2)].map(|(head, i)| format!("{before}{head}{i}\n"));
            compare_lf_bank(&expressions, &inputs, flags);
        }
    }
}

#[test]
fn separate_literal_and_nonempty_suffix_reports() {
    for max in [2, 3, 4, 8, 12] {
        let words = ["k00", "k01"];
        let expressions = words.map(|word| format!("{word}[a-z]{{0,{max}}}$"));
        let inputs = (0..=max)
            .map(|n| format!("{}{}\n", words[n % 2], "x".repeat(n)))
            .collect::<Vec<_>>();
        compare_lf_bank(&expressions, &inputs, Flag::MULTILINE);
    }
}

#[test]
fn unicode_dot_alternatives_and_unrestricted_gaps() {
    let keys = ["k000", "k001"];
    for tail in ["(?:[a-z]+|.)$", "(?:.|[a-z]+)$"] {
        let expressions = keys.map(|word| format!("{word}{tail}"));
        let inputs = ["k000x\n", "k001é\n", "k000界\n", "k001🦀\n"].map(str::to_owned);
        compare_lf_bank(&expressions, &inputs, Flag::MULTILINE | Flag::UTF8);
    }
    let expressions = keys.map(|word| format!("first.*{word}[0-9]{{1,7}}$"));
    let inputs = keys.map(|word| format!("first-{word}12\n"));
    for flags in [Flag::MULTILINE, Flag::MULTILINE | Flag::DOTALL] {
        compare_lf_bank(&expressions, &inputs, flags);
    }
}

#[test]
fn unicode_dot_suffixes_across_every_byte_boundary() {
    let words = ["key001", "key002"];
    for tail in [
        ".*$",
        ".+$",
        ".{0,4}$",
        r"[^\n]{0,9}$",
        ".{0,17}$",
        ".{0,18}$",
    ] {
        let expressions = words.map(|word| format!("{word}{tail}"));
        let inputs = words.map(|word| format!("{word}é界🦀\n"));
        compare_lf_bank(&expressions, &inputs, Flag::MULTILINE | Flag::UTF8);
    }
}

#[test]
fn literal_delays_and_bounded_repeat_terminals() {
    // The last byte of a 31-byte class run is still in range of a
    // five-bit delay. A following LF is outside that range. A 32-byte
    // run can use an extended bounded repeat even without other roles.
    for (class, symbol) in [("[a-d]", "a"), ("[0-9]", "5"), ("[a-z0-9]", "5")] {
        for (len, size) in [
            (30, 2),
            (31, 1),
            (31, 2),
            (31, 5),
            (32, 1),
            (64, 2),
            (129, 1),
        ] {
            let heads: Vec<_> = (0..size).map(|n| format!("key00a{n:02}")).collect();
            for tail in [r"(?m:[; ]|$)", r"(?:[; ]||$)", r"(?:z?|$)", r"(?m:z?|$)"] {
                let expressions = heads
                    .iter()
                    .map(|head| format!("{head}{class}{{{len}}}{tail}"))
                    .collect::<Vec<_>>();
                let inputs = heads
                    .iter()
                    .flat_map(|head| {
                        let token = format!("{head}{}", symbol.repeat(len));
                        [format!("{token}\n"), token]
                    })
                    .collect::<Vec<_>>();
                compare_lf_bank(&expressions, &inputs, Flag::empty());
            }
        }
    }
    // Different-sized roles fill the shared graph at different rates.
    for width in [32, 64, 124] {
        let lengths = [width, 31, 31, 31, 31];
        let expressions = lengths
            .iter()
            .enumerate()
            .map(|(i, n)| format!("key00a{i:02}[0-9]{{{n}}}$"))
            .collect::<Vec<_>>();
        let inputs = lengths
            .iter()
            .enumerate()
            .map(|(i, &n)| format!("key00a{i:02}{}\n", "5".repeat(n)))
            .collect::<Vec<_>>();
        compare_lf_bank(&expressions, &inputs, Flag::MULTILINE);
    }
}

#[test]
fn repeated_prefixes_reach_both_trigger_spellings() {
    // The Unicode case folds of K and S also include U+212A and U+017F.
    // The two paths rejoin before the digits of each literal.
    for (prefix, left) in [
        (r"^\s*", " "),
        (r"\b[a-z]{0,16}", "x"),
        ("[!?][a-z]{0,12}", "!a"),
    ] {
        for (tail, right) in [("$", ""), (r"\b$", ""), ("[!?]$", "!")] {
            let expressions = ["(?i:k001)", "(?i:s002)", "(?:x003|z003)"]
                .map(|word| format!("{prefix}{word}{tail}"));
            let inputs = ["K001", "K001", "s002", "ſ002", "x003", "z003"]
                .map(|word| format!("{left}{word}{right}\n"));
            compare_lf_bank(&expressions, &inputs, Flag::MULTILINE | Flag::UTF8);
        }
    }
}

#[test]
fn competing_triggers_and_shared_cyclic_suffixes() {
    // A shorter literal with more distinct bytes can win the cut.
    let expressions = [
        "trail[!?]+(?i:pepper).*$",
        "trail.+(?i:coffee)(?:[a-z]+|.)$",
    ]
    .map(str::to_owned);
    let inputs = ["trail!pepperx\n", "trailxcoffeey\n"].map(str::to_owned);
    compare_lf_bank(&expressions, &inputs, Flag::MULTILINE);

    // Extending the later trigger through a two-way class changes
    // the score, leaving the independent repeating suffix alone.
    let expressions = ["peer[a-z]*$", "(?i:baba)(?:x|y)*(?i:210)[!?]{2,4}$"].map(str::to_owned);
    let inputs = ["peerx\n", "babax210!?\n"].map(str::to_owned);
    compare_lf_bank(&expressions, &inputs, Flag::MULTILINE);

    // The leading literal owns all of these branches. Adding a third
    // branch puts its graph over the cyclic merge budget.
    for n in 1..=3 {
        let mut expressions = vec!["other[a-z]*$".to_owned()];
        let mut inputs = vec!["otherx\n".to_owned()];
        for i in 0..n {
            expressions.push(format!("(?i:first).*k{i:03}[a-z]{{0,8}}$"));
            inputs.push(format!("First-k{i:03}x\n"));
        }
        compare_lf_bank(&expressions, &inputs, Flag::MULTILINE);
    }
}

fn compare_lf_bank(expressions: &[String], inputs: &[String], flags: Flag) {
    let rules = expressions
        .iter()
        .map(|s| (s.as_str(), flags, Ext::default()))
        .collect::<Vec<_>>();
    let patterns = expressions
        .iter()
        .enumerate()
        .map(|(i, s)| Pattern::new(s.as_bytes().to_vec(), flags, Some(i as u32 + 1)))
        .collect::<Vec<_>>();
    for mode in [ScanMode::STREAM, ScanMode::VECTORED] {
        let mut native = Native::compile(&rules, mode).unwrap();
        let direct = CompiledDatabase::compile(patterns.clone(), vec![], mode, false).unwrap();
        let restored = CompiledDatabase::deserialize(&direct.serialize()).unwrap();
        for data in inputs {
            let bytes = data.as_bytes();
            for split in 0..=bytes.len() {
                let parts = [&bytes[..split], &bytes[split..]];
                let expected = native.scan(&parts, mode);
                for db in [&direct, &restored] {
                    let mut scanner = db.scanner();
                    let mut matches = Vec::new();
                    let mut emit = |id, from, to, flags| {
                        matches.push((id, from, to, flags));
                        Scan::Continue
                    };
                    if mode == ScanMode::STREAM {
                        for chunk in parts {
                            scanner.scan(chunk, &mut emit);
                        }
                        let checkpoint = scanner.compress().unwrap();
                        let mut reopened = restored.expand(&checkpoint).unwrap();
                        let mut closing = Vec::new();
                        reopened.finish(|id, from, to, flags| {
                            closing.push((id, from, to, flags));
                            Scan::Continue
                        });
                        let mut original = Vec::new();
                        scanner.finish(|id, from, to, flags| {
                            original.push((id, from, to, flags));
                            Scan::Continue
                        });
                        assert_eq!(closing, original, "expanded input={data:?} split={split}");
                        matches.extend(original);
                    } else {
                        scanner.scan_vectored(parts, emit).unwrap();
                    }
                    matches.sort_unstable();
                    assert_eq!(
                        matches, expected,
                        "first={} input={data:?} split={split} mode={mode:?}",
                        expressions[0]
                    );
                }
            }
        }
    }
}

#[test]
fn merged_and_independent_stream_suffixes_at_repeated_ties() {
    // Two suffixes start on distinct literals and accept at
    // the same four endpoints. Reverse the literal order each time.
    // The queue that ran second may run through the next equal end.
    for (gap, tail, fill, fillers) in [
        ("[a-zA-Z]{1,150}", 64, 96, 142),
        ("[^!]*", 64, 96, 142),
        // At 95 + 1 + 27 positions the two graphs can still share a
        // queue. One more position crosses the 128 vertex cutoff.
        ("[a-zA-Z]{15,95}", 27, 67, 142),
        // Fewer than 128 rules run the ordinary position graph.
        // These use the same priorities without storing group history.
        ("[a-zA-Z]{15,95}", 27, 67, 122),
        ("[a-zA-Z]{15,95}", 28, 67, 122),
        ("[a-zA-Z]{15,95}", 95, 67, 122),
        ("[a-zA-Z]{15,95}", 28, 67, 142),
        ("[a-zA-Z]{15,95}", 95, 67, 127),
        ("[^!]*", 95, 67, 127),
    ] {
        let mut expressions = vec![
            format!("Alpha{gap}Z[a-z]{{{tail}}}"),
            format!("Bravo{gap}Z[a-z]{{{tail}}}"),
        ];
        expressions.extend((0..fillers).map(|i| format!("word{i:03}[a-z]+!")));
        expressions.push("[0-9]{3}".to_owned());
        let rules: Vec<_> = expressions
            .iter()
            .map(|s| (s.as_str(), Flag::empty(), Ext::default()))
            .collect();
        let patterns = expressions
            .iter()
            .enumerate()
            .map(|(i, s)| Pattern::new(s.as_bytes().to_vec(), Flag::empty(), Some(i as u32 + 1)))
            .collect();
        let mut data = Vec::new();
        for pair in ["AlphaBravo", "BravoAlpha", "AlphaBravo", "BravoAlpha"] {
            data.extend_from_slice(pair.as_bytes());
            data.extend(std::iter::repeat_n(b'a', fill));
            data.push(b'Z');
            data.extend(std::iter::repeat_n(b'r', tail));
            data.push(b'!');
        }
        data.resize(data.len().next_multiple_of(64), b'!');
        let mode = ScanMode::STREAM;
        let mut native = Native::compile(&rules, mode).unwrap();
        let expected = native.scan_ordered(&[&data], mode);
        assert_eq!(expected.len(), 8);
        let db = CompiledDatabase::compile(patterns, vec![], mode, false).unwrap();
        let restored = CompiledDatabase::deserialize(&db.serialize()).unwrap();
        for engine in [&db, &restored] {
            let mut scanner = engine.scanner();
            for limit in [9, 1, 3, 5, 7, 9] {
                scanner.reset();
                let mut actual = Vec::new();
                let mut callback = |id, from, to, flags| {
                    actual.push((id, from, to, flags));
                    if actual.len() == limit {
                        Scan::Terminate
                    } else {
                        Scan::Continue
                    }
                };
                let result = scanner.scan(&data, &mut callback);
                if matches!(result, Scan::Continue) {
                    scanner.finish(callback);
                }
                assert_eq!(matches!(result, Scan::Terminate), limit <= expected.len());
                assert_eq!(
                    actual,
                    expected[..limit.min(expected.len())],
                    "gap={gap}, stop={limit}"
                );
            }
        }
        // A new caller write starts a fresh suffix queue. Compare to
        // native with the identical split, including after resuming a
        // compressed stream on a deserialized copy of the database.
        if tail == 95 {
            for width in [64, 128, 256, 512] {
                let chunks: Vec<_> = data.chunks(width).collect();
                let expected = native.scan_ordered(&chunks, mode);
                for restore in [false, true] {
                    let mut scanner = db.scanner();
                    let mut actual = Vec::new();
                    let mut emit = |id, from, to, flags| {
                        actual.push((id, from, to, flags));
                        Scan::Continue
                    };
                    for part in &chunks {
                        scanner.scan(part, &mut emit);
                        if restore {
                            scanner = restored.expand(&scanner.compress().unwrap()).unwrap();
                        }
                    }
                    scanner.finish(emit);
                    assert_eq!(
                        actual, expected,
                        "gap={gap}, width={width}, restore={restore}"
                    );
                }
            }
        }
    }
}
