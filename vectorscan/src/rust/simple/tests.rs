use super::*;
use crate::{rust::CompiledDatabase, Flag, Scan};

fn patterns(expressions: impl IntoIterator<Item = Vec<u8>>) -> Vec<Pattern> {
    expressions
        .into_iter()
        .enumerate()
        .map(|(i, bytes)| Pattern::new(bytes, Flag::empty(), Some(2 * i as u32)))
        .collect()
}

fn check(expressions: Vec<Vec<u8>>, literal: bool, data: &[u8]) {
    let patterns = patterns(expressions);
    assert!(Plan::compile(&patterns, literal).is_some(), "{patterns:?}");
    let expected = CompiledDatabase(
        Program::build_general(patterns.clone(), ScanMode::BLOCK, vec![], literal, true).unwrap(),
    );
    let db = CompiledDatabase::compile(patterns, vec![], ScanMode::BLOCK, literal).unwrap();
    let bytes = expected.serialize_source();
    assert_eq!(db.serialize(), bytes);
    let copy = CompiledDatabase::deserialize(&bytes).unwrap();
    assert_eq!(copy.serialize(), bytes);
    let collect = |db: &CompiledDatabase| {
        let mut scanner = db.scanner();
        let mut hits = vec![];
        for i in 0..data.len().min(17) {
            for stop in [true, false] {
                scanner.scan(&data[i..], |id, from, to, flags| {
                    hits.push((i, id, from, to, flags));
                    if stop {
                        Scan::Terminate
                    } else {
                        Scan::Continue
                    }
                });
            }
        }
        hits
    };
    let matches = collect(&expected);
    assert!(!matches.is_empty());
    assert_eq!(collect(&db), matches);
    assert_eq!(collect(&copy), matches);
}

#[test]
fn exact_and_binary_words_preserve_offsets_and_termination() {
    for width in 1..=32 {
        let word = vec![b'x'; width];
        check(vec![word], false, &[b'x'; 67]);
    }
    check(
        vec![b"foo\0.\xff".to_vec()],
        true,
        b"foo\0.\xff\0foo\0.\xff",
    );
    for n in [16, 27, 256] {
        let bank: Vec<_> = (0..n)
            .map(|i| format!("key{:03}", i % 23).into_bytes())
            .collect();
        check(bank, false, b"key001key013key000key021key001");
        let words: Vec<_> = (0..n).map(|i| format!("key{i}").into_bytes()).collect();
        check(words, false, b"key001key013key000key021key001");
    }
}

#[test]
fn bounded_suffixes_match_the_full_graph_compiler() {
    let data =
        b"aaaaaaaaaaaaaaaaaaabbbbbbb key1=aaaaaa key1=abcdefgh0123 key2=zzzzzzzz key3=0aZ21+/d7.\0key4=2223";
    for suffix in [
        b"[0-9A-Za-z]{3}".as_slice(),
        b"[a-z]{8,8}",
        b"[a-zA-Z0-9+/=]{5}",
        b"[a]{5}",
    ] {
        check(vec![[b"key1=", suffix].concat()], false, data);
    }
    for words in [
        vec!["a", "aa", "aba"],
        vec!["key1=", "key2=", "key3=", "key4="],
    ] {
        for range in ["{1,4}", "{2,65}", "{3,64}", "{1,32767}"] {
            let bank = words
                .iter()
                .map(|word| format!("{word}[a-zA-Z0-9+/=]{range}").into_bytes())
                .collect();
            check(bank, false, data);
        }
    }
}

#[test]
fn shared_resetting_suffixes_preserve_reports_and_stops() {
    for class in ["[a-z]", "[a-z=]"] {
        let bank = (0..64)
            .map(|i| format!("token{i:03}={class}{{2,4}}").into_bytes())
            .collect();
        check(
            bank,
            false,
            b"token001=aaaaatoken063=aa!token000===token027=abcdef",
        );
    }
    let bank = ["a=", "aaaa=", "b=", "cd="].map(|word| format!("{word}[a-z]{{2,4}}").into_bytes());
    check(bank.into(), false, b"aaaa=abcd!b=aa!cd=aaa");
}

#[test]
fn unsupported_syntax_and_flags_defer_to_general_parser() {
    for expr in [
        "",
        "foo[x]{}",
        "foo[x]{0}",
        "foo[x]{12,1}",
        "foo[x]{1,}",
        "foo[x]{1,,2}",
        "foo[x]{001}",
        "foo[x]{32768}",
        "foo[Z-A]{3}",
        "foo[[:word:]]{3}",
        "foo[.-.]{3}",
        "foo[=-=]{3}",
        "foo[^A]{1}",
        "foo[\\w]{3}",
        "foo[x]{3}$",
        "foo[x]{3}?",
        "foo[x]{2,3}",
        "foo|bar",
        "foo\0",
        "α",
        "(*UTF8)foo",
    ] {
        let patterns = patterns([expr.as_bytes().to_vec()]);
        assert!(Plan::compile(&patterns, false).is_none(), "{expr}");
    }
    let mut inputs = patterns([b"abc".to_vec()]);
    for flag in [
        Flag::CASELESS,
        Flag::UTF8,
        Flag::SINGLEMATCH,
        Flag::QUIET,
        Flag::SOM_LEFTMOST,
    ] {
        inputs[0].flags = flag;
        assert!(Plan::compile(&inputs, false).is_none());
    }
}

#[test]
fn every_direct_ascii_range_accepts_exactly_the_same_bytes() {
    let input: Vec<_> = (0..=255u8)
        .flat_map(|byte| [b'k', b'=', byte, byte, b'\n'])
        .collect();
    let collect = |db: &CompiledDatabase| {
        let mut hits = Vec::new();
        db.scanner().scan(&input, |id, from, to, flags| {
            hits.push((id, from, to, flags));
            Scan::Continue
        });
        hits
    };
    for lo in 1..=127u8 {
        for hi in lo..=127u8 {
            let expr = format!("k=[{}-{}]{{2}}", char::from(lo), char::from(hi));
            let rules = patterns([expr.as_bytes().to_vec()]);
            if Plan::compile(&rules, false).is_none() {
                continue;
            }
            let general = CompiledDatabase(
                Program::build_general(rules.clone(), ScanMode::BLOCK, vec![], false, true)
                    .unwrap_or_else(|e| panic!("{expr} failed {e:?}")),
            );
            let db = CompiledDatabase::compile(rules, vec![], ScanMode::BLOCK, false).unwrap();
            let copy = CompiledDatabase::deserialize(&db.serialize()).unwrap();
            let expected = collect(&general);
            assert_eq!(expected.len(), usize::from(hi - lo + 1), "{expr}");
            assert_eq!(collect(&db), expected, "{expr}");
            assert_eq!(collect(&copy), expected, "{expr}");
        }
    }
}

#[test]
fn shared_tail_requires_independent_triggers() {
    let input = b"token000=abcq; name105=qqqqq! token004=abcde!#token127=qqqqqqqqqq";
    for left in ["token@=", "(?:name@|token@)="] {
        for suffix in ["[a-z]{2,5}(?:!|q+)[;#]?", "[a-z]*"] {
            let words = (0..128)
                .map(|i| {
                    format!("{left}{suffix}")
                        .replace('@', &format!("{i:03}"))
                        .into_bytes()
                })
                .collect();
            check(words, false, input);
        }
    }

    for tail in [
        "[a-z]{2,6}|token000=[a-z]+",
        "[=a-z]*",
        "[a-z]*$",
        "[a-z]+\\b",
    ] {
        let inputs = patterns((0..128).map(|i| format!("token{i:03}={tail}").into_bytes()));
        assert!(Plan::compile(&inputs, false).is_none(), "{tail}");
    }
    let mut bank = patterns((0..128).map(|i| format!("token{i:03}=[a-z]*").into_bytes()));
    for last in [
        "token007=",
        "007=",
        "other",
        "(?:name|token|)=",
        "(?:abc|x.y)=",
        "(?:a|b)?=",
        "a\\d=",
    ] {
        bank[127].expression = format!("{last}[a-z]*").into_bytes();
        assert!(Plan::compile(&bank, false).is_none(), "{last}");
    }
    bank[127].expression = b"token999=[a-z]*".to_vec();
    bank[127].flags = Flag::CASELESS;
    assert!(Plan::compile(&bank, false).is_none());
}

#[test]
fn repeated_block_workers_keep_no_cross_block_reports() {
    for suffix in ["", "[a-z]{2,6}"] {
        let keys = patterns((0..64).map(|i| format!("entry{i:03}={suffix}").into_bytes()));
        let direct = CompiledDatabase::compile(keys, vec![], ScanMode::BLOCK, false).unwrap();
        let copy = CompiledDatabase::deserialize(&direct.serialize()).unwrap();
        let expected = if suffix.is_empty() {
            vec![(126, 9)]
        } else {
            vec![(126, 11), (126, 12)]
        };
        for db in [&direct, &copy] {
            for _ in 0..2 {
                let mut worker = db.scanner();
                if suffix.is_empty() {
                    assert!(worker.scratch.state.is_none());
                }
                worker.scan(b"entry0", |_, _, _, _| unreachable!());
                worker.scan(b"63=abc", |_, _, _, _| unreachable!());
                assert!(matches!(
                    worker.scan(b"entry063=abc", |_, _, _, _| Scan::Terminate),
                    Scan::Terminate
                ));
                let mut hits = Vec::new();
                worker.scan(b"entry063=abc", |id, _, end, _| {
                    hits.push((id, end));
                    Scan::Continue
                });
                assert_eq!(hits, expected);
            }
        }
    }
}
