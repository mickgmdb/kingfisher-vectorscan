//! Deterministic comparisons against the native extended-pattern compiler.
//! Use a local native build with HYPERSCAN_ROOT and enable both backends.
#![cfg(all(feature = "native", feature = "rust"))]

use kingfisher_vectorscan::{
    rust::{CompiledDatabase, Ext},
    Flag, Pattern, Scan, ScanMode,
};
#[path = "support/native.rs"]
mod native;
#[path = "extended/report_order.rs"]
mod report_order;
use native::{Native, Rule};

fn corpus() -> Vec<Vec<u8>> {
    let mut samples = [
        "",
        "a",
        "ab",
        "aba",
        "aaba",
        "abc",
        "abc\n",
        "ABC\r\nabc",
        "aabbcc",
        "\0abc\0ABC\n",
        "a\na\n\n",
        "abcaabcbcab",
        "☕éΩ漢e\u{301}Σςσ",
        "α12-３x🦀æ",
        "abc123 ABCxyz abbbbbc",
        "abcabcabcabc",
        "0000-01-02 99:14",
        "a...bc",
        "a \tb \nc",
        "kitten sitting kiten skitten bitten mittens",
        "a.c\nfoo@bar.com\n",
        "alpha=42; beta=020; gamma=7\n",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect::<Vec<_>>();
    let alphabet = b"aaabbbcABCXYZ-_.0123\r\n\t!\0";
    let mut state = 0x6c62_272e_07bb_0142u64;
    for len in [
        1, 2, 3, 4, 5, 6, 7, 8, 12, 15, 16, 17, 23, 31, 32, 33, 47, 63, 64, 65, 127, 128, 129, 255,
    ] {
        let mut buf = Vec::new();
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            buf.push(alphabet[(state % alphabet.len() as u64) as usize]);
        }
        samples.push(buf);
    }
    samples
}

fn rust_compile(rules: &[Rule<'_>], mode: ScanMode) -> Result<CompiledDatabase, (String, i32)> {
    let ids: Vec<_> = (1..=rules.len() as u32).collect();
    rust_compile_ids(rules, &ids, mode)
}

fn rust_compile_ids(
    rules: &[Rule<'_>],
    ids: &[u32],
    mode: ScanMode,
) -> Result<CompiledDatabase, (String, i32)> {
    assert_eq!(rules.len(), ids.len());
    let patterns = rules
        .iter()
        .zip(ids)
        .map(|(&(s, f, _), &id)| Pattern::new(s.as_bytes().to_vec(), f, Some(id)))
        .collect();
    let ext = rules.iter().map(|r| r.2).collect();
    CompiledDatabase::compile(patterns, ext, mode, false).map_err(|e| match e {
        kingfisher_vectorscan::Error::HyperscanCompile(msg, index) => (msg, index),
        _ => panic!("unexpected compile failure {e:?}"),
    })
}

fn compare(rules: &[Rule<'_>], inputs: &[Vec<u8>], mode: ScanMode) -> Result<(), String> {
    let ids: Vec<_> = (1..=rules.len() as u32).collect();
    compare_ids(rules, &ids, inputs, mode)
}

fn compare_ids(
    rules: &[Rule<'_>],
    ids: &[u32],
    inputs: &[Vec<u8>],
    mode: ScanMode,
) -> Result<(), String> {
    let mut native =
        Native::compile_ids(rules, ids, mode).map_err(|e| format!("native rejected {e:?}"))?;
    let db = rust_compile_ids(rules, ids, mode).map_err(|e| format!("Rust rejected {e:?}"))?;
    let mut scanner = db.scanner();
    for (index, data) in inputs.iter().enumerate() {
        let mut chunks = Vec::new();
        if mode == ScanMode::BLOCK {
            chunks.push(data.as_slice())
        } else {
            chunks.push(&data[..0]);
            chunks.extend(data.chunks([1, 2, 3, 7, 16, 31][index % 6]));
            chunks.push(&data[data.len()..]);
        }
        let expected = native.scan(&chunks, mode);
        let mut actual = Vec::new();
        scanner.reset();
        let mut record = |id, from, to, flags| {
            actual.push((id, from, to, flags));
            Scan::Continue
        };
        for part in chunks {
            scanner.scan(part, &mut record);
        }
        if mode != ScanMode::BLOCK {
            scanner.finish(&mut record);
        }
        // Same-end callbacks and deferred final assertions may arrive in a
        // different order. Keep duplicates, start offsets and callback flags.
        actual.sort_unstable();
        if actual != expected {
            let i = actual
                .iter()
                .zip(&expected)
                .take_while(|(x, y)| x == y)
                .count();
            return Err(format!(
                "input {index} {data:?}, first diff at {i}: native {:?}, Rust {:?}",
                expected.get(i),
                actual.get(i)
            ));
        }
    }
    Ok(())
}

fn sweep(groups: &[Vec<Rule<'_>>], inputs: &[Vec<u8>]) {
    let mut failures = Vec::new();
    for mode in [
        ScanMode::BLOCK,
        ScanMode::VECTORED,
        ScanMode::STREAM | ScanMode::SOM_LARGE,
    ] {
        for rules in groups {
            if let Err(e) = compare(rules, inputs, mode) {
                failures.push(format!("{mode:?} {rules:?} {e}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} failures\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn combination_exhaustion_at_stream_boundaries() {
    let q = Flag::QUIET;
    let s = Flag::SINGLEMATCH;
    let c = Flag::COMBINATION;
    let any = Ext::default();
    let bounded = Ext {
        max_offset: Some(4),
        ..any
    };
    let late = Ext {
        min_offset: 3,
        ..any
    };
    let mut inputs = Vec::new();
    for input in [
        "",
        "a",
        "b",
        "ab",
        "ba",
        "xx",
        "xxx",
        "xxxx",
        "xxxxx",
        "ababa",
        "aaaaa",
        "aaaab",
        "aaaabx",
        "aabxx",
        "xbaxxx",
        "ba\naaab\na\n",
        "bbb",
        "bbbbbb",
        "xbbb",
        "ab\nx",
        "axxxb",
        "abxxx",
    ] {
        // Exercise each input with all six chunk sizes in compare().
        inputs.extend(std::iter::repeat_n(input.as_bytes().to_vec(), 6));
    }
    let mut groups = Vec::new();
    for (left, right) in [
        (("a", q | s, any), ("b", q | s, any)),
        (("a", s, any), ("b", s, any)),
        (("a", q | s, late), ("b", q | s, any)),
        (("a", q | s, any), ("b", q, bounded)),
        (("a.", q | s, any), ("ab", q, bounded)),
        (("ab", q | s, any), ("b", q, bounded)),
        (("^a", q, any), ("b", q, bounded)),
        (("^a", q, any), ("^b+", q, any)),
        (("^a", q, any), ("b.*c", q, bounded)),
        (("^a.*b", q, any), ("^b", q, any)),
        (("^a.*b", q | s, any), ("b.*c", q, bounded)),
        (("^a.*bb", q | s, any), ("b.*c", q, bounded)),
        (("^a.*b", q, bounded), ("^b.*c", q, any)),
        (("^a[ab]{2,4}", q | s, any), ("^bb", q | s, any)),
    ] {
        groups.push(vec![
            left,
            right,
            ("!1", c, any),
            ("!2", c, any),
            ("1|2", c, any),
            ("1&!2", c, any),
            ("1&2", c, any),
            ("!1&!2", c, late),
        ]);
    }
    sweep(&groups, &inputs);
}

#[test]
fn unicode_som_runs_with_large_property_sets() {
    // Native SOM compilation can run out of graph space on these Unicode
    // properties. Test exact events independently in that case, while
    // requiring a raw callback comparison whenever both programs build.
    let som = Flag::SOM_LEFTMOST | Flag::UTF8;
    let ucp = som | Flag::UCP;
    let text = "aβ漢!🦀".as_bytes();
    for (expr, positive, property) in [
        (r"\w+", true, false),
        (r"\W+", false, false),
        (r"[^\w]+", false, false),
        (r"[[:word:]]+", true, false),
        (r"\p{Xan}+", true, true),
        (r"\P{Xan}+", false, true),
    ] {
        for flags in [som, ucp, ucp | Flag::CASELESS | Flag::MULTILINE] {
            if !property && flags == som {
                continue;
            }
            let rules = [(expr, flags, Ext::default())];
            for mode in [
                ScanMode::BLOCK,
                ScanMode::VECTORED,
                ScanMode::STREAM | ScanMode::SOM_LARGE,
            ] {
                let expected = if positive {
                    vec![(1, 0, 1, 0), (1, 0, 3, 0), (1, 0, 6, 0)]
                } else {
                    vec![(1, 6, 7, 0), (1, 6, 11, 0)]
                };
                let parts: Vec<_> = text
                    .chunks(if mode == ScanMode::BLOCK {
                        text.len()
                    } else {
                        1
                    })
                    .collect();
                match Native::compile(&rules, mode) {
                    Ok(mut native) => assert_eq!(native.scan(&parts, mode), expected),
                    Err(e) => assert_eq!(e, ("Pattern is too large.".to_owned(), 0)),
                }
                let db = rust_compile(&rules, mode).unwrap();
                let mut scanner = db.scanner();
                let mut hits = Vec::new();
                let mut record = |id, from, end, flags| {
                    hits.push((id, from, end, flags));
                    Scan::Continue
                };
                for part in parts {
                    scanner.scan(part, &mut record);
                }
                if mode != ScanMode::BLOCK {
                    scanner.finish(record);
                }
                assert_eq!(hits, expected, "{expr} {flags:?} {mode:?}");
            }
        }
    }
}

#[test]
fn offset_and_length_windows() {
    let mut groups = Vec::new();
    for &(s, maxlen) in &[
        ("abc", 3),
        ("a+b?", 12),
        ("abc|bc", 3),
        ("[a-c]{2,8}", 8),
        ("(?:ab|b)+c", 12),
        ("a.*?c", 12),
        ("a.{1,6}c", 8),
        ("a+[bc]$", 12),
    ] {
        for ext in [
            Ext {
                min_offset: 5,
                ..Ext::default()
            },
            Ext {
                max_offset: Some(8),
                ..Ext::default()
            },
            Ext {
                min_offset: 3,
                max_offset: Some(15),
                min_length: 3,
                ..Ext::default()
            },
            Ext {
                min_length: maxlen,
                ..Ext::default()
            },
        ] {
            groups.push(vec![(s, Flag::CASELESS, ext)]);
        }
    }
    sweep(&groups, &corpus());
}

#[test]
fn edit_and_hamming_distances() {
    let mut groups = Vec::new();
    for s in [
        "abc",
        "kitten",
        "a[bc]c",
        "a.c",
        "a{2,4}b",
        "ab+c",
        "(?:abc|bac)",
        "[a-z]{4}",
        "(?:ab){2}",
    ] {
        for ext in [
            Ext {
                edit_distance: 1,
                ..Ext::default()
            },
            Ext {
                hamming_distance: 1,
                ..Ext::default()
            },
            Ext {
                edit_distance: 2,
                min_offset: 4,
                max_offset: Some(25),
                ..Ext::default()
            },
            Ext {
                hamming_distance: 2,
                min_length: 3,
                ..Ext::default()
            },
        ] {
            groups.push(vec![(s, Flag::CASELESS, ext)]);
        }
    }
    sweep(&groups, &corpus());
}

#[test]
fn extended_mode_whitespace() {
    let utf = Flag::UTF8;
    let d = Ext::default();
    let rules = vec![
        ("(?x) a \u{a0} b", utf | Flag::SOM_LEFTMOST, d),
        ("(?ix:a \u{2009}+ b)", utf | Flag::UCP, d),
        ("(?x)\u{85}", utf, d),
        ("(*UTF8)(?x:a \u{3000} b)", Flag::empty(), d),
        ("(?x:a (?-x: ) \u{2028})b", utf, d),
        ("(?x)a # \u{1680}\n b", utf, d),
        ("(?x)a [ \u{a0}] b", utf, d),
        ("(?x)a\\\x0bb", Flag::empty(), d),
    ];
    let mut inputs = Vec::new();
    for input in [
        "ab a b a\u{a0}b a\x0bb",
        "a\u{85}b A\u{2009}\u{2009}B",
        "a\u{3000}b a \u{2028}b",
    ] {
        // Exercise all six chunk sizes, including splits inside a scalar.
        inputs.extend(std::iter::repeat_n(input.as_bytes().to_vec(), 6));
    }
    sweep(&[rules], &inputs);
}

#[test]
fn quoted_class_ranges() {
    let d = Ext::default();
    let rules = vec![
        (r"[\Qab\E-e]", Flag::empty(), d),
        (r"[a-\Qcf\E-j]", Flag::SOM_LEFTMOST, d),
        (r"[\Qαβ\E-γ]", Flag::UTF8, d),
        (r"(?ix:[\Q#a\E-z])", Flag::UTF8, d),
        (r"(?-i:[\Qab\E-\Qfg\E-z])", Flag::CASELESS, d),
        (r"(?x)[\Q\E]#]", Flag::empty(), d),
        (r"[\Q\E]-a]", Flag::empty(), d),
        (r"(?x)\Qab #[]\E+", Flag::empty(), d),
    ];
    let data = "-abcdf#μγαβKKſz ab #[]]".as_bytes();
    let inputs = vec![data.to_vec(); 6];
    sweep(&[rules], &inputs);
}

#[test]
fn mixed_flags_and_boundaries() {
    let d = Ext::default();
    let f = Flag::empty();
    let som = Flag::SOM_LEFTMOST;
    let u = Flag::UCP | Flag::UTF8;
    let groups = vec![
        vec![
            (r"(?i:ab)c", som, d),
            (r"^a.*?$", Flag::MULTILINE, d),
            (r"\b[A-Za-z_]+\b", f, d),
            (r"\x00.", Flag::DOTALL, d),
        ],
        vec![
            (r"a.*?c", Flag::DOTALL | som, d),
            ("a|aa", som, d),
            ("a+b+", Flag::CASELESS | Flag::SINGLEMATCH, d),
        ],
        vec![
            (r"\p{L}+", u, d),
            (r"\d+", u | som, d),
            ("σ", u | Flag::CASELESS, d),
            (r"\w+", u, d),
        ],
        vec![
            (r"\A\w+\z", f, d),
            (r"\B", Flag::ALLOWEMPTY, d),
            (r"\b", Flag::ALLOWEMPTY, d),
            (r"\Z", Flag::ALLOWEMPTY, d),
        ],
        vec![
            (r"(?i)abc", Flag::QUIET, d),
            (r"\d{2}", Flag::QUIET, d),
            ("1 & !2", Flag::COMBINATION, d),
            ("1 | 2", Flag::COMBINATION, d),
        ],
        vec![
            (
                "abc",
                f,
                Ext {
                    edit_distance: 1,
                    ..d
                },
            ),
            ("abc", Flag::CASELESS, Ext { min_offset: 4, ..d }),
            ("a{1,3}b", som, d),
            (
                "b.c",
                f,
                Ext {
                    hamming_distance: 1,
                    ..d
                },
            ),
        ],
        vec![
            (r"[[:alpha:]]+", f, d),
            ("(?x) a \\#? b # comment\n", f, d),
            (r"\Q.\E", som, d),
            (r"[\x00-\x1f]+", som, d),
        ],
    ];
    sweep(&groups, &corpus());
}

#[test]
fn arbitrary_bytes_and_high_escapes() {
    let mut data = corpus();
    data.push((0..=255u8).collect());
    data.push((0..=255u8).rev().collect());
    data.push(vec![0xff, 0x80, 0xfe, 0x7f, 0, 0xff, 0, 0xfe, 0x80]);
    let groups = [
        r"\xFF",
        r"\377",
        r"\x{80}",
        r"[\x80-\xff]",
        r"[^\x00-\x7f]+",
        r"\x00.",
        r"[[:cntrl:]]",
        r"\x7f\x80",
        // One low nibble per high nibble requires the full Truffle table.
        r"[\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xff]",
        r"\C+",
    ]
    .iter()
    .map(|&pattern| vec![(pattern, Flag::SOM_LEFTMOST, Ext::default())])
    .collect::<Vec<_>>();
    sweep(&groups, &data);
}

#[test]
fn grammar_and_diagnostics() {
    let mut data = corpus();
    data.push(
        "\u{d7fe}\u{d7ff}\u{e000}\u{e001}\u{10ffff}"
            .as_bytes()
            .to_vec(),
    );
    data.push((0..=255u8).collect());
    #[rustfmt::skip]
    let strings = [
        // Unicode categories with no scalar or byte representation
        r"(*UTF8)[\p{Cs}]", r"(*UTF8)[^\P{Cs}]", r"(*UTF8)[a\p{Cs}]", r"(*UTF8)[\P{Cs}]",
        r"(*UTF8)[^\p{Cs}]", r"(*UTF8)\p{Cs}+", r"(*UTF8)[\p{Cs}]+", r"(*UTF8)\p{Cs}",
        r"(*UTF8)\P{Cs}", r"(*UTF8)\p{Cs}|a", r"\p{Greek}|a", r"\p{Greek}?a", r"a|\p{Greek}",
        r"(?:a|\p{Greek})+b", r"[a\p{Greek}]", r"\p{Greek}+a", r"\p{Greek}*a", r"\p{Greek}?",
        r"\p{Cs}?b",
        r"(*UTF8)\x{d800}", r"(*UTF8)\x{dfff}", r"(*UTF8)\o{154000}",
        r"(*UTF8)\x{10ffff}", r"(*UTF8)\x{110000}", r"\x{d800}", r"\o{154000}",
        r"(*UTF8)[\x{d7ff}-\x{d800}]", r"(*UTF8)[\x{dfff}-\x{e000}]",
        r"(*UTF8)[\x{d800}-\x{d802}]", r"(*UTF8)[\x{d802}-\x{d800}]",
        r"(*UTF8)[^\x{dfff}-\x{e000}]", r"(*UTF8)[\x{d7ff}-\x{e000}]",
        // Range endpoints and ambiguous hyphens
        r"[a--z]", r"[a---z]", r"[-a--z]", r"[a-z--a-z]", r"[a-z--]", r"[a-z--a]", r"[--x]",
        r"[--a]", r"[---]", r"[a--]", r"[--]", r"[---z]", r"[a-z-z]", r"[a-z]-", r"[z-a]",
        r"[a-b-d-e]", r"[a--0]", r"[-a-b]", r"[a\-\-b]", r"[\x2d-0]", r"[\xFF-\x00]", r"[0-9--a]",
        r"[a-z--:]", r"[a-z---:]", r"[a-z--.]", r"[a-z--!]",
        // Absolute, relative and named references
        r"(a)\g{1}", r"(a)\g{-1}", r"\g0", r"\g1", r"\g{0}", r"\g{-1}", r"\g{-2}", r"\g{1234}",
        r"\g{foo}", r"\g{1foo}", r"\g{+1}", r"\g<-1>", r"\k<1>", r"\k{1}", r"\g-1",
        // Unicode properties and PCRE spellings
        r"\p{Bad}", r"\p{Unknown}", r"\p{Grek}", r"\p{alpha}", r"\p{Lll}", r"\p{^lower}", r"\p{1}",
        r"\p{^}", r"\p{}", r"\p{X}", r"\p{LC}", r"\pL", r"\pX", r"\P{Cs}", r"[\p{Cs}a]",
        r"\p{Cs}|a", r"\p{ASCII}", r"\p{Adlam}", r"\p{Xan}", r"\p{Uppercase_Letter}",
        r"\p{Script:Greek}", r"\p{L}", r"\p{Xps}", r"\p{Greek}", r"\p{Script=Greek}", r"\p{Lu}",
        r"\P{Any}", r"\p{Any}", r"\p{Word}", r"\p{Xwd}", r"\p{Xsp}", r"\p{Cn}", r"\p{Cs}",
        r"\p{L&}", r"\p{Lowercase}", r"\p{Nd}", r"\p{L+}",
        // Quotes, comments and bracket classes
        r"(?x) a # trailing comment", r"(?i)\Q\Eabc", r"(?x) A \ B", r"[\Qab\E]", r"[\[]", r"[[]",
        r"[\]]", r"[]a]", r"[^]ab]", r"[a-z&&b]", r"[a&&b]", r"[a--b]", r"[a-b-c]", r"[a~~b]",
        r"[a-z--0]", r"[a-\d]", r"[a-\w]", r"[\d-a]", r"[.]", r"[=]", r"[[.x.]]", r"[[=a=]]",
        r"[[:word:]]", r"[[:punct:]]", r"[[:ascii:]]", r"[[:xdigit:]]", r"[[:blank:]]",
        r"[[:^word:]]",
        // Mode switches and escape sequences
        r"(?i)\x80", r"(?i)[a-z]", r"(?i)[^a-z]", r"(?s).", r"(?x:a(?-x: )b)", r"\x", r"\x1",
        r"\xGG", r"\x{123}", r"\x{}", r"\x{0f}", r"\777", r"\400", r"\08", r"\018", r"\00",
        r"\012", r"\123", r"\128", r"[\123-\177]", r"\o{141}", r"\o{777}", r"(?s)\R", r"\N",
        r"\N{U+0041}", r"\h", r"\v", r"\V", r"\H", r"\s", r"\S", r"\d", r"\D", r"\w", r"\W", r"\C",
        r"\X", r"\g{1}", r"\k<abc>", r"\c?", r"\cA", r"\c@", r"\c1", r"\c_", r"\c[", r"\E", r"\a",
        r"\e", r"\f", r"\q", r"\K", r"\G", r"\L", r"\l", r"\u0041", r"\U", r"\z", r"\Z",
        // Capture names, groups, repetitions and modifiers
        r"(?<__kfv_eod>a)", r"(?<__kfv_utf8_nonword>xyz)", r"(?P<Name_1>a)", r"(?<abc>d)",
        r"(?P<1foo>a)", r"(?'abc'abc)", r"(?<abc>a)(?<abc>b)", r"(?<__kfv_abc>c)", r"(?:a|b)+",
        r"((?!ab)cd)", r"a(?#a)b", r"a(?s)b", r"(?x) a {2}", r"(?m)abc$", r"(?x)a{2, 4}",
        r"a{1,2}?", r"a{}b", r"a{,}", r"a{,3}", r"a{0}", r"a{00}", r"a{0,}", r"a{,0}", r"a{00,00}",
        r"a{010}", r"ab{0,0}c", r"(?i-s)a", r"(?a)ab", r"(?U)abc", r"(?n)abc",
        // Leading control verbs
        r"(*UCP)\w", r"(*UTF)\w", r"(*UTF8)\w", r"(*UTF8)(*UCP)\w",
    ];
    for s in strings {
        let flags = if s.starts_with("(*UTF") {
            Flag::UTF8
        } else {
            Flag::empty()
        };
        let rules = [(s, flags, Ext::default())];
        let native = Native::compile(&rules, ScanMode::BLOCK).err();
        let port = rust_compile(&rules, ScanMode::BLOCK).err();
        assert_eq!(port, native, "diagnostics for {s:?}");
        if native.is_none() {
            let inputs = if flags.is_empty() {
                &data[..]
            } else {
                &data[..data.len() - 1]
            };
            if let Err(e) = compare(&rules, inputs, ScanMode::BLOCK) {
                panic!("scanning {s:?}: {e}");
            }
        }
    }
}

#[test]
fn terminal_multiline_dollar() {
    let d = Ext::default();
    let mut groups = Vec::new();
    for expr in [
        r"abc$",
        r"^a.*?$",
        r"abc(?:$)",
        r"abc$|bc$",
        r"a(?m:bc$)",
        r"a(?-m:bc$)",
        r"abc\Z",
        r"abc\z",
    ] {
        for flags in [
            Flag::empty(),
            Flag::UTF8 | Flag::UCP,
            Flag::SOM_LEFTMOST,
            Flag::SINGLEMATCH,
        ] {
            groups.push(vec![
                (expr, Flag::MULTILINE | flags, d),
                ("abc", Flag::SOM_LEFTMOST, d),
            ]);
        }
    }
    let inputs = [
        b"abc\n".as_slice(),
        b"abc\nabc\n",
        b"abc\nzz\nabc\n",
        b"abc",
        b"abc\nx",
        b"\nabc\n",
    ]
    .map(<[u8]>::to_vec);
    sweep(&groups, &inputs);
}

#[test]
fn invalid_extended_parameters() {
    let d = Ext::default();
    let f = Flag::empty();
    for (s, flags, ext) in [
        (
            "abc",
            f,
            Ext {
                min_offset: 9,
                max_offset: Some(8),
                ..d
            },
        ),
        (
            "abc",
            f,
            Ext {
                min_length: 8,
                max_offset: Some(7),
                ..d
            },
        ),
        (
            "abc",
            f,
            Ext {
                edit_distance: 1,
                hamming_distance: 1,
                ..d
            },
        ),
        ("abc", f, Ext { min_length: 4, ..d }),
        (
            "abc",
            f,
            Ext {
                max_offset: Some(2),
                ..d
            },
        ),
        (
            "abc",
            Flag::UTF8,
            Ext {
                edit_distance: 1,
                ..d
            },
        ),
        (
            "abc",
            Flag::UTF8,
            Ext {
                hamming_distance: 1,
                ..d
            },
        ),
        (
            "abc",
            f,
            Ext {
                edit_distance: 3,
                ..d
            },
        ),
        (
            "abc",
            f,
            Ext {
                edit_distance: 17,
                ..d
            },
        ),
        (
            r"\babc",
            f,
            Ext {
                edit_distance: 1,
                ..d
            },
        ),
    ] {
        let rules = [("control", f, d), (s, flags, ext)];
        let expected = Native::compile(&rules, ScanMode::BLOCK).err();
        let actual = rust_compile(&rules, ScanMode::BLOCK).err();
        assert_eq!(actual, expected, "{rules:?}");
        assert!(expected.is_some(), "{rules:?}");
    }
}

#[test]
fn leftmost_approximate_anchors() {
    let mut groups = Vec::new();
    for (s, distance) in [(r"^test$", 1), (r"^(012)*test$", 1), (r"abc|def$", 2)] {
        for ext in [
            Ext {
                edit_distance: distance,
                ..Ext::default()
            },
            Ext {
                hamming_distance: distance,
                ..Ext::default()
            },
        ] {
            groups.push(vec![(
                s,
                Flag::MULTILINE | Flag::DOTALL | Flag::SOM_LEFTMOST,
                ext,
            )]);
        }
    }
    let mut inputs = corpus();
    for s in [
        "foodefoo\n",
        "test",
        "test\n",
        "012test",
        "012test\n",
        "tost",
        "x\ntest",
        "013013test",
    ] {
        inputs.push(s.as_bytes().to_vec());
    }
    sweep(&groups, &inputs);
}

#[test]
fn approximate_anchors() {
    let mut groups = Vec::new();
    let mut inputs = corpus();
    for s in [
        "test",
        "test\n",
        "012tests",
        "013013test",
        "zztost",
        "zztest",
        "xabc",
        "xxxabc",
        "x\nabc\n",
        "aabc\na",
        "aaaacb",
        "foodee",
        "foodefoo\n",
    ] {
        inputs.push(s.as_bytes().to_vec());
    }
    for s in [
        r"^test$",
        r"^(012)*test$",
        r"^abc",
        r"abc$",
        r"abc|def$",
        r"[^k]{3}$",
        r"abc\z",
    ] {
        for flags in [Flag::MULTILINE, Flag::empty()] {
            for distance in 1..=2 {
                for ext in [
                    Ext {
                        edit_distance: distance,
                        ..Ext::default()
                    },
                    Ext {
                        hamming_distance: distance,
                        ..Ext::default()
                    },
                ] {
                    groups.push(vec![(s, flags, ext)]);
                }
            }
        }
    }
    sweep(&groups, &inputs);
}

#[test]
fn unicode_case_and_property_tables() {
    let d = Ext::default();
    let u = Flag::UTF8 | Flag::UCP;
    let i = Flag::CASELESS;
    let groups = [
        vec![
            (r"[A\p{Ll}]", i, d),
            (r"[a\p{Lu}]", i, d),
            (r"[A-Z\p{P}]", i, d),
            (r"\P{Zp}", i, d),
        ],
        vec![
            (r"[\p{Ll}1]", u | i, d),
            (r"[\p{Lu}1]", u | i, d),
            (r"[[:lower:]]", u | i, d),
            (r"\p{L&}", u | i, d),
            (r"\P{Lo}", u | i, d),
        ],
        vec![
            (r"\p{C}", u, d),
            (r"\p{Common}", u, d),
            (r"\p{Xwd}", u, d),
            (r"\p{Xsp}", u, d),
            (r"\p{L}", u, d),
        ],
        vec![
            (r"[[:graph:]]", u, d),
            (r"[[:print:]]", u, d),
            (r"[[:punct:]]", u, d),
        ],
        vec![
            (r"[[:word:].]", Flag::UTF8 | i, d),
            (r"[\w.]", Flag::UTF8 | i, d),
            (r"[k-s]", Flag::UTF8 | i, d),
            (r"(?i:k)(?-i:s)", Flag::UTF8, d),
            ("Ꭰ", Flag::UTF8 | i, d),
            ("𞤀", Flag::UTF8 | i, d),
        ],
        vec![
            (r"foo\b", u | Flag::PREFILTER, d),
            (r"\Bfoo", u | Flag::PREFILTER, d),
            (r"\b﹎", u | Flag::PREFILTER, d),
        ],
    ];
    let inputs = [
        "Xx Aa Ks Ks ſS 123! Ää ςΣσ Σσ",
        "\u{1e900}\u{1e922}\u{13a0}\u{ab70}\u{1f980}",
        "foo﹎foo\u{200d}foo",
        "﹎ôfooô﹎",
        "a\u{180e}\u{2028}\u{2029}\u{2066}\u{2069}\u{061c}",
        "\n\u{a0}\t\u{85}\u{2000}",
    ]
    .map(|s| s.as_bytes().to_vec());
    sweep(&groups, &inputs);
}

#[test]
fn guarded_accepts_on_resumed_writes() {
    let d = Ext::default();
    let mut groups = Vec::new();
    for expr in [
        r"foo($)?",
        r"foo(\z|)",
        r"foo.*($|)",
        r"(?m:foo$)|foo",
        r"foo|foo\b",
        r"foo(\b)?",
        r"^S((a?)(\B))*",
        r"\b.*\B",
        r"\B.*\b",
        r"(b.|cbd|[dbd]$)",
    ] {
        for flags in [Flag::empty(), Flag::SOM_LEFTMOST, Flag::SINGLEMATCH] {
            groups.push(vec![(expr, Flag::DOTALL | flags, d)]);
        }
    }
    // An unordered expression can choose either of two endpoints under
    // SINGLEMATCH. Compare its complete event set with and without SOM.
    for flags in [Flag::empty(), Flag::SOM_LEFTMOST] {
        groups.push(vec![(r"X((\B)|e)+", flags, d)]);
    }
    for expr in [
        r"(^a|\b)",
        r"((\b|a){2,})+",
        r"(?m:^.?)",
        r"(?m:foo|$)",
        r"(?m:(foo$)?)",
        r"(?m:a*|$)",
    ] {
        groups.push(vec![(expr, Flag::ALLOWEMPTY | Flag::DOTALL, d)]);
    }
    let inputs = [
        "foo\nfoo\n",
        "foo",
        "foo\n",
        "foo\n\n",
        "Xeeee",
        "aaa",
        "Saaa",
        "Sa",
        "Se",
        "a",
        "bb",
        "cbd",
        "\na",
        "aaa!",
        "!aaa~a",
        "",
        "Xee\0e",
        "foo\nbar\nfoo",
        "foo!fooX",
    ]
    .map(|s| s.as_bytes().to_vec());
    sweep(&groups, &inputs);
}

#[test]
fn large_counted_repeats_across_words_and_writes() {
    let mut inputs = vec![vec![], b"ab\n".repeat(31), b"aaabbb!\0".repeat(70)];
    for n in [63, 64, 65, 127, 128, 129, 255, 256, 511, 512, 513] {
        inputs.push(
            format!(
                "a{}b{}a{}\n",
                "a".repeat(n),
                "b".repeat(n),
                "ab".repeat(n / 3)
            )
            .into_bytes(),
        );
    }
    let mut groups = Vec::new();
    for expr in [
        r"a{63,65}b",
        r"a{127}.*b\b",
        r"a{128,}b",
        r"a{129}a?\Z",
        r"a{512}b|b{255}c|bb+a",
        r"^(?:ab){1,128}",
        r"(?s:.*a{511})$",
    ] {
        for flags in [Flag::empty(), Flag::SOM_LEFTMOST] {
            groups.push(vec![(expr, flags, Ext::default())]);
        }
    }
    // The native compiler has a lower expansion limit for SOM with
    // variable-width repeats. Exercise both sides up to that limit.
    for (full, som) in [
        (r"b[ab]{1,255}a\z", r"b[ab]{1,15}a\z"),
        (r"[ab]{256}b{1,263}a", r"[ab]{15}b{1,9}a"),
        (r"a[ab]{1,129}(?:ba|ab)", r"a[ab]{1,9}(?:ba|ab)"),
        (r"(ab){1,64}b?", r"(ab){1,10}b?"),
    ] {
        groups.push(vec![(full, Flag::empty(), Ext::default())]);
        groups.push(vec![(som, Flag::SOM_LEFTMOST, Ext::default())]);
    }
    sweep(&groups, &inputs);
}

#[test]
fn variable_width_groups_across_class_and_literal_boundaries() {
    let expressions: Vec<String> = (0..48)
        .map(|i| format!(r"[a-z0-9]{{{},{}}}token{i:02}(?:,|\b)", 8 + i, 10 + i))
        .collect();
    let mut rules: Vec<_> = expressions
        .iter()
        .map(|s| (s.as_str(), Flag::SOM_LEFTMOST, Ext::default()))
        .collect();
    // Include a nonliteral path whose starts must survive literal selection.
    rules.push((r"\b[0-9]{9,}\b", Flag::empty(), Ext::default()));
    let mut data = vec![vec![], b"token00!".repeat(1024), b" 123456789 ".to_vec()];
    let mut dense = Vec::new();
    for (i, _) in expressions.iter().enumerate() {
        let matching = format!("{}token{i:02},", "z".repeat(8 + i));
        dense.extend_from_slice(matching.as_bytes());
        for width in [7 + i, 8 + i, 10 + i, 11 + i] {
            // Vary the byte lane of each hit and straddle the 4096-byte edge.
            let mut input = vec![0xff; 4096 - width - (i % 8)];
            input.extend_from_slice(format!("{}token{i:02}!", "a".repeat(width)).as_bytes());
            data.push(input);
        }
    }
    // Change, reuse, then clear the subset of active starts in the same scanner.
    data.extend([dense.clone(), dense, vec![0; 4096], b"123456789".to_vec()]);
    compare(&rules, &data, ScanMode::BLOCK).unwrap();
}

#[test]
fn mixed_case_prefixes_across_each_packed_word_width() {
    let expressions: Vec<_> = (3..=16)
        .map(|size| format!("{}[0-9]+!", &"aZ-Q9XbcaZ-Q9Xbc"[..size]))
        .collect();
    let rules: Vec<_> = expressions
        .iter()
        .map(|s| {
            (
                s.as_str(),
                Flag::CASELESS | Flag::SOM_LEFTMOST,
                Ext::default(),
            )
        })
        .collect();
    let mut inputs = Vec::new();
    for size in 3..=16 {
        let token = &b"Az-q9xBCaZ-Q9Xbc"[..size];
        let mut data = vec![0xff; 33 - size];
        data.extend_from_slice(token);
        data.extend_from_slice(b"01!");
        inputs.push(data.clone());
        data[31] ^= 0x80;
        inputs.push(data);
    }
    sweep(&[rules], &inputs);
}

#[test]
fn serialized_databases_resume_native_stream_results_at_every_split() {
    let f = Flag::empty();
    let d = Ext::default();
    let mode = ScanMode::STREAM | ScanMode::SOM_LARGE;
    let expressions: Vec<_> = (0..24).map(|i| format!("part{i:02}runtime")).collect();
    let mut mixed: Vec<_> = expressions.iter().map(|s| (s.as_str(), f, d)).collect();
    mixed.push(("run[a-z]+", Flag::SOM_LEFTMOST, d));
    let groups = [
        vec![("part23runtime", Flag::CASELESS, d)],
        vec![
            ("part[0-9]{2}", Flag::SOM_LEFTMOST, d),
            (r"runtime\b", Flag::SINGLEMATCH, d),
            (r"é\w+", Flag::UTF8 | Flag::UCP, d),
            ("tail$", f, d),
        ],
        vec![
            ("part", Flag::QUIET, d),
            ("time", Flag::SINGLEMATCH, d),
            ("1 & 2", Flag::COMBINATION, d),
        ],
        vec![(
            "runtime",
            f,
            Ext {
                edit_distance: 1,
                ..d
            },
        )],
        mixed,
    ];
    let data = "éçpart23runtime\0part10runtime! runtome\npart01runtime tail\n".as_bytes();
    for rules in groups {
        let mut native = Native::compile(&rules, mode).unwrap();
        let db = rust_compile(&rules, mode).unwrap();
        let archive = db.serialize();
        assert!(CompiledDatabase::valid_archive(&archive));
        assert_eq!(CompiledDatabase::serialized_mode(&archive).unwrap(), mode);
        let reopened = CompiledDatabase::deserialize(&archive).unwrap();
        assert!(!db.same_program(&reopened));
        for split in 0..=data.len() {
            let (left, right) = data.split_at(split);
            let expected = native.scan(&[left, right], mode);
            let mut hits = Vec::new();
            let mut callback = |id, from, to, flags| {
                hits.push((id, from, to, flags));
                Scan::Continue
            };
            let mut scan = db.scanner();
            scan.scan(left, &mut callback);
            let checkpoint = scan.compress().unwrap();
            drop(scan);
            let mut scan = reopened.expand(&checkpoint).unwrap();
            assert_eq!(scan.offset(), split as u64);
            scan.scan(right, &mut callback);
            scan.finish(&mut callback);
            hits.sort_unstable();
            assert_eq!(hits, expected, "{rules:?} split at {split}");
        }
    }
}

#[test]
fn fixed_suffixes_across_stream_boundaries() {
    for repeat in [6, 9, 10, 16] {
        // Cover both sides of the inline history limit, and more
        // simultaneous leaf roles than fit in one 64-bit active set.
        let patterns: Vec<_> = (0..73)
            .map(|n| {
                format!(
                    r"apikey=[a-z0-9]{{{repeat}}}[\x{:02X}\x{:02X}]",
                    n + 48,
                    n + 112
                )
            })
            .collect();
        let rules = patterns
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let flags = if i % 2 == 0 {
                    Flag::SOM_LEFTMOST
                } else {
                    Flag::empty()
                };
                (s.as_str(), flags, Ext::default())
            })
            .collect();
        let token = format!("apikey={}", "q".repeat(repeat));
        let record = format!("{token}r{token}A{token}!\n");
        let inputs: Vec<_> = (0..12)
            .map(|n| format!("{}{record}{record}", "-".repeat(n)).into_bytes())
            .collect();
        sweep(&[rules], &inputs);
    }
}

#[test]
fn unbounded_som_leftfixes_cross_stream_boundaries() {
    let expressions = [
        "foo.*bar",
        "(?i:foo).{2,}(?i:bar)",
        "[0-9a-z]{4}.*foo",
        "ab[^b]*bb",
        "[ab][bc][^a]+ab",
        "a[^b]{2,}ba",
        "ba(?s:.{17,})[ab]{2}",
        "a[ab][^a]*[ab]a",
    ];
    let groups: Vec<_> = expressions
        .iter()
        .map(|s| vec![(*s, Flag::SOM_LEFTMOST, Ext::default())])
        .collect();
    let mut inputs = corpus();
    for line in [
        "foo_____bar__foo_foobar\nbar\nFOO_xBaR\n",
        "abcdef foo90__foo1234\n",
        "abbbabbbbbbaabbbba\nabaaababa",
        "baabaaaaaba",
    ] {
        for extra in 0..12 {
            inputs.push(format!("{}{}", "_".repeat(extra), line.repeat(4)).into_bytes());
        }
    }
    sweep(&groups, &inputs);
}

#[test]
fn shared_som_ids_merge_after_testing_each_extended_bound() {
    let som = Flag::SOM_LEFTMOST;
    let none = Ext::default();
    let min = Ext {
        min_offset: 3,
        ..none
    };
    let max = Ext {
        max_offset: Some(4),
        ..none
    };
    let len = Ext {
        min_length: 2,
        ..none
    };
    let edit = Ext {
        edit_distance: 1,
        ..none
    };
    let mut inputs = corpus();
    for s in ["bab", "_aababa", "aababbab", "aaabb", "aaaaaa"] {
        inputs.extend((0..6).map(|_| s.as_bytes().to_vec()));
    }
    for mode in [
        ScanMode::BLOCK,
        ScanMode::VECTORED,
        ScanMode::STREAM | ScanMode::SOM_LARGE,
    ] {
        for (expr, other, ext1, ext2) in [
            ("b", "a+b", min, none),
            ("b", "a+b", none, max),
            ("a", "a+", none, len),
            (r"b\b", "a+b", max, none),
            ("ab", "a+b", edit, edit),
            ("a+b", "a[ab]*b", min, max),
        ] {
            let rules = [(expr, som, ext1), (other, som, ext2), ("a+", som, none)];
            compare_ids(&rules, &[7, 7, 3], &inputs, mode)
                .unwrap_or_else(|e| panic!("{mode:?} {rules:?}: {e}"));
        }
    }
}

#[test]
fn grouped_block_snapshots_match_native_after_fresh_load() {
    let mode = ScanMode::BLOCK;
    let mut expressions = (0..48)
        .map(|i| format!(r"(?:token{i:02}|secret{i:02})=[a-z0-9]{{8,16}}(?:!|q+)[;#]?"))
        .collect::<Vec<_>>();
    expressions.push(r"^[a-z]{4,20}token42[.!]$".into());
    expressions.push(r"\b[0-9]{8,20}\b".into());
    let rules = expressions
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let flags = match i {
                1 => Flag::QUIET,
                2 => Flag::SINGLEMATCH,
                3 => Flag::CASELESS,
                _ => Flag::empty(),
            };
            (s.as_str(), flags, Ext::default())
        })
        .collect::<Vec<_>>();
    let mut native = Native::compile(&rules, mode).unwrap();
    let db = rust_compile(&rules, mode).unwrap();
    let snapshot = db.serialize();
    assert_eq!(&snapshot[4..8], &2u32.to_le_bytes());
    let reopened = CompiledDatabase::deserialize(&snapshot).unwrap();
    assert!(!db.same_program(&reopened));
    let source = CompiledDatabase::deserialize(&db.serialize_source()).unwrap();
    let mut scanners = [db.scanner(), reopened.scanner(), source.scanner()];
    let mut inputs = corpus();
    let mut dense = Vec::new();
    for i in 0..48 {
        let mut data = vec![b' '; 4096 - i];
        data.extend_from_slice(
            format!("token{i:02}=abcdef1234!;secret{i:02}=12345678qq# ").as_bytes(),
        );
        dense.extend_from_slice(&data[4096 - i..]);
        inputs.push(data);
    }
    inputs.extend([
        dense,
        b"abcdefghitoken42!\n".to_vec(),
        b"TOKEN03=12345678!".repeat(32),
    ]);
    let mut total = 0;
    for data in inputs.iter().rev() {
        let expected = native.scan(&[data], mode);
        total += expected.len();
        for scanner in &mut scanners {
            let mut hits = Vec::new();
            scanner.scan(data, |id, from, to, flags| {
                hits.push((id, from, to, flags));
                Scan::Continue
            });
            hits.sort_unstable();
            assert_eq!(hits, expected);
        }
    }
    assert!(total > 100);
}

// Compare both the initial compiler and the source snapshot loader with
// the same native block database. Sort same-end callbacks without hiding
// duplicate reports or losing SOM and callback flags.
fn check_source_bank(rules: &[Rule<'_>], samples: &[Vec<u8>]) {
    let ids: Vec<_> = (0..rules.len() as u32).map(|i| i * 3).collect();
    let mut reference = Native::compile_ids(rules, &ids, ScanMode::BLOCK).unwrap_or_else(|e| {
        panic!(
            "native rejected {:?} in {} rules: {e:?}",
            rules[0],
            rules.len()
        )
    });
    let db = rust_compile_ids(rules, &ids, ScanMode::BLOCK).unwrap();
    let source = db.serialize_source();
    let copy = CompiledDatabase::deserialize(&source).unwrap();
    assert_eq!(copy.serialize_source(), source);
    let mut scanners = [db.scanner(), copy.scanner()];
    let mut total = 0;
    for (i, input) in samples.iter().enumerate() {
        let expected = reference.scan(&[input], ScanMode::BLOCK);
        total += expected.len();
        for scanner in &mut scanners {
            let mut actual = Vec::new();
            scanner.scan(input, |id, from, to, flags| {
                actual.push((id, from, to, flags));
                Scan::Continue
            });
            actual.sort_unstable();
            assert_eq!(actual, expected, "first {:?}, sample {i}", rules[0]);
        }
    }
    assert_ne!(total, 0, "no reports for {:?}", rules[0]);
}

#[test]
fn source_literal_banks_preserve_long_matches_and_duplicate_words() {
    for count in [15, 16, 17, 65, 256, 512, 513] {
        let words: Vec<String> = (0..count)
            .map(|i| {
                // Repeated words use distinct report IDs.
                let n = i % (count - 1);
                if count == 512 {
                    return format!("{n:016}");
                }
                let width = if count == 17 {
                    [
                        1, 2, 7, 8, 9, 15, 16, 17, 31, 32, 63, 64, 129, 255, 512, 1024,
                    ][n]
                } else if count == 256 {
                    20
                } else {
                    1 + n % 31
                };
                format!("{}{:03}", "a".repeat(width), n)
            })
            .collect();
        let mut all = Vec::new();
        for (i, word) in words.iter().enumerate() {
            all.resize(all.len() + i % 33, 0);
            all.extend_from_slice(word.as_bytes());
        }
        let mut samples = vec![
            vec![],
            b"unmatched".to_vec(),
            vec![b'a'; 2048],
            words[0].as_bytes().repeat(8),
            all,
        ];
        for word in words.iter().take(4) {
            samples.push(word.as_bytes()[..word.len() - 1].to_vec());
        }
        let rules: Vec<_> = words
            .iter()
            .map(|w| (w.as_str(), Flag::empty(), Ext::default()))
            .collect();
        check_source_bank(&rules, &samples);
    }
}

#[test]
fn source_shared_bounded_classes_and_flagged_fallbacks() {
    let mut samples = vec![
        vec![],
        vec![b'a'; 192],
        b"aababa0099..aab\0a+ab\nkey=Aa01234567".to_vec(),
    ];
    for n in [0, 1, 2, 3, 7, 8, 9, 15, 16, 17, 63, 64, 65, 127, 128, 129] {
        let mut row = b"key=".to_vec();
        row.extend(vec![b'a'; n]);
        row.extend_from_slice(b"\0KEY=0abcDEfG key=aaaaaaaaaa!\nkey=12345678");
        samples.push(row);
    }
    for flags in [
        Flag::empty(),
        Flag::SINGLEMATCH,
        Flag::CASELESS,
        Flag::SOM_LEFTMOST,
        Flag::UTF8 | Flag::UCP,
        Flag::PREFILTER,
    ] {
        for expr in [
            "key=[A-Za-z0-9]{8}",
            "key=[a-z0-9_+/=]{3,3}",
            "key=[a]{2}",
            r"key=\w{8}",
            "key=[[:alnum:]]{3}",
            "key=[^!]{2}",
            "(?i:key=)[0-9]{2,5}",
        ] {
            check_source_bank(&[(expr, flags, Ext::default())], &samples);
        }
    }
    for suffix in [
        "[a-zA-Z0-9]{1,3}",
        "[A-z]{2,65}",
        "[0-9a-z./=]{1,128}",
        "[a]{1,7}",
    ] {
        let words: Vec<_> = ["a", "aa", "aaa", "aba", "abababa", "key="]
            .iter()
            .map(|prefix| format!("{prefix}{suffix}"))
            .collect();
        let rules: Vec<_> = words
            .iter()
            .map(|w| (w.as_str(), Flag::empty(), Ext::default()))
            .collect();
        check_source_bank(&rules, &samples);
    }
}

#[test]
fn tagged_subset_merges_and_discards_older_starts() {
    let som = Flag::SOM_LEFTMOST;
    let e = Ext::default();
    let rules = [
        (r"(?:ab|ba)+c", som, e),
        (r"[ab]+[0-9]*c", som, e),
        (r"(?:a|ba)+b", som, e),
    ];
    // Two branches for one report ID can pass through different
    // numbers of live starts before merging at the same end.
    let aliases = [(r"a.*b.*c", som, e), (r"[ab]+c", som, e), (r"b.*a", som, e)];
    let mut inputs = corpus();
    inputs.extend([
        b"___ababababc__bbaabac_bbbaa0123c__abababb".to_vec(),
        b"a__aaabbc__abc\nabca".to_vec(),
        b"baac".repeat(512),
    ]);
    for mode in [
        ScanMode::BLOCK,
        ScanMode::VECTORED,
        ScanMode::STREAM | ScanMode::SOM_SMALL,
        ScanMode::STREAM | ScanMode::SOM_LARGE,
    ] {
        compare(&rules, &inputs, mode).unwrap();
        compare_ids(&aliases, &[11, 11, 12], &inputs, mode).unwrap();
    }
}

#[test]
fn rooted_block_groups_match_native_after_stops_and_reload() {
    fn record(
        hits: &mut Vec<(u32, u64, u64, u32)>,
        limit: usize,
    ) -> impl FnMut(u32, u64, u64, u32) -> Scan + '_ {
        move |id, from, to, flags| {
            hits.push((id, from, to, flags));
            if hits.len() == limit {
                Scan::Terminate
            } else {
                Scan::Continue
            }
        }
    }

    // Fixed and variable left contexts share single-byte triggers. The
    // ordinary class-only patterns have to advance between trigger hits.
    let probes = [
        (r"[0-9]{2,4}#[a-z]{2,6}", Flag::empty()),
        (r"[a-z]{2,6}[#%][0-9]{2,4}", Flag::empty()),
        (r"[0-9]{2,5}[/:][A-Z]{3,7}", Flag::empty()),
        (r"[A-Z][a-z]+#[a-z0-9]{3,6}", Flag::empty()),
        (r"[A-Z][a-z]+probe[0-9]{2,8}[;!]", Flag::empty()),
        (r"[A-Z][ab]+aba[ab]*Z", Flag::empty()),
        (r"(?:[A-Z][ab]+aba|[0-9][A-Za-z]+cdc)", Flag::empty()),
        (r"(?:[0-9][A-Za-z]+cdc|[A-Z][ab]+aba)", Flag::empty()),
        (r"\b[A-Z][a-z]+needle(?:[0-9]+|!)", Flag::empty()),
        (r"^line:[a-z]{4,8}$", Flag::empty()),
        (r"^line:[a-z]{4,8}$", Flag::MULTILINE),
        (r"^[a-z]+header![A-Z]{2,6}$", Flag::empty()),
        (r"^line:[a-z]{4,8}\z", Flag::empty()),
        (r"[0-9]{3,6}[A-Z]{2}", Flag::empty()),
        (r"[a-z]{4,7}[0-9]{2,4}\b", Flag::empty()),
        (r"[A-Z][a-z]+probe[0-9]{2,8}[;!]", Flag::SINGLEMATCH),
        (r"[a-z]{1,8}#[0-9]{1,8}$", Flag::empty()),
        (r"[0-9][^!\r\n]+aaaa", Flag::empty()),
        (r"(?:[A-Z][ab]+aba|[0-9][A-Za-z]+aba)", Flag::empty()),
        (r"[0-9]{3}#[0-9]{2,4}", Flag::empty()),
        (r"[0-9]{2,4}#[0-9]{3}", Flag::empty()),
        (r"[A-Z][a-z]+#[0-9]{1,8}$", Flag::empty()),
    ];
    let mut patterns: Vec<_> = probes
        .iter()
        .enumerate()
        .map(|(i, &(s, f))| Pattern::new(s.as_bytes().to_vec(), f, Some(i as u32)))
        .collect();
    for i in 0..192 {
        let flags = match i {
            1 => Flag::QUIET,
            2 => Flag::SINGLEMATCH,
            3 => Flag::CASELESS,
            _ => Flag::empty(),
        };
        let s = format!(r"(?:token{i:03}|blob{i:03})=[a-z0-9]{{8,24}}(?:!|q+)[;#]?");
        patterns.push(Pattern::new(s.into_bytes(), flags, Some(1000 + i)));
    }
    let native = kingfisher_vectorscan::BlockDatabase::new(patterns.clone()).unwrap();
    let mut oracle = native.create_scanner().unwrap();
    let db = CompiledDatabase::compile(patterns, vec![], ScanMode::BLOCK, false).unwrap();
    let bytes = db.serialize();
    assert_eq!(&bytes[4..8], &2u32.to_le_bytes());
    let restored = CompiledDatabase::deserialize(&bytes).unwrap();
    assert_eq!(restored.serialize(), bytes);
    let source = CompiledDatabase::deserialize(&db.serialize_source()).unwrap();
    let mut scanners = [db.scanner(), restored.scanner(), source.scanner()];
    let mut inputs = corpus();
    for sample in [
        "99#abcdef Abc#xyz abc%1234 12/ABCD 123:XYZ abc#999",
        // The aba match starts after the start of the longer cdc
        // alternative. A shared rewind cursor would lose that second hit.
        "AaaababaabababaZ 0aQaabacdc 3aaaaacdcDZababa",
        "Xabprobe123; Xabprobe22! Aafneedle123 Aafneedle!",
        "line:abcd",
        "line:abcd\n",
        "line:abcd\r\n",
        "line:abcde\nline:xyzz\n",
        "fooheader!AB\n",
        "abc#1234\n",
        "Abc#12345\n",
        "002#1234 001#012#345 0Aaaabaaaaba",
        "0aaaaaaa! 0aQaababa!",
        "00000AA abcdef1234 \0abc#9876",
        "TOKEN003=ABCDEF1234! blob002=0110aabcqq; blob002=0110aabcqq;",
    ] {
        inputs.push(sample.as_bytes().to_vec());
    }
    inputs.push(format!("Q{}probe123! A{}Z", "a".repeat(4096), "aba".repeat(512)).into_bytes());
    inputs.push(b"12#abc 900:ABC 0aQaabacdc ".repeat(128));
    for offset in 0..32 {
        let mut block = vec![0; offset];
        block.extend_from_slice(b"1aAaaabacdc 123#abc 123#4567 12:ABC Abc#1234\n");
        inputs.push(block);
    }
    let mut dense = Vec::new();
    for i in 0..192 {
        dense.resize(dense.len() + i % 33, 0);
        dense
            .extend_from_slice(format!("token{i:03}=abcd1234! blob{i:03}=12345678qq# ").as_bytes());
    }
    inputs.push(dense);
    let mut seen = vec![false; probes.len()];
    for (i, data) in inputs.iter().enumerate() {
        let mut expected = Vec::new();
        oracle
            .scan(data, record(&mut expected, usize::MAX))
            .unwrap();
        for &(id, _, _, _) in &expected {
            if let Some(hit) = seen.get_mut(id as usize) {
                *hit = true;
            }
        }
        expected.sort_unstable();
        for scanner in &mut scanners {
            let mut actual = Vec::new();
            let result = scanner.scan(data, record(&mut actual, usize::MAX));
            assert!(matches!(result, Scan::Continue));
            actual.sort_unstable();
            assert_eq!(actual, expected, "input {i}, length {}", data.len());
        }
    }
    assert!(seen.iter().all(|&hit| hit), "{seen:?}");

    // Every report has a distinct end here. Stop during a fragment, and
    // again during the last flush. Reuse all workers after each stop.
    let data = b"12#abc 900:ABC token081=abcd1234! Aafneedle!\nline:abcd";
    let mut ends = Vec::new();
    oracle
        .scan(data, |_, _, end, _| {
            ends.push(end);
            Scan::Continue
        })
        .unwrap();
    assert!(ends.len() > 5 && ends.windows(2).all(|pair| pair[0] < pair[1]));
    for limit in 1..=ends.len() + 1 {
        let mut expected = Vec::new();
        let stop = oracle.scan(data, record(&mut expected, limit)).unwrap();
        assert_eq!(matches!(stop, Scan::Terminate), limit <= ends.len());
        for scanner in &mut scanners {
            let mut actual = Vec::new();
            let result = scanner.scan(data, record(&mut actual, limit));
            assert_eq!(
                matches!(result, Scan::Terminate),
                matches!(stop, Scan::Terminate)
            );
            assert_eq!(actual, expected);
        }
    }
}

#[test]
fn repeated_block_fragments_match_native_after_byte_changes() {
    let mut patterns = (0..160)
        .map(|i| {
            let expr = format!(r"\b(?:user{i:03}|name{i:03})=[0-9]{{3,15}}(?:!|x+|$)");
            Pattern::new(expr.into_bytes(), Flag::empty(), Some(i))
        })
        .collect::<Vec<_>>();
    patterns.push(Pattern::new(
        br"[A-Z][a-z]+needle[0-9]{4}".to_vec(),
        Flag::empty(),
        Some(201),
    ));
    let native = kingfisher_vectorscan::BlockDatabase::new(patterns.clone()).unwrap();
    let mut oracle = native.create_scanner().unwrap();
    let db = CompiledDatabase::compile(patterns, vec![], ScanMode::BLOCK, false).unwrap();
    let mut worker = CompiledDatabase::deserialize(&db.serialize())
        .unwrap()
        .scanner();
    let mut data = b"user003=12345\nname123=987654! user117=928xxx ".repeat(48);
    data.push(b'\n');
    data.extend_from_slice(b"user003=12345\n");
    // Keep the predictor's sampled bytes identical. Force actual wide
    // transition checks, including a literal right before the final LF.
    for i in 0..256 {
        let at = 24 + i % 128;
        let saved = data[at];
        if i >= 6 {
            data[at] = [b'\n', b'!', b'_', 0, b'9'][i % 5];
        }
        let mut expected = vec![];
        let mut actual = vec![];
        oracle
            .scan(&data, |id, from, to, flags| {
                expected.push((id, from, to, flags));
                Scan::Continue
            })
            .unwrap();
        worker.scan(&data, |id, from, to, flags| {
            actual.push((id, from, to, flags));
            Scan::Continue
        });
        assert_eq!(actual, expected, "block {i}");
        data[at] = saved;
    }
}

#[test]
fn sharing_a_machine_preserves_distinct_report_ids() {
    let exprs = [
        (r"\bkey=[0-9]{2,4}!", Flag::empty()),
        (r"\bkey=[0-9]{2,4}!", Flag::SINGLEMATCH),
        (r"key=[0-9]{2,4}", Flag::SOM_LEFTMOST),
        (r"(?:key|user)=[a-z]+$", Flag::MULTILINE),
        (r"name\x00[A-Z]{3,8}", Flag::QUIET),
        (r"k(?:ey)?=[a-f]+", Flag::CASELESS),
    ];
    let rules: Vec<_> = exprs
        .iter()
        .cycle()
        .take(96)
        .map(|&(expr, flags)| (expr, flags, Ext::default()))
        .collect();
    let ids: Vec<_> = (1..=96).rev().collect();
    let inputs: Vec<_> = (0..12)
        .map(|i| {
            let mut data = vec![b' '; i];
            data.extend_from_slice(b"key=123! key=23!\nuser=abc\nname\0DEF\nk=caFE key=abc");
            data
        })
        .collect();
    for mode in [
        ScanMode::BLOCK,
        ScanMode::VECTORED,
        ScanMode::STREAM | ScanMode::SOM_LARGE,
    ] {
        compare_ids(&rules, &ids, &inputs, mode).unwrap();
    }
}

#[test]
fn suffix_banks_keep_class_boundaries_and_late_reports() {
    for count in [32, 48, 192, 512] {
        let mut all = Vec::new();
        let mut expressions = Vec::new();
        for i in 0..count {
            let suffix = i % (count - 1);
            let prefix = match i % 4 {
                0 => "[a-z0-9]{2,6}",
                1 => "([a-f]+)",
                2 => "[0-9]{3,}",
                _ => r"[\x00-\xff]{2,5}",
            };
            expressions.push(format!("{prefix}(?:token{suffix:03}|name{suffix:03})"));
            all.resize(all.len() + i % 33, 0xff);
            all.extend_from_slice(format!("aaatoken{suffix:03}!abcname{suffix:03}\0\0name{suffix:03} 123token{suffix:03} 1name{suffix:03}\n").as_bytes());
        }
        let samples = vec![
            vec![],
            vec![0xff; 4096],
            b"token000 xname000 00000000name000 123token002".to_vec(),
            b"00name000token000100name001\0\xffname003".repeat(9),
            all,
        ];
        let rules: Vec<_> = expressions
            .iter()
            .map(|w| (w.as_str(), Flag::empty(), Ext::default()))
            .collect();
        check_source_bank(&rules, &samples);
        for mode in [ScanMode::STREAM, ScanMode::VECTORED] {
            compare(&rules, &samples, mode).unwrap();
        }
    }
}

#[test]
fn wide_shared_prefix_reports_survive_reload_and_split_writes() {
    for boundary in [true, false] {
        let patterns: Vec<_> = (0..64)
            .map(|i| {
                if boundary {
                    format!(r"\b[a-z]{{2,9}}[a-z0-9]+token{i:03}[0-9]{{2,8}}\b")
                } else {
                    format!(r"(?:[A-Z][ab]+aba|[0-9][A-Za-z]+cdc){i:03}")
                }
            })
            .collect();
        let rules: Vec<_> = patterns
            .iter()
            .map(|s| (s.as_str(), Flag::empty(), Ext::default()))
            .collect();
        let mut data = b"abcdtoken06312345678! Qababa034 ".to_vec();
        data.extend_from_slice(&[b'a'; 8192]);
        data.extend_from_slice(b"token00112x abc123token035123! 7abcdefcdc058 abcdtoken01966");
        for mode in [ScanMode::BLOCK, ScanMode::VECTORED, ScanMode::STREAM] {
            let mut native = Native::compile(&rules, mode).unwrap();
            let db = rust_compile(&rules, mode).unwrap();
            let bytes = db.serialize();
            if mode == ScanMode::BLOCK {
                assert_eq!(&bytes[4..8], &2u32.to_le_bytes());
            }
            let loaded = CompiledDatabase::deserialize(&bytes).unwrap();
            assert_eq!(loaded.serialize(), bytes);
            for size in [1, 7, 64, 257, 4096, data.len()] {
                if mode == ScanMode::BLOCK && size < data.len() {
                    continue;
                }
                let chunks: Vec<_> = data.chunks(size).collect();
                let expected = native.scan(&chunks, mode);
                assert_eq!(expected.len(), if boundary { 3 } else { 2 });
                for program in [&db, &loaded] {
                    let mut scanner = program.scanner();
                    let mut actual = Vec::new();
                    let mut hit = |id, from, to, flags| {
                        actual.push((id, from, to, flags));
                        Scan::Continue
                    };
                    if mode == ScanMode::VECTORED {
                        scanner
                            .scan_vectored(chunks.iter().copied(), &mut hit)
                            .unwrap();
                    } else {
                        for &part in &chunks {
                            scanner.scan(part, &mut hit);
                        }
                        if mode == ScanMode::STREAM {
                            let checkpoint = scanner.compress().unwrap();
                            loaded.expand(&checkpoint).unwrap().finish(&mut hit);
                        }
                    }
                    actual.sort_unstable();
                    assert_eq!(actual, expected, "{mode:?} chunk {size}");
                }
            }
        }
    }
}

#[test]
fn disjoint_repeats_and_shared_terminal_pairs_match_native() {
    let mut inputs = corpus();
    for prefix in 0..32 {
        let mut data = vec![b'!'; prefix];
        data.extend_from_slice(
            b"abcd12345Z 0aZ abc6Z aab999ZZ aa99Z aaaabc123Z abcde1234Z\n\
              ababa123Z aabb11Z\0ab99Z ba111Zaa1Z a123456Z a\xff\xff\xffZ\n\
              foo999baz foo123bar foo9999bar...FOO123BAZ foo--bar\n\
              1afc foobar bazbaz 1afc bazbazbaz foobar foo12baz",
        );
        inputs.push(data);
    }
    inputs.push([vec![b'a'; 4096], vec![b'9'; 65536], vec![b'Z']].concat());
    for expression in [
        r"[a-f]+[0-9]+Z",
        r"[a-f]{2,4}[0-9]{1,3}Z",
        r"[ab]{1,5}\xff+Z",
        r"[ab]+[0-9]+ZZ",
        r"[a-f]*[0-9]+Z",
        r"[a-f]+[0-9]*Z",
        r"[a-f]+[d-f0-9]+Z",
        r"^([a-f]+)[0-9]+Z",
        r"[a-f]+[0-9]+9Z",
        r"[0-9a-f]{4,10}.*(foobar|bazbaz)",
        r"foo.*(bar|baz\z)",
    ] {
        for flags in [Flag::empty(), Flag::SOM_LEFTMOST, Flag::SINGLEMATCH] {
            let rules = [(expression, flags, Ext::default())];
            compare(&rules, &inputs, ScanMode::BLOCK)
                .unwrap_or_else(|reason| panic!("{expression} {flags:?} {reason}"));
        }
    }
    let rules = [
        (r"foo[0-9]+bar", Flag::SOM_LEFTMOST, Ext::default()),
        (r"foo[0-9]+baz", Flag::SOM_LEFTMOST, Ext::default()),
    ];
    compare(&rules, &inputs, ScanMode::BLOCK).unwrap();
}

#[test]
fn shared_suffix_banks_match_native_on_overlaps_stops_and_reload() {
    let mut probes = vec![
        b"token000=abcdefgh!#token127=abcdefghq; name001=aaa name127=abcdefghq".to_vec(),
        b"token000=token001=token002=abc! name000=abcq# name000=abc! token127=".to_vec(),
        b"token113=abcdefghq; token113=abcdefghq; token000=a\0name011=abcdefgh!".repeat(10),
        b"token063=abcdefghq".to_vec(),
    ];
    probes[3].extend_from_slice(&[b'q'; 8192]);
    probes[3].extend_from_slice(b"#name001=abcdefgh!;");
    for (index, source) in [
        "token@=[a-z]{8,13}(?:[!?]|q+)[;#]?",
        "(?:token@|name@)=[a-z0-9]{8,24}(?:!|q+)[;#]?",
        "(?:token@|name@)=[a-z]*",
        "token@=[a-z=0-9]{2,25}!",
        "token@=[a-z]{8,13}(?:[!?]|q+)[;#]?",
    ]
    .iter()
    .enumerate()
    {
        let texts: Vec<_> = (0..128)
            .map(|i| source.replace('@', &format!("{i:03}")))
            .collect();
        let rules: Vec<_> = texts
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let flag = match (index, i) {
                    (4, 0) => Flag::QUIET,
                    (4, 113) => Flag::SINGLEMATCH,
                    _ => Flag::empty(),
                };
                (s.as_str(), flag, Ext::default())
            })
            .collect();
        check_source_bank(&rules, &probes);
        if index > 2 {
            continue;
        }
        let mut reference = Native::compile(&rules, ScanMode::BLOCK).unwrap();
        let db = rust_compile(&rules, ScanMode::BLOCK).unwrap();
        let copy = CompiledDatabase::deserialize(&db.serialize()).unwrap();
        let mut scanner = copy.scanner();
        for input in &probes {
            let mut expected = reference.scan(&[input], ScanMode::BLOCK);
            expected.sort_by_key(|event| event.2);
            for limit in [1, 2, 7, usize::MAX] {
                let mut actual = Vec::new();
                let status = scanner.scan(input, |id, from, to, flags| {
                    actual.push((id, from, to, flags));
                    if actual.len() == limit {
                        Scan::Terminate
                    } else {
                        Scan::Continue
                    }
                });
                assert_eq!(matches!(status, Scan::Terminate), limit <= expected.len());
                assert_eq!(actual, expected[..limit.min(expected.len())]);
            }
        }
    }
}

#[test]
fn optional_literal_in_a_shared_prefix() {
    let expressions: Vec<_> = (0..128)
        .map(|i| {
            let left = [r"\b", "", "[[:digit:]]+", "(?:[a-f]{1,6}|_)"][i % 4];
            format!(r"{left}routeS?://[a-z]{{1,5}}/{i:02}\b")
        })
        .collect();
    let rules: Vec<_> = expressions
        .iter()
        .enumerate()
        .map(|(i, expr)| {
            let flags = if i % 3 == 0 {
                Flag::CASELESS
            } else {
                Flag::empty()
            };
            (expr.as_str(), flags, Ext::default())
        })
        .collect();
    let mut data = vec![b"route ".repeat(1024), b"routeS://".to_vec(), vec![]];
    let mut joined = Vec::new();
    for (i, _) in expressions.iter().enumerate() {
        let prefix = [" ", "", "123456789", "abc"][i % 4];
        for suffix in ["", "S", "s", "Ss"] {
            let mut item = vec![0xff; i % 16];
            item.extend_from_slice(format!("{prefix}route{suffix}://xyz/{i:02} ").as_bytes());
            joined.extend_from_slice(&item);
            data.push(item);
        }
    }
    data.push(joined);
    for mode in [ScanMode::BLOCK, ScanMode::STREAM, ScanMode::VECTORED] {
        compare(&rules, &data, mode).unwrap();
    }
}

#[test]
fn overlapping_literal_suffixes_have_one_earliest_origin() {
    let mut data = corpus();
    for n in 0..32 {
        let mut input = vec![b'x'; n];
        input.extend_from_slice(b"ababaaabaaab\x00XYXY\xffaaaxxx abcdefghabcdefgh cabzabab ");
        data.push(input);
    }
    for expr in [
        r"(?:a|aa)b",
        r"(?:xx|x)x",
        r"c?ab",
        r"ab|zab",
        r"abcdefgh(?:abcdefgh)?",
        r"(?:\x00X|X)Y",
    ] {
        for flags in [Flag::empty(), Flag::SOM_LEFTMOST, Flag::SINGLEMATCH] {
            compare(&[(expr, flags, Ext::default())], &data, ScanMode::BLOCK).unwrap();
        }
    }
}
