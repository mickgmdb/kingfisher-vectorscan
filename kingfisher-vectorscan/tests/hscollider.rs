// Copyright (c) 2015-2020, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Direct execution of the original hscollider expressions and corpora.
//! The two file formats follow util/ExpressionParser.rl and
//! tools/hscollider/ColliderCorporaParser.rl, including binary escapes.
#![cfg(feature = "rust")]
#[cfg(feature = "native")]
#[path = "support/native.rs"]
mod native;

use kingfisher_vectorscan::{
    rust::{CompiledDatabase, Ext},
    Flag, Pattern, Scan, ScanMode,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

#[derive(Debug)]
struct Rule<'a> {
    expr: &'a str,
    flags: Flag,
    ext: Ext,
    ordered: bool,
}

fn rule(raw: &str) -> Rule<'_> {
    let (expr, options) = raw.strip_prefix('/').unwrap().rsplit_once('/').unwrap();
    let (options, params) = options.split_once('{').unwrap_or((options, ""));
    let mut flags = Flag::empty();
    let mut ordered = false;
    for flag in options.chars() {
        flags |= match flag {
            'i' => Flag::CASELESS,
            'm' => Flag::MULTILINE,
            's' => Flag::DOTALL,
            'H' => Flag::SINGLEMATCH,
            '8' => Flag::UTF8,
            'W' => Flag::UCP,
            'L' => Flag::SOM_LEFTMOST,
            'P' => Flag::PREFILTER,
            'V' => Flag::ALLOWEMPTY,
            'C' => Flag::COMBINATION,
            'Q' => Flag::QUIET,
            'O' => {
                ordered = true;
                Flag::empty()
            }
            _ => panic!("unknown hscollider flag {flag}"),
        }
    }
    let mut ext = Ext::default();
    for pair in params.trim_end_matches('}').split_terminator(',') {
        let (key, value) = pair.split_once('=').unwrap();
        match key {
            "min_offset" => ext.min_offset = value.parse().unwrap(),
            "max_offset" => ext.max_offset = Some(value.parse().unwrap()),
            "min_length" => ext.min_length = value.parse().unwrap(),
            "edit_distance" => ext.edit_distance = value.parse().unwrap(),
            "hamming_distance" => ext.hamming_distance = value.parse().unwrap(),
            _ => panic!("unknown hscollider parameter {key}"),
        }
    }
    Rule {
        expr,
        flags,
        ext,
        ordered,
    }
}

fn decode(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len());
    let mut bytes = src.iter().copied().peekable();
    while let Some(mut b) = bytes.next() {
        if b == b'\\' {
            let Some(&next) = bytes.peek() else {
                out.push(b);
                break;
            };
            match next {
                b'x' => {
                    bytes.next();
                    let hi = (bytes.next().unwrap() as char).to_digit(16).unwrap();
                    let lo = (bytes.next().unwrap() as char).to_digit(16).unwrap();
                    out.push((hi * 16 + lo) as u8);
                    continue;
                }
                b'0' => b = 0,
                b'a' => b = 7,
                b'e' => b = 27,
                b'f' => b = 12,
                b'n' => b = 10,
                b'v' => b = 11,
                b'r' => b = 13,
                b't' => b = 9,
                c if !c.is_ascii_alphanumeric() => b = c,
                _ => {
                    out.push(b);
                    continue;
                }
            }
            bytes.next();
        }
        out.push(b);
    }
    out
}

fn corpus(line: &str) -> (u32, Vec<u8>, Option<Vec<u64>>) {
    let start = line.find([':', '=']).unwrap();
    let id = line[..start].parse().unwrap();
    if let Some(body) = line[start..].strip_prefix("=\"") {
        let (data, expected) = body.rsplit_once("\":").unwrap();
        let ends = expected
            .trim()
            .split_terminator(',')
            .map(|s| s.trim().parse().unwrap())
            .collect();
        (id, decode(data.as_bytes()), Some(ends))
    } else {
        (id, decode(&line.as_bytes()[start + 1..]), None)
    }
}

fn records(source: &str) -> impl Iterator<Item = &str> {
    source
        .lines()
        .filter(|line| line.as_bytes().first().is_some_and(u8::is_ascii_digit))
}

fn valid(rule: &Rule<'_>, actual: &mut Vec<u64>, expected: &[u64]) -> bool {
    if rule.ordered && !actual.windows(2).all(|w| w[0] <= w[1]) {
        return false;
    }
    if rule.flags.contains(Flag::SINGLEMATCH) {
        return match actual.as_slice() {
            [] => expected.is_empty(),
            [to] => expected.contains(to),
            _ => false,
        };
    }
    // hscollider compares sets of endpoints. A stream may repeat the
    // accept at a terminal multiline dollar when processing final LF.
    actual.sort_unstable();
    actual.dedup();
    if rule.flags.contains(Flag::PREFILTER) {
        return expected.iter().all(|e| actual.binary_search(e).is_ok());
    }
    actual == expected
}

type Event = (u32, u64, u64, u32);
type Input = (Vec<u8>, Option<Vec<u64>>);

fn collect(out: &mut Vec<Event>) -> impl FnMut(u32, u64, u64, u32) -> Scan + '_ {
    |id, from, to, flags| {
        assert_eq!(id, 1);
        out.push((id, from, to, flags));
        Scan::Continue
    }
}

// hscollider checks endpoint sets. The native oracle also verifies every
// callback tuple, including independent guarded reports on a later write.
#[cfg(feature = "native")]
fn compare_events(id: u32, row: usize, mode: ScanMode, hits: &[Event], expected: &[Event]) {
    let mut actual = hits.to_vec();
    actual.sort_unstable();
    assert_eq!(actual, expected, "raw callbacks {id}/{row} in {mode:?}");
}

#[derive(Default)]
struct Coverage {
    rules: usize,
    rejected: usize,
    known: usize,
    legacy: usize,
    errors: usize,
}

fn check_rule(id: u32, rule: Rule<'_>, inputs: &[Input], coverage: &mut Coverage) {
    let compile = |mode| {
        let pattern = Pattern::new(rule.expr.as_bytes().to_vec(), rule.flags, Some(1));
        CompiledDatabase::compile(vec![pattern], vec![rule.ext], mode, false)
    };
    coverage.rules += 1;
    let block = compile(ScanMode::BLOCK);
    #[cfg(feature = "native")]
    let reference = native::Native::compile(&[(rule.expr, rule.flags, rule.ext)], ScanMode::BLOCK);
    // The invalid-expression files have no corpora. Three older patterns
    // still have corpora despite the parser's ban on nested character
    // classes. Assert the corresponding negative compilation tests.
    if inputs.is_empty() || matches!(id, 11121 | 86230 | 86231) {
        assert!(block.is_err(), "unexpected compilation of {id}");
        #[cfg(feature = "native")]
        assert!(reference.is_err(), "native unexpectedly accepted {id}");
        coverage.rejected += 1;
        return;
    }
    let block = match block {
        Ok(db) => db,
        Err(e) => {
            eprintln!("compile {id} {e}");
            coverage.errors += 1;
            return;
        }
    };
    #[cfg(feature = "native")]
    let mut reference = reference.unwrap_or_else(|e| panic!("native rejected {id}: {e:?}"));
    #[cfg(feature = "native")]
    let (mut stream_reference, mut vector_reference) = {
        let compile = |mode| {
            native::Native::compile(&[(rule.expr, rule.flags, rule.ext)], mode)
                .unwrap_or_else(|e| panic!("native rejected {id} in {mode:?}: {e:?}"))
        };
        (
            compile(ScanMode::STREAM | ScanMode::SOM_LARGE),
            compile(ScanMode::VECTORED),
        )
    };
    let mut block = block.scanner();
    let mut stream = compile(ScanMode::STREAM | ScanMode::SOM_LARGE)
        .unwrap_or_else(|e| panic!("stream rejected {id}: {e}"))
        .scanner();
    let mut vector = compile(ScanMode::VECTORED)
        .unwrap_or_else(|e| panic!("vector rejected {id}: {e}"))
        .scanner();

    for (i, (data, expected)) in inputs.iter().enumerate() {
        let mut actual = Vec::new();
        block.scan(data, collect(&mut actual));
        // The old ID:data records have no expected endpoints. Use the
        // original native scanner for those when available. Pure Rust
        // builds still compare them across all three scanning modes.
        if expected.is_some() {
            coverage.known += 1;
        } else {
            coverage.legacy += 1;
        }
        #[cfg(feature = "native")]
        let reference_ends: Vec<_> = {
            let hits = reference.scan(&[data], ScanMode::BLOCK);
            compare_events(id, i, ScanMode::BLOCK, &actual, &hits);
            hits.into_iter().map(|(_, _, to, _)| to).collect()
        };
        #[cfg(not(feature = "native"))]
        let reference_ends = if expected.is_none() {
            let mut ends: Vec<_> = actual.iter().map(|e| e.2).collect();
            ends.sort_unstable();
            ends.dedup();
            ends
        } else {
            Vec::new()
        };
        let expected = expected.as_deref().unwrap_or(&reference_ends);
        #[cfg(feature = "native")]
        assert!(
            valid(&rule, &mut reference_ends.clone(), expected),
            "native differs at {id}/{i}"
        );

        let mut compare = |mode, actual: &mut Vec<Event>| {
            let mut ends: Vec<_> = actual.iter().map(|e| e.2).collect();
            if !valid(&rule, &mut ends, expected) {
                eprintln!("scan {id} {i} {mode} expected {expected:?}, actual {ends:?}");
                coverage.errors += 1;
            }
            actual.clear();
        };
        compare("block", &mut actual);
        let mid = data.len() / 2;
        stream.reset();
        for part in [&data[..mid], &[], &data[mid..]] {
            stream.scan(part, collect(&mut actual));
        }
        stream.finish(collect(&mut actual));
        compare("stream", &mut actual);
        let third = data.len() / 3;
        vector
            .scan_vectored(
                [&data[..third], &data[third..2 * third], &data[2 * third..]],
                collect(&mut actual),
            )
            .unwrap();
        compare("vectored", &mut actual);

        #[cfg(feature = "native")]
        {
            // Force every possible boundary to cross a write, including
            // multibyte scalars, final newlines and embedded zero bytes.
            let mut chunks: Vec<_> = data.chunks(1).collect();
            chunks.push(&[]);
            let mode = ScanMode::STREAM | ScanMode::SOM_LARGE;
            stream.reset();
            for part in &chunks {
                stream.scan(part, collect(&mut actual));
            }
            stream.finish(collect(&mut actual));
            compare_events(id, i, mode, &actual, &stream_reference.scan(&chunks, mode));
            actual.clear();
            let mode = ScanMode::VECTORED;
            vector
                .scan_vectored(chunks.iter().copied(), collect(&mut actual))
                .unwrap();
            compare_events(id, i, mode, &actual, &vector_reference.scan(&chunks, mode));
        }
    }
}

fn visit_corpora(mut visit: impl FnMut(u32, Rule<'_>, &[Input])) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../kingfisher-vectorscan-sys/vectorscan/tools/hscollider/test_cases");
    let names: BTreeSet<_> = fs::read_dir(root.join("pcre"))
        .unwrap()
        .map(|p| p.unwrap().file_name())
        .collect();
    for name in names {
        let patterns = fs::read_to_string(root.join("pcre").join(&name)).unwrap();
        let corpora = fs::read_to_string(root.join("corpora").join(&name)).unwrap();
        let mut cases = BTreeMap::<u32, Vec<_>>::new();
        for line in records(&corpora) {
            let (id, data, expected) = corpus(line);
            cases.entry(id).or_default().push((data, expected));
        }
        for line in records(&patterns) {
            let (key, text) = line.split_once(':').unwrap();
            let id: u32 = key.parse().unwrap();
            let inputs = cases.remove(&id).unwrap_or_default();
            visit(id, rule(text.trim_end()), &inputs);
        }
        assert!(cases.is_empty(), "unused corpus {:?}", cases.keys());
    }
}

#[test]
fn original_corpora() {
    let mut coverage = Coverage::default();
    visit_corpora(|id, rule, inputs| check_rule(id, rule, inputs, &mut coverage));
    assert_eq!(coverage.errors, 0);
    assert_eq!(coverage.rules, 2155);
    assert_eq!(coverage.rejected, 23);
    assert_eq!(coverage.known, 15922);
    assert_eq!(coverage.legacy, 378);
}

// The published corpora describe ends. For expressions where the native
// compiler accepts leftmost starts, compare origins across all modes too.
#[cfg(feature = "native")]
#[test]
fn leftmost_starts_on_original_corpora() {
    let mut scans = [0; 3];
    visit_corpora(|id, rule, inputs| {
        if inputs.is_empty() || rule.flags.intersects(Flag::SINGLEMATCH | Flag::PREFILTER) {
            return;
        }
        let flags = rule.flags | Flag::SOM_LEFTMOST;
        let modes = [
            ScanMode::BLOCK,
            ScanMode::STREAM | ScanMode::SOM_LARGE,
            ScanMode::VECTORED,
        ];
        for (count, mode) in scans.iter_mut().zip(modes) {
            let Ok(mut native) = native::Native::compile(&[(rule.expr, flags, rule.ext)], mode)
            else {
                // Native SOM rejects nullable expressions and some large NFAs.
                continue;
            };
            let pattern = Pattern::new(rule.expr.as_bytes().to_vec(), flags, Some(1));
            let mut scanner = CompiledDatabase::compile(vec![pattern], vec![rule.ext], mode, false)
                .unwrap_or_else(|e| panic!("SOM rejected {id} in {mode:?}: {e}"))
                .scanner();
            for (i, (data, _)) in inputs.iter().enumerate() {
                let mut hits = Vec::new();
                let expected = if mode == ScanMode::BLOCK {
                    scanner.scan(data, collect(&mut hits));
                    native.scan(&[data], mode)
                } else if mode == ScanMode::VECTORED {
                    let n = data.len() / 3;
                    let chunks = [&data[..n], &data[n..2 * n], &data[2 * n..]];
                    scanner.scan_vectored(chunks, collect(&mut hits)).unwrap();
                    native.scan(&chunks, mode)
                } else {
                    let mid = data.len() / 2;
                    let chunks = [&data[..mid], &[], &data[mid..]];
                    scanner.reset();
                    for part in chunks {
                        scanner.scan(part, collect(&mut hits));
                    }
                    scanner.finish(collect(&mut hits));
                    native.scan(&chunks, mode)
                };
                compare_events(id, i, mode, &hits, &expected);
                *count += 1;
            }
        }
    });
    assert_eq!(scans, [14_522; 3]);
}

#[cfg(feature = "native")]
fn reference_info(rule: &Rule<'_>) -> Result<vectorscan::info::ExpressionInfo, (String, i32)> {
    use kingfisher_vectorscan_sys as hs;
    use std::{
        ffi::{CStr, CString},
        ptr::null_mut,
    };
    let expr = CString::new(rule.expr).unwrap();
    let ext = native::native_ext(rule.ext);
    let (mut info, mut err) = (null_mut(), null_mut());
    // SAFETY: The expression and parameters outlive the call. The default
    // misc allocator is libc malloc. Copy both kinds of results before freeing.
    unsafe {
        let rv =
            hs::hs_expression_ext_info(expr.as_ptr(), rule.flags.bits(), &ext, &mut info, &mut err);
        if rv != 0 {
            assert!(!err.is_null());
            let message = CStr::from_ptr((*err).message)
                .to_string_lossy()
                .into_owned();
            let index = (*err).expression;
            hs::hs_free_compile_error(err);
            return Err((message, index));
        }
        let value = vectorscan::info::ExpressionInfo {
            min_width: (*info).min_width,
            max_width: (*info).max_width,
            unordered_matches: (*info).unordered_matches != 0,
            matches_at_eod: (*info).matches_at_eod != 0,
            matches_only_at_eod: (*info).matches_only_at_eod != 0,
        };
        libc::free(info.cast());
        Ok(value)
    }
}

#[cfg(feature = "native")]
fn check_info(rule: &Rule<'_>) {
    let expected = reference_info(rule);
    let got = vectorscan::info::expression_info(rule.expr.as_bytes(), rule.flags, rule.ext)
        .map_err(|e| match e {
            vectorscan::Error::HyperscanCompile(message, index) => (message, index),
            other => panic!("{other:?}"),
        });
    assert_eq!(got, expected, "{rule:?}");
}

#[cfg(feature = "native")]
#[test]
fn original_expression_info() {
    let mut count = 0;
    visit_corpora(|_, rule, _| {
        count += 1;
        check_info(&rule);
    });
    assert_eq!(count, 2155);
}

#[cfg(feature = "native")]
fn check_generated(rule: &Rule<'_>) {
    check_info(rule);
    // Full compilation also checks empty matches, actual graph viability
    // and pruned report constraints. The info API alone does not.
    let expected =
        native::Native::compile(&[(rule.expr, rule.flags, rule.ext)], ScanMode::BLOCK).err();
    let got = CompiledDatabase::compile(
        vec![Pattern::new(
            rule.expr.as_bytes().to_vec(),
            rule.flags,
            Some(1),
        )],
        vec![rule.ext],
        ScanMode::BLOCK,
        false,
    )
    .err()
    .map(|e| match e {
        vectorscan::Error::HyperscanCompile(message, index) => (message, index),
        other => panic!("{other:?}"),
    });
    assert_eq!(got, expected, "{rule:?}");
}

#[cfg(feature = "native")]
#[test]
fn repeated_anchor_diagnostics() {
    for expr in [
        r"(?:\A\b){2}",
        r"(?:\B|\A)*",
        r"(?:\b|$){0,2}",
        r"(?:\b\z)+",
        r"(?:^x){2}",
        r"(?:x$){1,}",
        r"(?:^x$)*",
        r"(?:\b|\A)?",
        r"(?:\b|\A){1}",
        r"(?:\b|\A){0,1}",
        r"(?:x$)?",
        r"(?:\B){2}",
    ] {
        for flags in [
            Flag::empty(),
            Flag::ALLOWEMPTY,
            Flag::ALLOWEMPTY | Flag::MULTILINE,
            Flag::ALLOWEMPTY | Flag::UTF8,
            Flag::ALLOWEMPTY | Flag::UTF8 | Flag::UCP | Flag::PREFILTER,
        ] {
            check_generated(&Rule {
                expr,
                flags,
                ext: Ext::default(),
                ordered: false,
            });
        }
    }
}

#[cfg(feature = "native")]
#[test]
fn extended_mode_whitespace_info() {
    for source in [
        "/(?x)\u{a0}/8",
        "/(?x) a \u{2009}{2} b/8Wi",
        "/(*UTF8)(?x:a \u{85})/",
        "/(?x)a\t\x0b\r b/8",
        "/(?x)\x0b*/8",
        "/(?x)a\\\x0bb/",
    ] {
        check_generated(&rule(source));
    }
}

#[cfg(feature = "native")]
#[test]
fn quoted_class_ranges_info() {
    for source in [
        r"/(?i:[\Qab\E-z])/8",
        r"/[\Qαβ\E-γ]/8",
        r"/[z-\Qab\E]/",
        r"/[\Qab\E-0]/",
        r"/[\Qαβ\E-A]/8",
        r"/[\Qab\E-\d]/",
        r"/[\Q\E]/",
        r"/[\E]-A]/",
        r"/[\Q\E^\E]-a]/",
        r"/\Q\E*/",
    ] {
        check_generated(&rule(source));
    }
}

#[cfg(feature = "native")]
#[test]
fn escaped_utf8_scalars_info() {
    for source in [
        r"/\é/8",
        r"/(*UTF)\α/",
        r"/(?i:\🍁+)/8W",
        r"/[\中]/8",
        r"/[\x{100}-\中]/8",
        r"/[\x{c3}-\é]/8",
        r"/\\é/8",
        r"/\Q\é\E/8",
        r"/\é/",
        "/(?x)a # \\é\n/8",
    ] {
        check_generated(&rule(source));
    }
}

#[cfg(feature = "native")]
#[test]
fn parallel_word_assertions() {
    for expr in [
        r"\b|",
        r"\B|x?",
        r"a(?:(\b)|)",
        r"!(?:\B|x*)",
        r"\A(?:\b|\B)",
        r"(?:x|\b|\B)",
        r"(?:\B|a){2}",
        r"\b|x",
        r"(?:\b|\z)",
        r"(?:\b|x?$)",
        r"\A(?:\B|x?)",
        r"a(?:\b|x?){2}",
    ] {
        for flags in [
            Flag::empty(),
            Flag::ALLOWEMPTY,
            Flag::ALLOWEMPTY | Flag::UTF8,
            Flag::ALLOWEMPTY | Flag::UTF8 | Flag::UCP | Flag::PREFILTER,
        ] {
            for max_offset in [None, Some(1)] {
                check_generated(&Rule {
                    expr,
                    flags,
                    ext: Ext {
                        max_offset,
                        ..Ext::default()
                    },
                    ordered: false,
                });
            }
        }
    }
}

#[cfg(feature = "native")]
#[test]
fn word_boundary_expression_info() {
    // Include impossible paths, nullable assertions and non-ASCII edges.
    // Derive the expectations from the same native build as the corpus.
    let mut patterns = BTreeSet::new();
    for left in [
        "", "^", r"\A", r"\b", r"\B", "a", "é", "!", "a?", r"\w", "[a!]",
    ] {
        for body in [
            "",
            "a",
            "a?",
            ".*",
            ".",
            ".+",
            "(?:a|!)+",
            r"a\b.*",
            r"a\B.{0,2}",
        ] {
            for right in [
                "", r"\b", r"\B", r"\b!", r"\Ba", r"\z", "$", r"\b$", r"\B$", r"\b\z", r"\B\z",
                r"(\b)?", r"(\B|a)*",
            ] {
                patterns.insert(format!("{left}{body}{right}"));
            }
        }
    }
    assert_eq!(patterns.len(), 1254);
    for expr in patterns {
        for flags in [
            Flag::empty(),
            Flag::MULTILINE,
            Flag::UTF8,
            Flag::UTF8 | Flag::UCP | Flag::PREFILTER,
        ] {
            check_generated(&Rule {
                expr: &expr,
                flags,
                ext: Ext::default(),
                ordered: false,
            });
        }
    }
}

#[cfg(feature = "native")]
#[test]
fn unicode_property_boundaries() {
    // Sample the original table independently of the Rust table generator.
    // A missing range, off-by-one bound or change of Unicode version can all
    // escape detection when the corpus contains only common code points.
    let parser = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../kingfisher-vectorscan-sys/vectorscan/src/parser");
    let input = std::fs::read_to_string(parser.join("Parser.rl")).unwrap();
    let tables = std::fs::read_to_string(parser.join("ucp_table.h")).unwrap();
    let (_, properties) = input.split_once("readUCP := |*").unwrap();
    let (properties, _) = properties.split_once("*|;").unwrap();
    let mut counts = (0, 0);
    for name in properties.lines().filter_map(|line| {
        let line = line.trim_start().strip_prefix('\'')?;
        line.split_once('\'').map(|(name, _)| name)
    }) {
        let expr = format!(r"\p{{{name}}}");
        let mut data = String::from("\0Xx£ⅥªΩσ₀漢☃\u{180e}\u{1f980}\u{10ffff}");
        counts.0 += 1;
        if name != "Any" {
            let symbol = if name == "L&" { "L_and" } else { name };
            let declaration = format!("ucp_{symbol}_def[] = {{");
            let (_, values) = tables.split_once(&declaration).unwrap();
            let (bounds, _) = values.split_once('}').unwrap();
            for bound in bounds.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let n = u32::from_str_radix(bound.strip_prefix("0x").unwrap(), 16).unwrap();
                for c in (n.saturating_sub(1)..=n + 1).filter_map(char::from_u32) {
                    data.push(c);
                    counts.1 += 1;
                }
            }
        }
        let rules = [(expr.as_str(), Flag::UTF8 | Flag::UCP, Ext::default())];
        let mode = ScanMode::BLOCK;
        let mut reference = native::Native::compile(&rules, mode).unwrap();
        let expected = reference.scan(&[data.as_bytes()], mode);
        let db = CompiledDatabase::compile(
            vec![Pattern::new(expr.as_bytes().to_vec(), rules[0].1, Some(1))],
            vec![rules[0].2],
            mode,
            false,
        )
        .unwrap();
        let mut hits = Vec::new();
        db.scanner().scan(data.as_bytes(), collect(&mut hits));
        compare_events(counts.0, counts.1, mode, &hits, &expected);
    }
    assert_eq!(counts, (138, 46_932));
}

#[cfg(feature = "native")]
#[test]
fn extended_expression_info() {
    let mut limits = Vec::new();
    for n in [1, 2, 4, 8] {
        limits.push(Ext {
            min_offset: n,
            ..Ext::default()
        });
        limits.push(Ext {
            max_offset: Some(n),
            ..Ext::default()
        });
        limits.push(Ext {
            min_length: n,
            ..Ext::default()
        });
    }
    limits.push(Ext {
        edit_distance: 1,
        ..Ext::default()
    });
    limits.push(Ext {
        hamming_distance: 1,
        ..Ext::default()
    });
    let mut cases = 0;
    for left in ["", "^", r"\b"] {
        for body in [
            "a?",
            "a",
            "a{2,4}",
            "a.*",
            "(?:a|aaa)",
            "a.*b",
            "a.{0,4}a",
            r"a\b.*b",
            "a+",
        ] {
            for right in ["", r"\b", r"\B", r"\z", "$", "(?m:$)"] {
                let expr = format!("{left}{body}{right}");
                for &ext in &limits {
                    check_generated(&Rule {
                        expr: &expr,
                        flags: Flag::empty(),
                        ext,
                        ordered: false,
                    });
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 2268);
}

#[cfg(feature = "native")]
#[test]
fn virtual_utf8_start_widths() {
    let utf8 = Flag::ALLOWEMPTY | Flag::UTF8;
    for flags in [utf8, utf8 | Flag::UCP | Flag::PREFILTER] {
        for expr in [
            r"\b",
            r"\B",
            r"a?\b",
            r"\Ba?",
            r"(?:\b|a$)",
            r"(?:|a$)",
            r"(?:a?|ab$)",
            r"(?:|abc$)",
            r"(?m:^)|",
            r"(?m:$)|",
        ] {
            for max_offset in [None, Some(0), Some(1), Some(2), Some(3), Some(4)] {
                check_generated(&Rule {
                    expr,
                    flags,
                    ext: Ext {
                        max_offset,
                        ..Ext::default()
                    },
                    ordered: false,
                });
            }
        }
    }
}

#[cfg(feature = "native")]
#[test]
fn alternate_report_depths_and_anchor_constraints() {
    // Compare both the width API and the full compiler. A leading
    // virtual position or an adjusted report can consume an extra
    // byte even when that byte is outside the reported match.
    let d = Ext::default();
    let constraints = [
        d,
        Ext {
            max_offset: Some(0),
            ..d
        },
        Ext {
            max_offset: Some(1),
            ..d
        },
        Ext {
            max_offset: Some(2),
            ..d
        },
        Ext { min_offset: 1, ..d },
        Ext { min_offset: 3, ..d },
        Ext { min_length: 2, ..d },
    ];
    for flags in [Flag::ALLOWEMPTY, Flag::ALLOWEMPTY | Flag::UTF8] {
        for expr in [
            r"\B\w+\B",
            r"\b.?\B",
            r"^a(?:b|\B)",
            r"\b(?:b|\B)",
            r"\B(?:\b|$)",
            r"\b.{0,2}",
            r"\b.*a?",
            r"(?:\r?\n|$)",
            r"(?:\b|\B)",
            r"(?:\b|a)*\B",
            r"(?:^|a)\B\z",
            r"(?m:^)",
            r"(?m:$)",
            r"(?m)^\z",
            r"(?m)^(?m:^)",
            r"^\A(?m:^)",
            r"$\A",
            r"\z$",
            r"foo($)?",
        ] {
            for ext in constraints {
                check_generated(&Rule {
                    expr,
                    flags,
                    ext,
                    ordered: false,
                });
            }
        }
    }
}

#[cfg(feature = "native")]
#[test]
fn constrained_alternatives_with_shared_reports() {
    for expr in [
        r"(h|.ab$)",
        r"^a|^abc",
        r"^a|^abc$",
        r"^(?:|abc$)",
        r"a(?:|bc)",
        r"(?:^a|abc)x",
        r"(?:^a|\Babc\B)x",
        r"(?:a|\Babc)",
        r"(?:a|abc\z)$",
        r"(?:|abc)$",
        r"(?:|abc\z)$",
        r"(?:x\z|abc(?:d|\B))$",
        r"(?:a|abc(?:d|\B))$",
    ] {
        for max in [1, 2, 3, 4] {
            for min_offset in [0, max] {
                for min_length in 0..=max {
                    check_generated(&Rule {
                        expr,
                        flags: Flag::ALLOWEMPTY,
                        ext: Ext {
                            min_offset,
                            min_length,
                            max_offset: Some(max),
                            ..Ext::default()
                        },
                        ordered: false,
                    });
                }
            }
        }
    }
}

#[cfg(feature = "native")]
#[test]
fn unicode_classes_with_offset_limits() {
    // The native compiler can exhaust its graph budget when replacing
    // a floating scan with a bounded anchored repeat. Scan the original
    // classes without the limit, then apply the same inclusive byte
    // cutoff to the reference events. Include an unassigned code point,
    // and limits on and inside two-, three- and four-byte sequences.
    const IDS: &[u32] = &[
        85000, 85003, 85034, 85037, 85500, 85503, 85534, 85537, 86010, 86020, 88010, 88011, 88103,
        88113, 88131, 88133, 88135, 89101, 89102, 89105, 89106,
    ];
    let mut checked = 0;
    visit_corpora(|id, rule, _| {
        if !IDS.contains(&id) {
            return;
        }
        let mode = ScanMode::BLOCK;
        let mut plain =
            native::Native::compile(&[(rule.expr, rule.flags, rule.ext)], mode).unwrap();
        let pattern = Pattern::new(rule.expr.as_bytes().to_vec(), rule.flags, Some(1));
        let ext = Ext {
            max_offset: Some(42),
            ..rule.ext
        };
        let db = CompiledDatabase::compile(vec![pattern], vec![ext], mode, false).unwrap();
        let mut scanner = db.scanner();
        for padding in 28..=42 {
            let text = format!("{}a\u{378}β漢!🦀z", " ".repeat(padding));
            let mut expected = plain.scan(&[text.as_bytes()], mode);
            expected.retain(|e| e.2 <= 42);
            let mut actual = Vec::new();
            scanner.scan(text.as_bytes(), collect(&mut actual));
            compare_events(id, padding, mode, &actual, &expected);
        }
        checked += 1;
    });
    assert_eq!(checked, IDS.len());
}

#[cfg(feature = "native")]
#[test]
fn ucp_prefilter_offset_limits() {
    for expr in [
        r"^\w\b",
        r"^\d{3}\B",
        r"\d{3}\b",
        r"abc.?\b",
        r"\w{1,3}\b",
        r"\d(?:\b|abc)",
        r"\d(?:\b|$)",
        r"^\d(?:\b|\z)",
        r"\d{3}\b$",
        r"\w+\b",
    ] {
        for n in [1, 3, 4, 5, 8, 9, 10, 12, 13] {
            for ext in [
                Ext {
                    min_offset: n,
                    ..Ext::default()
                },
                Ext {
                    max_offset: Some(n),
                    ..Ext::default()
                },
            ] {
                let rule = Rule {
                    expr,
                    flags: Flag::UTF8 | Flag::UCP | Flag::PREFILTER,
                    ext,
                    ordered: false,
                };
                if expr.starts_with('^') && ext.min_offset > 0 {
                    check_generated(&rule);
                } else {
                    check_info(&rule);
                }
            }
        }
    }
}

#[cfg(feature = "native")]
#[test]
fn ucp_prefilter_nullable_assertions() {
    for expr in [
        r"\b\d?\B",
        r"\B\s?\b",
        r"\bé?\B",
        r"\Bé?\b",
        r"^\b\d?\B",
        r"\b\d?\b",
        r"\B\s?\B",
        r"\b(?:é|a)?\B",
        r"\b(?:é|!)?\B",
    ] {
        check_generated(&Rule {
            expr,
            flags: Flag::UTF8 | Flag::UCP | Flag::PREFILTER,
            ext: Ext::default(),
            ordered: false,
        });
    }
}

#[cfg(feature = "native")]
#[test]
fn ucp_prefilter_resolved_predecessors() {
    // A leading assertion can make only the high-byte part of a
    // Unicode class viable. Later copies can reach ASCII again.
    for expr in [
        r"^\B\d?\b",
        r"^\b\s?\B",
        r"^\b\d?\B",
        r"^\B\d*\b",
        r"^\B\d{0,3}\b",
        r"^\B\d\b",
        r"^\B\w\b",
        r"^\b[!-ÿ]\B",
        r"^\B[!-ÿ]\b",
        r"^\B[a-ÿ]\B",
        r"^\B[éa]\b",
        r"^\B[éa]\b$",
        r"^\B[éa]\b\z",
        r"^\B[éa](?:\b|$)",
        r"^\bé?(?:\B|!)+",
        r"^\bé?(?:\B|!){1,2}",
        r"^\bé?(?:\B|!){1,3}",
        r"é(?:\b|a){1,3}(?:\b|\B)",
        r"^\b\p{Han}{0,3}(?:\B|!)+",
        r"\B(?:\b|\B)(?:\b|.)+",
        r"(?m:^)\B(?:é|\b){1,2}(?:\b|.)+",
    ] {
        check_generated(&Rule {
            expr,
            flags: Flag::UTF8 | Flag::UCP | Flag::PREFILTER,
            ext: Ext::default(),
            ordered: false,
        });
    }
    for expr in [
        r"(?m:^)|(?:\w|\s|\b){2,4}",
        r"(?:(?:\b|a)|\s)(?:\w|\s|\b){0,3}(?:\b|)",
    ] {
        check_info(&Rule {
            expr,
            flags: Flag::UTF8 | Flag::UCP | Flag::PREFILTER,
            ext: Ext {
                max_offset: Some(9),
                ..Ext::default()
            },
            ordered: false,
        });
    }
}

#[cfg(feature = "native")]
#[test]
fn repeated_word_report_paths() {
    for flags in [Flag::empty(), Flag::UTF8 | Flag::UCP | Flag::PREFILTER] {
        for expr in [
            r"é(?:\b|a){1,2}",
            r"é(?:\b|a){1,3}",
            r"é(?:\B|a){1,3}",
            r"^\b(?:\b|a){1,3}",
            r"(?:\b|a?){2}",
            r"(?:\b|a?){3}",
            r"(?:\b|a?){2,}",
            r"(?:\b|a?){3,}",
            r"(?:\b|a?){2,3}(?:\B|!)?",
            r"(?:\b|\B|a?){3}",
            r"(?:\b|(?:\B|a)?){3}",
            r"(?:(?:\b|a?)?(?:\B|!?)?){0,3}",
            r"^(?:(?:a?|\b)z?){0,5}",
            r"(?:\b|$)?",
            r"!?(?:\B|\z)?",
        ] {
            check_generated(&Rule {
                expr,
                flags: flags | Flag::ALLOWEMPTY,
                ext: Ext::default(),
                ordered: false,
            });
        }
    }
}

#[cfg(feature = "native")]
#[test]
fn start_vertices_and_word_lookahead_depths() {
    for flags in [
        Flag::ALLOWEMPTY,
        Flag::UTF8 | Flag::UCP | Flag::PREFILTER | Flag::ALLOWEMPTY,
    ] {
        for expr in [
            r"^\b|é?",
            r"\A\B|\A",
            r"^\b|a\b",
            r"\b|\A",
            r"\A(?:\b|^)",
            r"(?m:^)\B|",
            r"(?m:^)\B(?:\B|a*){3}|",
            r"(?:\b|(?m:^))?",
        ] {
            check_generated(&Rule {
                expr,
                flags,
                ext: Ext::default(),
                ordered: false,
            });
        }
        for expr in [r"^\b|\A", r"^\B|\A"] {
            check_generated(&Rule {
                expr,
                flags,
                ext: Ext {
                    min_offset: 1,
                    max_offset: Some(2),
                    ..Ext::default()
                },
                ordered: false,
            });
        }
    }
    for (expr, limit) in [
        (r"\A.{1,2}(?:\B|!)+", 4),
        (r"\A.{1,2}(?:\B|!)+", 5),
        (r"\A.{1,2}$", 5),
        (r"(?m:^)|🙂(?:\B|!)+", 1),
        (r"(?m:^)|\p{N}(?:\B|!)+", 2),
        (r"α?[éα]{0,3}(?:\b|.)+", 3),
        (r"[aé](?:\B|é){4,}!?", 5),
        (r"[^a-z]?\ba*(?:\b|)", 3),
        (r"\b|(?:!\B|é\b){0,3}\b[xy]?", 2),
    ] {
        check_info(&Rule {
            expr,
            flags: Flag::UTF8 | Flag::UCP | Flag::PREFILTER,
            ext: Ext {
                max_offset: Some(limit),
                ..Ext::default()
            },
            ordered: false,
        });
    }
}

#[cfg(feature = "native")]
#[test]
fn anchored_parallel_words_and_diagnostic_priority() {
    for flags in [
        Flag::ALLOWEMPTY,
        Flag::ALLOWEMPTY | Flag::UTF8 | Flag::UCP | Flag::PREFILTER,
    ] {
        for expr in [
            r"\A(?:\A\b|\B)",
            r"\A(?:\A\B|\b)",
            r"\A(?:\A\b|\B)\b",
            r"(?:(?m:^)\b|\A\B)",
            r"\b|\A\B",
            r"(?m:^)\A\z\b",
            r"(?m:^)(?:\b|\A)?\z\b",
            r"$a^",
        ] {
            check_generated(&Rule {
                expr,
                flags,
                ext: Ext::default(),
                ordered: false,
            });
        }
    }
    for expr in [
        r"^\p{Han}+$\B",
        r"$\b\p{Greek}+(?:\b|$)",
        r"(?:\A){2}",
        r"(?:\z\A){2}",
        r"(?:\A\b){2}",
    ] {
        check_info(&Rule {
            expr,
            flags: Flag::empty(),
            ext: Ext::default(),
            ordered: false,
        });
    }
}

#[cfg(feature = "native")]
#[test]
fn bounded_repeat_exits_obey_extended_offsets() {
    let unicode = Flag::ALLOWEMPTY | Flag::UTF8 | Flag::UCP | Flag::PREFILTER;
    for (expr, flags) in [
        (r"^(?:ab){1,3}", Flag::ALLOWEMPTY),
        (r"\Aa(?:[bc]de){0,5}z", Flag::ALLOWEMPTY),
        (r"\A🙂{0,2}\b|^", unicode),
        (r"\Aa(?:a.b){0,2}k", unicode),
        (r"^(?:[ab]cd)?(?:x|xz)", unicode),
        (r"(?m:^)(?:🙂)?\z", unicode),
        (r"(?m:^)(?:🙂)?(?:ab)?\z", unicode),
        (r"\A(?:ab){1,3}\b", Flag::ALLOWEMPTY),
        (r"(?:ab){1,3}", Flag::ALLOWEMPTY),
    ] {
        for (min_offset, max_offset) in [
            (1, 1),
            (2, 2),
            (3, 3),
            (3, 4),
            (4, 4),
            (5, 5),
            (6, 6),
            (7, 7),
            (7, 8),
            (8, 8),
        ] {
            check_generated(&Rule {
                expr,
                flags,
                ext: Ext {
                    min_offset,
                    max_offset: Some(max_offset),
                    ..Ext::default()
                },
                ordered: false,
            });
        }
    }
}

#[cfg(feature = "native")]
#[test]
fn prefilter_metadata_preserves_repeated_anchor_diagnostics() {
    for expr in [r"(?:\A){2}\z(?:\z)", r"(?:^){2}[\p{Han}](?:\b$)"] {
        check_info(&Rule {
            expr,
            flags: Flag::PREFILTER | Flag::UTF8,
            ext: Ext::default(),
            ordered: false,
        });
    }
}

#[cfg(feature = "native")]
#[test]
fn adjacent_repeat_exit_edges_obey_offsets() {
    let unicode = Flag::ALLOWEMPTY | Flag::UTF8 | Flag::UCP | Flag::PREFILTER;
    // Later copies can have a shared interval even when the precise
    // set of possible match lengths contains a gap.
    for (expr, flags, offset) in [
        (r"^(?:[a🙂]Z)?(?:a|b)", unicode, 3),
        (r"^(?:[a🙂]Z)?(?:a|b)", unicode, 5),
        (r"^(?:[a🙂]Z)?(?:a|b)", unicode, 6),
        (r"\Aa(?:[a🙂]Z)?\z|^abcd", unicode, 5),
        (r"^(?:[aé三🙂]Z)?(?:a|b)", unicode, 5),
        (r"^(?:aaa){0,2}(?:[a🙂]Z)?\z", unicode, 4),
        (r"^(?:aaa){0,2}(?:[a🙂]Z)?\z", unicode, 5),
        (r"\A(?:🙂){1,2}(?:Z[a🙂])?\z|^", unicode, 11),
        (r"\A(?:🙂){1,2}(?:[a🙂]Z)?\z|^", unicode, 11),
        (r"^(?:ab)?(?:cd)?", Flag::ALLOWEMPTY, 1),
        (r"^(?:ab)?(?:cd)?", Flag::ALLOWEMPTY, 2),
        (r"^(?:ab)?(?:cd)?", Flag::ALLOWEMPTY, 3),
        (r"^(?:aaa){2,4}(?:é)?k", unicode, 14),
        (r"^(?:🙂)?(?:aaa)?\z", unicode, 5),
        (r"^a(?:é)?(?:é)?\z", unicode, 4),
        (r"\A(?:🙂){0,3}(?:é){0,2}", unicode, 9),
        (r"\Aq(?:🙂){2,4}(?:🙂){0,2}\b", unicode, 12),
    ] {
        check_generated(&Rule {
            expr,
            flags,
            ext: Ext {
                min_offset: offset,
                max_offset: Some(offset),
                ..Ext::default()
            },
            ordered: false,
        });
    }
}

#[cfg(feature = "native")]
#[test]
fn extended_offset_cuts_and_min_length_parity() {
    let unicode = Flag::ALLOWEMPTY | Flag::UTF8 | Flag::UCP | Flag::PREFILTER;
    let utf8_empty = Flag::ALLOWEMPTY | Flag::UTF8;
    let ucp_empty = Flag::ALLOWEMPTY | Flag::UCP | Flag::UTF8;
    let ml_utf8 = Flag::ALLOWEMPTY | Flag::MULTILINE | Flag::UTF8;
    let som_utf8 = Flag::ALLOWEMPTY | Flag::SOM_LEFTMOST | Flag::UTF8;
    for (expr, flags, min_offset, max_offset, min_length) in [
        // Ext validation precedence before unsupported UCP / empty-buffer / never-match checks
        (r"^(?:[a🙂]\b)a", ucp_empty, 3, Some(2), 0),
        (r"^(?:[a🙂]\b)a", ucp_empty, 3, Some(3), 5),
        (r"^(?:ab)?", Flag::UTF8, 4, Some(2), 0),
        (r"a\Ab", Flag::UTF8, 0, Some(2), 5),
        // ComponentRepeat::last() 2-exit pruning & nested nullable repeats (postSubNotePositionHook)
        (r"^(?:é){0,4}\z", unicode, 4, Some(4), 3),
        (r"^(?:ab|🙂){0,4}\z", unicode, 5, Some(5), 0),
        (r"^a(?:(?:ab){0,2}){0,2}", unicode, 6, Some(6), 0),
        (r"^a(?:(?:ab){0,2}){0,2}", unicode, 2, Some(2), 0),
        (r"\Aq(?:(?:ab){0,2}){0,3}", Flag::ALLOWEMPTY, 6, Some(6), 0),
        (r"^(?:(?:ab){0,2}){1,2}k", ucp_empty, 6, Some(6), 0),
        (r"^(?:(?:ab){0,2}){1,2}", unicode, 1, Some(1), 1),
        // 4-state WMat cuts, Unicode class atom splitting, and single-pass pruneExtUnreachable
        (
            r"\Aq(?:[a🙂]\B){1,3}(?:é){2,4}k",
            Flag::UTF8,
            13,
            Some(13),
            0,
        ),
        (
            r"^a(?:[aé三🙂]Z){0,2}(?:[a🙂]\b){0,2}[a🙂]Z",
            unicode,
            4,
            Some(4),
            3,
        ),
        (r"^[a🙂]\b[a🙂]", utf8_empty, 3, Some(3), 0),
        (r"^[a🙂]\B[a🙂]", utf8_empty, 5, Some(5), 0),
        (r"(?m:^)(?:[a🙂]\b){1,2}", utf8_empty, 4, Some(4), 3),
        // Delayed report +1 adjustment, $ / __kfv_eod pooling, trailing \z clearing \b delay
        (r"^a(?:é){0,2}$", utf8_empty, 2, Some(2), 2),
        (r"^a(?:é){0,2}$", ml_utf8, 2, Some(2), 2),
        (r"^(?:[a🙂]\b){1,2}\z", utf8_empty, 4, Some(4), 3),
        (r"^(?:[a🙂]\b|a)\Z", som_utf8, 3, Some(3), 2),
        // Surviving-arm prune_offsets recomputation after pruning delayed top-level arms
        (r"^(?:é){0,2}\b|^a", utf8_empty, 4, Some(4), 4),
        (r"^a(?:[a🙂]Z)?\z|^abcd", unicode, 5, Some(5), 5),
    ] {
        check_generated(&Rule {
            expr,
            flags,
            ext: Ext {
                min_offset,
                max_offset,
                min_length,
                ..Ext::default()
            },
            ordered: false,
        });
    }
}
