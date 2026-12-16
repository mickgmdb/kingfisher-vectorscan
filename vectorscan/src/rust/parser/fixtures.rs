//! Exercise the original Vectorscan negative test corpus, preserving invalid
//! UTF-8 input and exact diagnostic text. The vendored tree is workspace-only.

use super::*;
use crate::{
    rust::{info, logical::Logic, prefilter, Ext},
    Error,
};
use std::{fs, path::Path};

fn fixture(name: &str) -> Option<Vec<u8>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../kingfisher-vectorscan-sys/vectorscan/unit/hyperscan");
    // Cross-compiled test binaries may run on a different host.
    let root = if root.is_dir() {
        root
    } else {
        Path::new("kingfisher-vectorscan-sys/vectorscan/unit/hyperscan").into()
    };
    root.is_dir().then(|| fs::read(root.join(name)).unwrap())
}

#[test]
fn original_unicode_property_names() {
    let Some(input) = fixture("../../src/parser/Parser.rl") else {
        return;
    };
    let native = std::str::from_utf8(&input)
        .unwrap()
        .split_once("readUCP := |*")
        .unwrap()
        .1
        .split_once("*|;")
        .unwrap()
        .0;
    let names = native.lines().filter_map(|line| {
        line.trim_start()
            .strip_prefix('\'')?
            .split_once('\'')
            .map(|(name, _)| name)
    });
    let names = names.collect::<Vec<_>>();
    assert_eq!(names, ucp_table::PROPERTIES);
    for name in names {
        let expr = format!(r"\p{{{name}}}");
        parse_source(expr.as_bytes(), Flag::UTF8)
            .unwrap_or_else(|error| panic!("{expr} failed: {error}"));
    }
}

#[test]
fn bad_patterns_diagnostics() {
    let Some(input) = fixture("bad_patterns.txt") else {
        return;
    };
    let mut failures = vec![];
    let mut cases = 0;
    for line in input.split(|&c| c == b'\n') {
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let colon = line.iter().position(|&c| c == b':').unwrap();
        let hash = line.iter().position(|&c| c == b'#').unwrap();
        let slash = line[..hash].iter().rposition(|&c| c == b'/').unwrap();
        let expr = &line[colon + 2..slash];
        let options = std::str::from_utf8(&line[slash + 1..hash]).unwrap().trim();
        let expected = std::str::from_utf8(&line[hash + 1..]).unwrap().trim_end();
        let mut ext = Ext::default();
        if let Some((_, args)) = options.split_once('{') {
            for item in args.trim_end_matches('}').split(',') {
                let (key, value) = item.split_once('=').unwrap();
                match key {
                    "min_offset" => ext.min_offset = value.parse().unwrap(),
                    "max_offset" => ext.max_offset = Some(value.parse().unwrap()),
                    "min_length" => ext.min_length = value.parse().unwrap(),
                    "edit_distance" => ext.edit_distance = value.parse().unwrap(),
                    "hamming_distance" => ext.hamming_distance = value.parse().unwrap(),
                    _ => panic!("Unknown extended parameter {key}"),
                }
            }
        }
        let mut flags = Flag::empty();
        for c in options.chars().take_while(|&c| c != '{') {
            flags |= match c {
                'i' => Flag::CASELESS,
                's' => Flag::DOTALL,
                'm' => Flag::MULTILINE,
                '8' => Flag::UTF8,
                'W' => Flag::UCP,
                'P' => Flag::PREFILTER,
                'L' => Flag::SOM_LEFTMOST,
                'C' => Flag::COMBINATION,
                'H' => Flag::SINGLEMATCH,
                'V' => Flag::ALLOWEMPTY,
                _ => panic!("Unrecognised flag {c}"),
            };
        }
        let p = Pattern::new(expr.to_vec(), flags, None);
        let message = |e| match e {
            Error::HyperscanCompile(s, _) => s,
            e => panic!("{e}"),
        };
        let actual = if flags.contains(Flag::COMBINATION) {
            Logic::compile(&[p]).err().map(message)
        } else {
            prefilter::parse(&p, false)
                .and_then(|hir| info::validate_hir(&hir, expr, flags, ext))
                .err()
        };
        if actual.as_deref() != Some(expected) {
            failures.push(format!(
                "{}: expected {expected}, got {actual:?}",
                String::from_utf8_lossy(&line[..colon])
            ));
        }
        cases += 1;
    }
    assert_eq!(cases, 164);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn cpp_string(text: &str) -> Vec<u8> {
    let mut expr = vec![];
    let mut chars = text.bytes();
    while let Some(c) = chars.next() {
        match c {
            b'"' => break,
            b'\\' => match chars.next().unwrap() {
                b'0' => break, // hs_compile reads a NUL-terminated C string.
                b't' => expr.push(b'\t'),
                b'n' => expr.push(b'\n'),
                b'x' => {
                    let hex = [chars.next().unwrap(), chars.next().unwrap()];
                    expr.push(u8::from_str_radix(std::str::from_utf8(&hex).unwrap(), 16).unwrap());
                }
                b'\\' => expr.push(b'\\'),
                escape => panic!("Unhandled C++ escape {escape}"),
            },
            c => expr.push(c),
        }
    }
    expr
}

#[test]
fn bad_patterns_cpp() {
    let Some(input) = fixture("bad_patterns.cpp") else {
        return;
    };
    let array = std::str::from_utf8(&input)
        .unwrap()
        .split_once("badPatterns[] = {")
        .unwrap()
        .1
        .split_once("};")
        .unwrap()
        .0;
    let mut accepted = vec![];
    let mut cases = 0;
    for line in array.lines() {
        let Some(text) = line.trim_start().strip_prefix('"') else {
            continue;
        };
        let expr = cpp_string(text);
        if parse_source(&expr, Flag::empty()).is_ok() {
            accepted.push(String::from_utf8_lossy(&expr).into_owned());
        }
        cases += 1;
    }
    assert_eq!(cases, 102);
    assert!(accepted.is_empty(), "{accepted:?}");
}

fn parser_cases(mut run: impl FnMut(Pattern)) {
    let Some(input) = fixture("../internal/parser.cpp") else {
        return;
    };
    let array = std::str::from_utf8(&input)
        .unwrap()
        .split_once("patterns[] = {")
        .unwrap()
        .1
        .split_once("};")
        .unwrap()
        .0;
    let mut cases = 0;
    for line in array.lines() {
        let Some((_, rest)) = line.split_once('"') else {
            continue;
        };
        let (expr, options) = rest.split_once('"').unwrap();
        let mut flags = Flag::empty();
        if options.contains("HS_FLAG_UTF8") {
            flags |= Flag::UTF8;
        }
        if options.contains("HS_FLAG_UCP") {
            flags |= Flag::UCP;
        }
        run(Pattern::new(cpp_string(expr), flags, None));
        cases += 1;
    }
    assert_eq!(cases, 13);
}

#[test]
fn original_parser_clone() {
    parser_cases(|p| {
        // Unsupported components are folded into the normalized HIR during
        // parsing. The Rust tree is owned and self-contained after cloning.
        let hir = parse_source(&p.expression, p.flags | Flag::PREFILTER).unwrap();
        let before = format!("{hir:?}");
        let clone = hir.clone();
        drop(hir);
        assert_eq!(format!("{clone:?}"), before);
    });
}

#[test]
fn original_parser_prefilters() {
    parser_cases(|mut p| {
        p.flags |= Flag::PREFILTER;
        let expr = String::from_utf8_lossy(&p.expression).into_owned();
        crate::BlockDatabase::new(vec![p]).unwrap_or_else(|error| panic!("{expr} failed: {error}"));
    });
}

#[test]
fn original_utf8_validate() {
    let Some(input) = fixture("../internal/utf8_validate.cpp") else {
        return;
    };
    let mut cases = 0;
    for line in std::str::from_utf8(&input).unwrap().lines() {
        let Some(text) = line.trim_start().strip_prefix("{\"") else {
            continue;
        };
        let bytes = cpp_string(text);
        let valid = text
            .split_once("\",")
            .unwrap()
            .1
            .trim_start()
            .starts_with("true");
        let expr = [br"\Q".as_slice(), &bytes, br"\E"].concat();
        if valid {
            assert_eq!(
                super::tests::ends(&expr, Flag::UTF8, &bytes),
                [bytes.len() as u64]
            );
        } else {
            assert_eq!(
                parse_source(&expr, Flag::UTF8).unwrap_err(),
                "Expression is not valid UTF-8."
            );
        }
        cases += 1;
    }
    assert_eq!(cases, 42);
}
