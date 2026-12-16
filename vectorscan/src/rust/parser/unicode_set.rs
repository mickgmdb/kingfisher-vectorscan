// Copyright (c) 2015, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Port of unit/internal/unicode_set.cpp. Construct sets through the PCRE
//! parser and exercise the actual Unicode ranges used by the LimEx compiler.

use super::*;
use regex_syntax::hir::{Class, ClassUnicode, ClassUnicodeRange};

fn set(body: &str) -> ClassUnicode {
    let pattern = format!("[{body}]");
    let hir = parse_source(pattern.as_bytes(), Flag::UTF8).unwrap();
    match hir.into_kind() {
        HirKind::Class(Class::Unicode(c)) => c,
        HirKind::Literal(l) => {
            let ch = std::str::from_utf8(&l.0).unwrap().parse::<char>().unwrap();
            ClassUnicode::new([ClassUnicodeRange::new(ch, ch)])
        }
        other => panic!("unexpected set representation {other:?}"),
    }
}

fn check(c: &ClassUnicode, size: usize, indices: &[(usize, char)]) {
    let chars = || c.iter().flat_map(|r| r.start()..=r.end());
    assert_eq!(chars().count(), size);
    assert_eq!(chars().nth(size), None);
    for &(i, ch) in indices {
        assert_eq!(chars().nth(i), Some(ch));
    }
}

fn contains(c: &ClassUnicode, sub: &ClassUnicode) -> bool {
    let mut uncovered = sub.clone();
    uncovered.difference(c);
    uncovered.ranges().is_empty()
}

#[test]
fn basic_1() {
    let mut c = ClassUnicode::empty();
    check(&c, 0, &[]);
    c.union(&set("a"));
    check(&c, 1, &[(0, 'a')]);
    c.difference(&set("a"));
    check(&c, 0, &[]);
}

#[test]
fn range_1() {
    let mut c = set("b-y");
    check(&c, 24, &[(0, 'b'), (23, 'y')]);
    c.union(&set("B-Y"));
    check(&c, 48, &[(0, 'B'), (23, 'Y'), (24, 'b'), (47, 'y')]);
    for body in ["B-y", r"\x00-y", r"B-\x{10ffff}"] {
        let mut remaining = c.clone();
        remaining.difference(&set(body));
        check(&remaining, 0, &[]);
    }
}

#[test]
fn range_2() {
    let upper = set("A-Z");
    check(&upper, 26, &[(0, 'A'), (25, 'Z')]);
    let mut letters = upper.clone();
    letters.union(&set("E-K"));
    assert_eq!(letters, upper);
    letters.union(&set("a-z"));
    check(&letters, 52, &[(0, 'A'), (25, 'Z'), (26, 'a'), (51, 'z')]);
    let mut copy = letters.clone();
    for body in ["a-f", "g", "g-z"] {
        copy.union(&set(body));
        assert_eq!(copy, letters);
    }
    assert!(contains(&copy, &letters));
    assert!(contains(&letters, &copy));
    assert!(contains(&copy, &upper));
    assert!(!contains(&upper, &copy));
}

#[test]
fn range_3() {
    let mut c = set(r"\x{3e8}-\x{2710}");
    check(&c, 9001, &[(0, '\u{3e8}'), (9000, '\u{2710}')]);
    c.difference(&set(r"\x{7d0}-\x{bb8}"));
    check(
        &c,
        8000,
        &[
            (0, '\u{3e8}'),
            (999, '\u{7cf}'),
            (1000, '\u{bb9}'),
            (7999, '\u{2710}'),
        ],
    );
    c.union(&set(r"\x{5dc}-\x{dac}"));
    check(&c, 9001, &[(0, '\u{3e8}'), (9000, '\u{2710}')]);
}

// Three disjoint ranges A, B, C. Index the powerset by a bit for each
// constituent range, independently of how the parser canonicalizes them.
fn sets() -> [ClassUnicode; 8] {
    [
        ClassUnicode::empty(),
        set(r"\x00-\x63"),
        set(r"\x64-\xc7"),
        set(r"\x00-\xc7"),
        set(r"\xc8-\x{12b}"),
        set(r"\x00-\x63\xc8-\x{12b}"),
        set(r"\x64-\x{12b}"),
        set(r"\x00-\x{12b}"),
    ]
}

#[test]
fn subset() {
    let classes = sets();
    for (i, set) in classes.iter().enumerate() {
        for (j, sub) in classes.iter().enumerate() {
            assert_eq!(contains(set, sub), i & j == j, "{i} contains {j}");
        }
    }
}

#[test]
fn set_op() {
    let [empty, a, b, ab, _, ac, bc, abc] = sets();
    let mut t = a.clone();
    for (rhs, expected) in [
        (&a, &a),
        (&empty, &a),
        (&b, &ab),
        (&b, &ab),
        (&a, &ab),
        (&ac, &abc),
    ] {
        t.union(rhs);
        assert_eq!(&t, expected);
    }
    for (rhs, expected) in [
        (&empty, &abc),
        (&b, &ac),
        (&b, &ac),
        (&bc, &a),
        (&abc, &empty),
    ] {
        t.difference(rhs);
        assert_eq!(&t, expected);
    }
}
