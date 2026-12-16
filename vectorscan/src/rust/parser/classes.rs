// Copyright (c) 2015-2016, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Character set construction from AsciiComponentClass.cpp,
//! Utf8ComponentClass.cpp and ucp_table.cpp. The accepted property names,
//! code points and case pairs follow the version bundled with Vectorscan.

use super::ucp_table::{case_pairs, ranges};
use crate::Flag;
use regex_syntax::{
    ast::{self, Ast, ClassAsciiKind, ClassSet, ClassSetItem, ClassUnicodeKind},
    hir::{Class, ClassBytes, ClassBytesRange, ClassUnicode, ClassUnicodeRange, Hir, HirKind},
};
use std::sync::OnceLock;

// A property may have hundreds of ranges. Store its HIR directly and leave
// a capture marking the position, so the syntax parser never has to read a
// large expanded class. User captures with this prefix are renamed separately.
const MARKER: &str = "__kfv_class";

#[derive(Default)]
pub(super) struct Classes(Vec<Option<Hir>>);

impl Classes {
    pub(super) fn prepare(&mut self, ast: &mut Ast, flags: Flag) -> Result<(), String> {
        let utf8 = flags.contains(Flag::UTF8);
        let caseless = flags.contains(Flag::CASELESS);
        let set = match ast {
            Ast::Literal(lit) if utf8 && caseless => {
                let mut set = CodePoints::default();
                set.add(lit.c, lit.c, flags);
                set
            }
            Ast::ClassBracketed(c) if utf8 && caseless || has_property(&c.kind) => {
                bracket(c, flags)?
            }
            _ => return Ok(()),
        };
        let span = *ast.span();
        let index = self.0.len() as u32;
        self.0.push(Some(set.into_hir(utf8)));
        *ast = Ast::group(ast::Group {
            span,
            kind: ast::GroupKind::CaptureName {
                starts_with_p: false,
                name: ast::CaptureName {
                    span,
                    name: MARKER.into(),
                    index,
                },
            },
            ast: Box::new(Ast::dot(span)),
        });
        Ok(())
    }

    pub(super) fn resolve(&mut self, hir: Hir) -> Hir {
        if self.0.is_empty() || hir.properties().explicit_captures_len() == 0 {
            return hir;
        }
        match hir.into_kind() {
            HirKind::Capture(mut cap) => {
                if cap.name.as_deref() == Some(MARKER) {
                    return self.0[cap.index as usize].take().unwrap();
                }
                cap.sub = Box::new(self.resolve(*cap.sub));
                Hir::capture(cap)
            }
            HirKind::Concat(parts) => {
                Hir::concat(parts.into_iter().map(|p| self.resolve(p)).collect())
            }
            HirKind::Alternation(parts) => {
                Hir::alternation(parts.into_iter().map(|p| self.resolve(p)).collect())
            }
            HirKind::Repetition(mut rep) => {
                rep.sub = Box::new(self.resolve(*rep.sub));
                Hir::repetition(rep)
            }
            _ => unreachable!("a capture must occur below this node"),
        }
    }
}

fn has_property(class: &ClassSet) -> bool {
    fn check(item: &ClassSetItem) -> bool {
        match item {
            ClassSetItem::Unicode(_) => true,
            ClassSetItem::Union(u) => u.items.iter().any(check),
            ClassSetItem::Bracketed(c) => has_property(&c.kind),
            _ => false,
        }
    }
    matches!(class, ClassSet::Item(item) if check(item))
}

// Both the Vectorscan parser and the PCRE1 verifier use these Unicode
// case pairs. They include all members of multi-character equivalence
// classes. Restricting a newer table by code-point age is insufficient
// as some old characters became case-equivalent in later versions.
pub(crate) fn case_equivalents(start: char, end: char) -> impl Iterator<Item = char> {
    static PAIRS: OnceLock<Vec<(u32, u32)>> = OnceLock::new();
    let pairs = PAIRS.get_or_init(|| case_pairs().collect());
    let first = pairs.partition_point(|&(from, _)| from < start as u32);
    pairs[first..]
        .iter()
        .take_while(move |&&(from, _)| from <= end as u32)
        .map(|&(_, to)| char::from_u32(to).unwrap())
}

#[derive(Default)]
struct CodePoints {
    ranges: Vec<ClassUnicodeRange>,
    surrogates: bool,
}

impl CodePoints {
    fn add(&mut self, start: char, end: char, flags: Flag) {
        self.ranges.push(ClassUnicodeRange::new(start, end));
        if !flags.contains(Flag::CASELESS) {
            return;
        }
        if flags.contains(Flag::UTF8) {
            for c in case_equivalents(start, end) {
                self.ranges.push(ClassUnicodeRange::new(c, c));
            }
        } else {
            // In byte mode only ASCII letters have a caseless alternative.
            for (lo, hi) in [('A', 'Z'), ('a', 'z')] {
                let a = start.max(lo);
                let b = end.min(hi);
                if a <= b {
                    self.ranges.push(ClassUnicodeRange::new(
                        char::from(a as u8 ^ 0x20),
                        char::from(b as u8 ^ 0x20),
                    ));
                }
            }
        }
    }

    fn property(&mut self, name: &str) {
        for (lo, hi) in ranges(name) {
            // Rust's scalar ranges have a hole at the surrogate code points.
            self.surrogates |= lo <= 0xdfff && hi >= 0xd800;
            let start = char::from_u32(lo).unwrap_or('\u{e000}');
            let end = char::from_u32(hi).unwrap_or('\u{d7ff}');
            if start <= end {
                self.add(start, end, Flag::empty());
            }
        }
    }

    fn invert(&mut self) {
        let mut set = ClassUnicode::new(std::mem::take(&mut self.ranges));
        set.negate();
        self.ranges.extend_from_slice(set.ranges());
        self.surrogates = !self.surrogates;
    }

    fn into_hir(self, utf8: bool) -> Hir {
        if !utf8 {
            return Hir::class(Class::Bytes(ClassBytes::new(
                self.ranges.into_iter().filter_map(|r| {
                    let lo = u8::try_from(r.start()).ok()?;
                    let hi = u8::try_from(r.end()).unwrap_or(255);
                    Some(ClassBytesRange::new(lo, hi))
                }),
            )));
        }
        if self.ranges.is_empty() && self.surrogates {
            // Retain the native width for a surrogate-only class. Valid
            // UTF-8 data cannot contain the corresponding byte sequences.
            let byte = |lo, hi| {
                Hir::class(Class::Bytes(ClassBytes::new([ClassBytesRange::new(
                    lo, hi,
                )])))
            };
            return Hir::concat(vec![
                Hir::literal([0xed]),
                byte(0xa0, 0xbf),
                byte(0x80, 0xbf),
            ]);
        }
        Hir::class(Class::Unicode(ClassUnicode::new(self.ranges)))
    }
}

fn bracket(c: &ast::ClassBracketed, flags: Flag) -> Result<CodePoints, String> {
    let ClassSet::Item(item) = &c.kind else {
        return Err("Character class operations are not supported.".into());
    };
    let mut set = CodePoints::default();
    add_item(&mut set, item, flags)?;
    if c.negated {
        set.invert();
    }
    Ok(set)
}

fn add_item(set: &mut CodePoints, item: &ClassSetItem, flags: Flag) -> Result<(), String> {
    match item {
        ClassSetItem::Literal(lit) => set.add(lit.c, lit.c, flags),
        ClassSetItem::Range(r) => set.add(r.start.c, r.end.c, flags),
        ClassSetItem::Union(u) => {
            for i in &u.items {
                add_item(set, i, flags)?;
            }
        }
        ClassSetItem::Unicode(c) => {
            let ClassUnicodeKind::Named(name) = &c.kind else {
                return Err("Invalid Unicode property.".into());
            };
            let mut property = CodePoints::default();
            property.property(name);
            if c.negated {
                property.invert();
            }
            set.ranges.extend(property.ranges);
            set.surrogates |= property.surrogates;
        }
        ClassSetItem::Bracketed(c) => {
            // The normalizer emits nested brackets for predefined escapes.
            // Folding applies only to literal values and ranges.
            let sub = bracket(c, Flag::empty())?;
            set.ranges.extend(sub.ranges);
            set.surrogates |= sub.surrogates;
        }
        ClassSetItem::Ascii(c) => {
            use ClassAsciiKind::*;
            let mut ascii = CodePoints::default();
            for b in 0u8..=127 {
                let yes = match c.kind {
                    Alnum => b.is_ascii_alphanumeric(),
                    Alpha => b.is_ascii_alphabetic(),
                    Ascii => true,
                    Blank => b == b' ' || b == b'\t',
                    Cntrl => b.is_ascii_control(),
                    Digit => b.is_ascii_digit(),
                    Graph => b.is_ascii_graphic(),
                    Lower | Upper if flags.contains(Flag::CASELESS) => b.is_ascii_alphabetic(),
                    Lower => b.is_ascii_lowercase(),
                    Upper => b.is_ascii_uppercase(),
                    Print => b.is_ascii_graphic() || b == b' ',
                    Punct => b.is_ascii_punctuation(),
                    Space => b.is_ascii_whitespace() || b == 11,
                    Word => b.is_ascii_alphanumeric() || b == b'_',
                    Xdigit => b.is_ascii_hexdigit(),
                };
                if yes {
                    ascii.add(b.into(), b.into(), Flag::empty());
                }
            }
            if c.negated {
                ascii.invert();
            }
            set.ranges.extend(ascii.ranges);
            set.surrogates |= ascii.surrogates;
        }
        _ => return Err("Character class operations are not supported.".into()),
    }
    Ok(())
}
