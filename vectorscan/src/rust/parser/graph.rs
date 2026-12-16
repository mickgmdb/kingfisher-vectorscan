// Copyright (c) 2015-2021, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Reject impossible assertion paths before allocating a position graph.
//! Like compiler/asserts.cpp, represent each boundary by the wordness of
//! its two neighbours. Beginning and end of data count as non-word bytes.

pub(in super::super) mod depth;

use regex_syntax::hir::{Class, Hir, HirKind, Look};

const NON_WORD_LEFT: u8 = 0b0011;
const WORD_LEFT: u8 = 0b1100;
const NON_WORD_RIGHT: u8 = 0b0101;
const WORD_RIGHT: u8 = 0b1010;
const ALL: u8 = 0b1111;

pub(super) fn possible(hir: &Hir) -> bool {
    hir.properties().minimum_len().is_some()
        && (!hir.properties().look_set().contains_word() || paths(hir).0 != [0; 4])
}

// With no consuming transitions the left and right neighbours stay the
// same. A syntactically nullable path through contradictory assertions,
// for example \b.*\B, cannot produce a zero-width report.
pub(in super::super) fn nullable(hir: &Hir) -> bool {
    fn neighbours(hir: &Hir) -> u8 {
        match hir.kind() {
            HirKind::Empty => ALL,
            HirKind::Look(look) => assertion(*look),
            HirKind::Capture(c) => neighbours(&c.sub),
            HirKind::Repetition(r) if r.min == 0 => ALL,
            HirKind::Repetition(r) => neighbours(&r.sub),
            HirKind::Concat(parts) => parts.iter().fold(ALL, |m, part| m & neighbours(part)),
            HirKind::Alternation(parts) => parts.iter().fold(0, |m, part| m | neighbours(part)),
            HirKind::Literal(_) | HirKind::Class(_) => 0,
        }
    }
    hir.properties().minimum_len() == Some(0) && neighbours(hir) != 0
}

fn assertion(look: Look) -> u8 {
    match look {
        Look::Start | Look::StartLF | Look::StartCRLF => NON_WORD_LEFT,
        Look::End | Look::EndLF | Look::EndCRLF => NON_WORD_RIGHT,
        Look::WordAscii => 0b0110,
        Look::WordAsciiNegate => 0b1001,
        _ => ALL,
    }
}

fn word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn range(start: u32, end: u32) -> u8 {
    let mut mask = if end >= 128 { NON_WORD_RIGHT } else { 0 };
    for b in start..=end.min(127) {
        mask |= if word(b as u8) {
            WORD_RIGHT
        } else {
            NON_WORD_RIGHT
        };
    }
    mask
}

// A four-state relation maps the possible neighbours at one byte boundary
// to those at the next boundary. Compose relations instead of expanding
// the repeated subexpression. This also handles repeated empty assertions.
#[derive(Clone, Copy)]
struct Paths([u8; 4]);

impl Paths {
    fn filter(mask: u8) -> Self {
        Self(std::array::from_fn(|i| mask & (1 << i)))
    }

    fn then(self, next: Self) -> Self {
        Self(self.0.map(|mask| {
            let mut output = 0;
            for (i, &dest) in next.0.iter().enumerate() {
                if mask & (1 << i) != 0 {
                    output |= dest;
                }
            }
            output
        }))
    }

    fn either(self, other: Self) -> Self {
        Self(std::array::from_fn(|i| self.0[i] | other.0[i]))
    }

    fn repeated(self, min: u32, max: Option<u32>) -> Self {
        let mut result = Self::filter(ALL);
        let mut copies = min;
        let mut path = self;
        while copies != 0 {
            if copies & 1 != 0 {
                result = result.then(path);
            }
            path = path.then(path);
            copies >>= 1;
        }
        // A shortest path through four states contains at most three edges.
        for _ in 0..max.map_or(3, |n| (n - min).min(3)) {
            result = result.either(result.then(self));
        }
        result
    }
}

fn paths(hir: &Hir) -> Paths {
    match hir.kind() {
        HirKind::Empty => Paths::filter(ALL),
        HirKind::Look(look) => Paths::filter(assertion(*look)),
        HirKind::Literal(lit) => {
            let bytes = &lit.0;
            let first = if word(bytes[0]) {
                WORD_RIGHT
            } else {
                NON_WORD_RIGHT
            };
            let last = if word(bytes[bytes.len() - 1]) {
                WORD_LEFT
            } else {
                NON_WORD_LEFT
            };
            Paths(std::array::from_fn(|i| {
                if first & (1 << i) == 0 {
                    0
                } else {
                    last
                }
            }))
        }
        HirKind::Class(class) => {
            let possible = match class {
                Class::Bytes(c) => c
                    .ranges()
                    .iter()
                    .fold(0, |m, r| m | range(r.start() as u32, r.end() as u32)),
                Class::Unicode(c) => c
                    .ranges()
                    .iter()
                    .fold(0, |m, r| m | range(r.start() as u32, r.end() as u32)),
            };
            Paths(std::array::from_fn(|i| {
                let bit = 1 << i;
                if bit & possible == 0 {
                    0
                } else if bit & WORD_RIGHT != 0 {
                    WORD_LEFT
                } else {
                    NON_WORD_LEFT
                }
            }))
        }
        HirKind::Capture(c) => paths(&c.sub),
        HirKind::Concat(parts) => parts
            .iter()
            .map(paths)
            .fold(Paths::filter(ALL), Paths::then),
        HirKind::Alternation(parts) => parts
            .iter()
            .map(paths)
            .fold(Paths::filter(0), Paths::either),
        HirKind::Repetition(r) => paths(&r.sub).repeated(r.min, r.max),
    }
}

// Limit expansion before allocating a large counted graph. Repeated literals
// use the literal matcher, simple classes can use a bounded-repeat engine.
// An alternation containing nested loops needs a general-purpose NFA.
#[derive(Default)]
struct Size {
    positions: usize,
    literal: bool,
    branching: bool,
    nested_branches: bool,
    looping: bool,
}

pub(super) fn check_size(hir: &Hir, prefilter: bool) -> Result<(), String> {
    let size = expansion(hir, prefilter)?;
    if size.literal && size.positions > 16_000 || size.positions > 500_000 {
        return Err("Resource limit exceeded.".into());
    }
    Ok(())
}

fn expansion(hir: &Hir, prefilter: bool) -> Result<Size, String> {
    let mut size = Size::default();
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => {}
        HirKind::Literal(l) => {
            size.positions = l.0.len();
            size.literal = true;
        }
        HirKind::Class(_) => size.positions = 1,
        HirKind::Capture(c) => return expansion(&c.sub, prefilter),
        HirKind::Concat(parts) | HirKind::Alternation(parts) => {
            size.branching = matches!(hir.kind(), HirKind::Alternation(_));
            size.literal = !size.branching;
            for part in parts {
                let child = expansion(part, prefilter)?;
                size.literal &= child.literal;
                size.positions = size.positions.saturating_add(child.positions);
                size.nested_branches |= child.nested_branches
                    || (matches!(hir.kind(), HirKind::Alternation(_)) && child.branching);
                size.branching |= child.branching;
                size.looping |= child.looping;
            }
        }
        HirKind::Repetition(r) => {
            size = expansion(&r.sub, prefilter)?;
            let copies = r.max.unwrap_or(r.min.max(1)) as usize;
            size.positions = size.positions.saturating_mul(copies);
            size.literal &= Some(r.min) == r.max;
            if !prefilter
                && size.nested_branches
                && copies > 1
                && size.branching
                && (size.positions > 4096 || (size.looping && size.positions > 512))
            {
                return Err("Pattern is too large.".into());
            }
            size.looping |= r.max.is_none();
        }
    }
    Ok(size)
}
