// Copyright (c) 2015-2017, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Translate the supported subset of Vectorscan syntax into a position graph input.
//! regex-syntax only parses expressions. It never compiles or scans a database.
mod classes;
#[cfg(feature = "chimera")]
pub(crate) use classes::case_equivalents;
mod diagnostics;
pub(super) mod graph;
mod ucp_table;
use super::prefilter::Group;
use crate::{Flag, Pattern};
use regex_syntax::{
    ast::{self, AssertionKind, Ast, ClassSet, RepetitionKind, RepetitionRange},
    hir::{translate::TranslatorBuilder, Hir, HirKind, Look},
};
use std::{fmt::Write, str::Chars};

pub(super) fn parse(pattern: &Pattern, streaming: bool) -> Result<Hir, String> {
    let flags = pattern.flags;
    if streaming && flags.contains(Flag::SOM_LEFTMOST) {
        return Err("To use a SOM expression flag in streaming mode, an SOM precision mode (e.g. HS_MODE_SOM_HORIZON_LARGE) must be specified.".into());
    }
    parse_source(&pattern.expression, flags)
}

pub(super) fn parse_info(bytes: &[u8], flags: Flag) -> Result<Hir, String> {
    translate(bytes, flags | Flag::ALLOWEMPTY, true)
}

pub(super) fn parse_source(bytes: &[u8], flags: Flag) -> Result<Hir, String> {
    translate(bytes, flags, false)
}

pub(super) fn control_verbs(mut bytes: &[u8], mut flags: Flag) -> (&[u8], Flag) {
    // parser/control_verbs.rl accepts these only at the start of the expression.
    loop {
        if let Some(rest) = bytes
            .strip_prefix(b"(*UTF8)")
            .or_else(|| bytes.strip_prefix(b"(*UTF)"))
        {
            flags |= Flag::UTF8;
            bytes = rest;
        } else if let Some(rest) = bytes.strip_prefix(b"(*UCP)") {
            flags |= Flag::UCP;
            bytes = rest;
        } else {
            break;
        }
    }
    (bytes, flags)
}

#[inline]
pub(super) fn plain(bytes: &[u8]) -> bool {
    (1..=super::database::MAX_LENGTH).contains(&bytes.len())
        && bytes
            .iter()
            .all(|&b| b != 0 && b.is_ascii() && !regex_syntax::is_meta_character(char::from(b)))
}

fn translate(bytes: &[u8], flags: Flag, info: bool) -> Result<Hir, String> {
    // Plain bytes are already a single nonempty HIR literal. Keep all
    // syntax, case folding, Unicode and flag interactions on the full
    // parser path. This also avoids constructing an AST when reopening
    // source snapshots of large literal banks.
    if flags.is_empty() && plain(bytes) {
        return Ok(Hir::literal(bytes));
    }
    translate_tree(bytes, flags, info, |_| {})
}

// Graph analysis can retain the distinct paths of an alternation before
// HIR normalization combines byte classes or factors common prefixes.
pub(super) fn translate_tree(
    bytes: &[u8],
    flags: Flag,
    info: bool,
    prepare_graph: impl FnOnce(&mut Ast),
) -> Result<Hir, String> {
    if flags.contains(Flag::SOM_LEFTMOST) {
        for (flag, name) in [
            (Flag::QUIET, "HS_FLAG_QUIET"),
            (Flag::SINGLEMATCH, "HS_FLAG_SINGLEMATCH"),
            (Flag::PREFILTER, "HS_FLAG_PREFILTER"),
        ] {
            if flags.contains(flag) {
                return Err(format!(
                    "{name} is not supported in combination with HS_FLAG_SOM_LEFTMOST."
                ));
            }
        }
    }
    let length = bytes.len();
    let (bytes, flags) = control_verbs(bytes, flags);
    let (source, targets) = normalize(bytes, flags, length - bytes.len())?;
    let mut tree = ast::parse::ParserBuilder::new()
        .nest_limit(128)
        .build()
        .parse(&source)
        .map_err(|e| e.to_string())?;
    let mut classes = classes::Classes::default();
    let mut scope = flags;
    prepare(&mut tree, &mut scope, &mut classes)?;
    prepare_graph(&mut tree);
    let hir = TranslatorBuilder::new()
        .utf8(false)
        .unicode(flags.contains(Flag::UTF8))
        .case_insensitive(flags.contains(Flag::CASELESS))
        .multi_line(flags.contains(Flag::MULTILINE))
        .dot_matches_new_line(flags.contains(Flag::DOTALL))
        .build()
        .translate(&source, &tree)
        .map_err(|e| e.to_string())?;
    let hir = super::prefilter::resolve(classes.resolve(hir), &targets, flags.contains(Flag::UTF8));
    let looks = hir.properties().look_set();
    if looks.contains(Look::Start)
        || looks.contains(Look::StartLF)
        || looks.contains(Look::End)
        || looks.contains(Look::EndLF)
    {
        let anchors = anchor_positions(&tree);
        if anchors.embedded_start {
            return Err("Embedded start anchors not supported.".into());
        }
        if anchors.embedded_end {
            return Err("Embedded end anchors not supported.".into());
        }
        // hs_expression_info builds all copies. Full compilation
        // optimizes leading repeats first (compiler/compiler.cpp).
        if info && anchors.copied_start {
            return Err("Embedded anchors not supported.".into());
        }
        if anchors.end_before_start {
            return Err("Embedded end anchors not supported.".into());
        }
        // A discarded byte-mode class can hide a virtual multiline
        // start. Check that edge while its original branch exists.
        if hir.properties().minimum_len().is_none() && looks.contains(Look::StartLF) {
            analyze(&hir)?;
        }
    }
    let hir = prune_empty_classes(hir).ok_or("Pattern can never match.")?;
    let facts = analyze(&hir)?;
    // In UCP prefilter mode high bytes may satisfy either side of a
    // word assertion. The ASCII-only relation cannot decide these paths.
    let possible = if flags.contains(Flag::PREFILTER | Flag::UCP)
        && hir.properties().look_set().contains_word()
    {
        graph::depth::bounds(&hir, true).is_some()
    } else {
        graph::possible(&hir)
    };
    if !possible {
        return Err("Pattern can never match.".into());
    }
    if !flags.contains(Flag::ALLOWEMPTY) && facts.vacuous {
        return Err(
            "Pattern matches empty buffer; use HS_FLAG_ALLOWEMPTY to enable support.".into(),
        );
    }
    if !info && flags.contains(Flag::SOM_LEFTMOST) && graph::nullable(&hir) {
        return Err(
            "Start of match is not currently supported for patterns which match an empty buffer."
                .into(),
        );
    }
    if !info {
        graph::check_size(&hir, flags.contains(Flag::PREFILTER))?;
    }
    Ok(hir)
}

// A property clipped to byte mode can produce the empty set. regex-syntax
// propagates its unknown minimum width even through an alternation with a
// viable branch. Drop impossible branches before normal graph validation.
fn prune_empty_classes(hir: Hir) -> Option<Hir> {
    if hir.properties().minimum_len().is_some() {
        return Some(hir);
    }
    match hir.into_kind() {
        HirKind::Alternation(parts) => {
            let viable: Vec<_> = parts.into_iter().filter_map(prune_empty_classes).collect();
            (!viable.is_empty()).then(|| Hir::alternation(viable))
        }
        HirKind::Concat(parts) => parts
            .into_iter()
            .map(prune_empty_classes)
            .collect::<Option<Vec<_>>>()
            .map(Hir::concat),
        HirKind::Capture(mut cap) => {
            cap.sub = Box::new(prune_empty_classes(*cap.sub)?);
            Some(Hir::capture(cap))
        }
        HirKind::Repetition(mut rep) => match prune_empty_classes(*rep.sub) {
            Some(sub) => {
                rep.sub = Box::new(sub);
                Some(Hir::repetition(rep))
            }
            None if rep.min == 0 => Some(Hir::empty()),
            None => None,
        },
        _ => None,
    }
}

// ComponentSequence, ComponentAlternation and ComponentRepeat check for
// embedded anchors and vacuity. A conditional zero-width assertion can match
// the empty buffer without being a match at *every* position.
#[derive(Default)]
struct Facts {
    start: bool,
    end: bool,
    only_anchors: bool,
    vacuous: bool,
}

impl Facts {
    // ComponentRepeat checks its body twice. A word assertion occupies
    // a position just as a consuming component does.
    fn check_repeated(&self) -> Result<(), &'static str> {
        if !self.only_anchors {
            if self.start {
                return Err("Embedded start anchors not supported.");
            }
            if self.end {
                return Err("Embedded end anchors not supported.");
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct Anchors {
    start: bool,
    end: bool,
    position: bool,
    embedded_start: bool,
    embedded_end: bool,
    copied_start: bool,
    end_before_start: bool,
}

// Native checks start anchors forward and end anchors backward on
// the component tree before graph construction. Accumulate both errors
// in one traversal so the start check takes precedence.
fn anchor_positions(ast: &Ast) -> Anchors {
    let mut facts = Anchors::default();
    let children = match ast {
        Ast::Group(g) => return anchor_positions(&g.ast),
        Ast::Repetition(r) => {
            let mut inner = anchor_positions(&r.ast);
            // ComponentRepeat checks a looping body twice but allocates
            // only the mandatory copies for an unbounded quantifier.
            let (repeated, copies) = match r.op.kind {
                RepetitionKind::ZeroOrOne => (false, 1),
                RepetitionKind::OneOrMore | RepetitionKind::ZeroOrMore => (true, 1),
                RepetitionKind::Range(RepetitionRange::AtLeast(n)) => (true, n),
                RepetitionKind::Range(
                    RepetitionRange::Exactly(n) | RepetitionRange::Bounded(_, n),
                ) => (n > 1, n),
            };
            if repeated && inner.position {
                inner.embedded_start |= inner.start;
                inner.embedded_end |= inner.end;
            }
            // notePositions rejects a copied start vertex in first().
            // An earlier end barrier already precludes that edge.
            inner.copied_start |= copies > 1 && inner.start && !inner.end_before_start;
            return inner;
        }
        Ast::Concat(c) => &c.asts,
        Ast::Alternation(a) => &a.asts,
        Ast::Assertion(a) => {
            facts.start = matches!(a.kind, AssertionKind::StartLine | AssertionKind::StartText);
            facts.end = matches!(a.kind, AssertionKind::EndLine | AssertionKind::EndText);
            facts.position = !facts.start && !facts.end;
            return facts;
        }
        Ast::Flags(_) | Ast::Empty(_) => return facts,
        _ => {
            facts.position = true;
            return facts;
        }
    };
    for child in children {
        let next = anchor_positions(child);
        if matches!(ast, Ast::Concat(_)) {
            facts.embedded_start |= facts.position && next.start;
            facts.embedded_end |= facts.end && next.position;
            facts.end_before_start |= facts.end && next.start;
        }
        facts.embedded_start |= next.embedded_start;
        facts.embedded_end |= next.embedded_end;
        facts.copied_start |= next.copied_start;
        facts.end_before_start |= next.end_before_start;
        facts.position |= next.position;
        facts.start |= next.start;
        facts.end |= next.end;
    }
    facts
}

fn analyze(hir: &Hir) -> Result<Facts, String> {
    let mut facts = Facts::default();
    match hir.kind() {
        HirKind::Empty => {
            facts.only_anchors = true;
            facts.vacuous = true;
        }
        HirKind::Literal(_) | HirKind::Class(_) => {}
        HirKind::Look(look) => {
            facts.start = matches!(look, Look::Start | Look::StartLF);
            facts.end = matches!(look, Look::End | Look::EndLF);
            facts.only_anchors = facts.start || facts.end;
        }
        HirKind::Capture(c) => return analyze(&c.sub),
        HirKind::Repetition(r) => {
            facts = analyze(&r.sub)?;
            facts.vacuous |= r.min == 0;
            if r.max != Some(1) {
                facts.check_repeated()?;
            }
        }
        HirKind::Alternation(parts) => {
            facts.only_anchors = true;
            for part in parts {
                let next = analyze(part)?;
                facts.only_anchors &= next.only_anchors;
                facts.vacuous |= next.vacuous;
                facts.start |= next.start;
                facts.end |= next.end;
            }
        }
        HirKind::Concat(parts) => {
            facts.only_anchors = true;
            facts.vacuous = true;
            let mut virtual_start = false;
            for part in parts {
                let next = analyze(part)?;
                // A multiline start contributes a virtual newline
                // position. A following start would wire that position
                // back to the graph's start vertex (buildstate.cpp).
                if next.start && (virtual_start || !facts.only_anchors) {
                    return Err("Embedded start anchors not supported.".into());
                }
                virtual_start |= next.start && part.properties().look_set().contains(Look::StartLF);
                if facts.end && (next.start || !next.only_anchors) {
                    return Err("Embedded end anchors not supported.".into());
                }
                facts.only_anchors &= next.only_anchors;
                facts.vacuous &= next.vacuous;
                facts.start |= next.start;
                facts.end |= next.end;
            }
        }
    }
    Ok(facts)
}

// These are the byte and code point sets in ComponentClass.cpp and
// Utf8ComponentClass.cpp. UCP changes names and escapes independently of
// UTF8, which changes how code points are encoded in the input.
fn class_body(name: &str, flags: Flag) -> Option<&'static str> {
    let utf8 = flags.contains(Flag::UTF8);
    let ucp = flags.contains(Flag::UCP);
    Some(match name {
        "horizontal" | "blank" if utf8 => {
            r"\x09\x20\xa0\x{1680}\x{180e}\x{2000}-\x{200a}\x{202f}\x{205f}\x{3000}"
        }
        "horizontal" | "blank" => r"\x09\x20\xa0",
        "vertical" if utf8 => r"\x0a-\x0d\x85\x{2028}\x{2029}",
        "vertical" => r"\x0a-\x0d\x85",
        "space" if !ucp => r"\x09-\x0d\x20",
        "space" => r"\p{Xps}",
        "word" if !ucp => "a-zA-Z0-9_",
        "word" => r"\p{Xwd}",
        "digit" if ucp => r"\p{Nd}",
        "digit" => "0-9",
        "alpha" => r"\p{L}",
        "alnum" => r"\p{Xan}",
        "lower" | "upper" if flags.contains(Flag::CASELESS) => r"\p{L}",
        "lower" => r"\p{Ll}",
        "upper" => r"\p{Lu}",
        "graph" => r"\p{Xgraph}",
        "print" => r"\p{Xprint}",
        "punct" => r"\p{Xpunct}",
        _ => return None,
    })
}

fn add_class(out: &mut String, body: &str, negated: bool) {
    out.push('[');
    if negated {
        out.push('^');
    }
    out.push_str(body);
    out.push(']');
}

fn literal(out: &mut String, ch: char) {
    if ch as u32 <= 255 {
        write!(out, "\\x{:02x}", ch as u32).unwrap();
    } else {
        write!(out, "\\x{{{:x}}}", ch as u32).unwrap();
    }
}

// Parser.rl includes vertical tab among the six whitespace bytes.
fn extended_space(ch: char) -> bool {
    matches!(ch, '\t'..='\r' | ' ')
}

fn escape(
    out: &mut String,
    chars: &mut Chars<'_>,
    flags: Flag,
    class: Option<usize>,
    index: usize,
) -> Result<(), String> {
    let in_class = class.is_some();
    let utf8 = flags.contains(Flag::UTF8);
    let ucp = flags.contains(Flag::UCP);
    let ch = chars
        .next()
        .ok_or_else(|| format!(r"Unescaped \ at end of input, index {index}."))?;
    if in_class && ch.is_ascii_alphabetic() && !"bactnrfehHvVpPoxsSdDwW".contains(ch) {
        return Err(format!(
            r"'\{ch}' at index {index} not supported in a character class."
        ));
    }
    match ch {
        'Z' if !in_class => out.push_str("(?-m:$)"),
        'C' if utf8 => return Err(format!(r"\C is unsupported in UTF8 at index {index}.")),
        'X' if flags.contains(Flag::PREFILTER) => out.push_str("(?s:.+)"),
        'X' => return Err(format!(r"\X unsupported at index {index}.")),
        'c' => {
            let code = chars.next().filter(char::is_ascii).ok_or_else(|| {
                format!(r"\c must be followed by an ASCII character at index {index}.")
            })?;
            literal(out, char::from(code.to_ascii_uppercase() as u8 ^ 0x40));
        }
        'C' if !in_class => out.push_str("(?s:.)"),
        'e' => out.push_str(r"\x1b"),
        'b' if in_class => out.push_str(r"\x08"),
        'b' | 'B' if ucp && flags.contains(Flag::PREFILTER) && !utf8 => (),
        'b' | 'B' if ucp && !flags.contains(Flag::PREFILTER) => {
            return Err(format!(r"\{ch} unsupported in UCP mode at index {index}."))
        }
        'b' | 'B' if diagnostics::quantifier(chars.as_str()) => {
            return Err(format!("Invalid repeat at index {}.", index + 2));
        }
        'b' | 'B' if ucp && utf8 => write!(out, r"\{ch}").unwrap(),
        'b' | 'B' if utf8 => write!(out, "(?-u:\\{ch})").unwrap(),
        'h' | 'H' | 'v' | 'V' | 's' | 'S' | 'd' | 'D' | 'w' | 'W' => {
            let name = match ch.to_ascii_lowercase() {
                'h' => "horizontal",
                'v' => "vertical",
                's' => "space",
                'd' => "digit",
                _ => "word",
            };
            // Only explicit ranges are case-folded by Vectorscan. Unicode
            // folding of an ASCII word class would add e.g. the Kelvin sign.
            let no_fold = !in_class && utf8 && name == "word";
            if no_fold {
                out.push_str("(?-i:");
            }
            add_class(
                out,
                class_body(name, flags).unwrap(),
                ch.is_ascii_uppercase(),
            );
            if no_fold {
                out.push(')');
            }
        }
        'p' | 'P' => {
            let mut negated = ch == 'P';
            let mut offset = index + 2;
            let property = if let Some(braced) = chars.as_str().strip_prefix('{') {
                let (name, rest) = braced.split_once('}').ok_or_else(|| {
                    format!("Malformed property at index {}.", class.unwrap_or(index))
                })?;
                *chars = rest.chars();
                offset += 1;
                if let Some(name) = name.strip_prefix('^') {
                    negated = !negated;
                    offset += 1;
                    name
                } else {
                    name
                }
            } else {
                let name = chars
                    .as_str()
                    .get(..1)
                    .ok_or_else(|| format!("Malformed property at index {index}."))?;
                chars.next();
                name
            };
            diagnostics::check_property(property, offset, class.unwrap_or(index))?;
            let kind = if negated { 'P' } else { 'p' };
            write!(out, r"[\{kind}{{{property}}}]").unwrap();
        }
        '0'..='7' => {
            let mut value = ch.to_digit(8).unwrap();
            for _ in 0..2 {
                let Some(digit) = chars.clone().next().and_then(|c| c.to_digit(8)) else {
                    break;
                };
                value = value * 8 + digit;
                chars.next();
            }
            if value > 255 && !utf8 {
                return Err(format!(
                    r"Octal value is greater than \377 at index {index}."
                ));
            }
            literal(out, char::from_u32(value).unwrap());
        }
        '8' | '9' => out.push(ch),
        'u' | 'U' | 'N' | 'l' | 'L' => {
            return Err(format!(r"'\{ch}' at index {index} not supported."))
        }
        'R' | 'K' | 'k' | 'G' => return Err(format!(r"\{ch} at index {index} not supported.")),
        'g' => return Err(format!(r"Invalid reference after \g at index {index}.")),
        'o' | 'x' if ch == 'o' || chars.as_str().starts_with('{') => {
            let (radix, detail) = if ch == 'o' {
                (8, "non-octal or missing braces")
            } else {
                (16, "non-hex or missing }")
            };
            let error =
                |what: &str| format!(r"Value in \{ch}{{...}} sequence is {what} at index {index}.");
            let (digits, rest) = chars
                .as_str()
                .strip_prefix('{')
                .and_then(|r| r.split_once('}'))
                .ok_or_else(|| error(detail))?;
            if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
                return Err(error(detail));
            }
            let value = u32::from_str_radix(digits, radix)
                .ok()
                .filter(|&n| n <= char::MAX as u32)
                .ok_or_else(|| error("too large"))?;
            if !utf8 && value > 255 {
                return Err(if ch == 'x' {
                    format!(r"Hexadecimal value is greater than \xFF at index {index}.")
                } else {
                    error("too large")
                });
            }
            if let Some(c) = char::from_u32(value) {
                literal(out, c);
            } else if in_class {
                // Keep the numeric endpoint for ordering and clipping below.
                write!(out, r"\x{{{value:x}}}").unwrap();
            } else {
                // Vectorscan accepts surrogates in numeric escapes. They all
                // have width three, and none can occur in valid UTF-8 input.
                out.push_str(r"[\p{Cs}]");
            }
            *chars = rest.chars();
        }
        'x' if !chars.as_str().starts_with('{') => {
            let mut value = 0;
            for _ in 0..2 {
                let Some(digit) = chars.clone().next().and_then(|c| c.to_digit(16)) else {
                    break;
                };
                value = value * 16 + digit;
                chars.next();
            }
            literal(out, char::from_u32(value).unwrap());
        }
        _ if ch.is_ascii_alphabetic() && !"abBfnrtAz".contains(ch) => literal(out, ch),
        _ if !ch.is_ascii() || extended_space(ch) || matches!(ch, '<' | '>') => literal(out, ch),
        _ => {
            out.push('\\');
            out.push(ch);
        }
    }
    Ok(())
}

// A raw hyphen separates two literals only when the preceding atom is
// available as a range start. PCRE treats the first hyphen of [--a] and
// the one immediately after a complete range as literals.
#[derive(Default)]
enum RangeState {
    #[default]
    Empty,
    // readClass allows a literal ] before any real item. An empty
    // quote can precede or follow the optional negation.
    Open,
    Negated,
    Start(u32),
    Dash(u32),
}

impl RangeState {
    fn consume(&mut self, out: &mut String, before: usize, index: usize) -> Result<(), String> {
        let token = &out[before..];
        if token.is_empty() {
            return Ok(());
        }
        let endpoint = if let Some(hex) = token.strip_prefix(r"\x") {
            u32::from_str_radix(hex.trim_matches(&['{', '}'][..]), 16).ok()
        } else if let Some(s) = token.strip_prefix('\\') {
            s.chars().next().map(|b| match b {
                'a' => '\x07',
                'f' => '\x0c',
                't' => '\t',
                'n' => '\n',
                'r' => '\r',
                c => c,
            } as u32)
        } else if token.starts_with('[') {
            None
        } else {
            token.chars().next().map(u32::from)
        };
        let surrogate = |n| (0xd800..=0xdfff).contains(&n);
        *self = match (&*self, endpoint) {
            (Self::Dash(a), Some(b)) if *a > b => {
                return Err(format!(
                    "Range out of order in character class at index {index}."
                ))
            }
            // A range may start or end inside the surrogate gap in Rust's
            // scalar values. Leave a Cs class for the gap and a separate
            // scalar range for any characters on either side.
            (Self::Dash(a), Some(b)) if surrogate(*a) => {
                if surrogate(b) {
                    out.truncate(before - 1); // The start already emitted Cs.
                } else {
                    out.insert_str(before - 1, r"\x{e000}");
                }
                Self::Empty
            }
            (state, Some(b)) if surrogate(b) => {
                out.truncate(before);
                if matches!(state, Self::Dash(_)) {
                    out.push_str(r"\x{d7ff}[\p{Cs}]");
                    Self::Empty
                } else {
                    out.push_str(r"[\p{Cs}]");
                    Self::Start(b)
                }
            }
            (Self::Dash(_), _) | (_, None) => Self::Empty,
            (_, Some(b)) => Self::Start(b),
        };
        Ok(())
    }
}

fn normalize(bytes: &[u8], flags: Flag, prefix: usize) -> Result<(String, Vec<usize>), String> {
    const INVALID_UTF8: &str = "Expression is not valid UTF-8.";
    let utf8 = flags.contains(Flag::UTF8);
    // Keep high bytes intact until after quote and escape handling. Each
    // occupies exactly one position, even for valid multi-byte UTF-8 input.
    let byte_text;
    let source = if !utf8 && !bytes.is_ascii() {
        byte_text = bytes.iter().copied().map(char::from).collect::<String>();
        byte_text.as_str()
    } else {
        std::str::from_utf8(bytes).map_err(|_| INVALID_UTF8)?
    };
    let mut chars = source.chars();
    let mut out = String::with_capacity(source.len());
    let mut class = None;
    let mut quoted = false;
    let mut range = RangeState::Empty;
    let prefilter = flags.contains(Flag::PREFILTER);
    let mut references = diagnostics::References::default();
    let mut consumed = 0;
    let mut offset = prefix;
    let mut extended = false;
    let mut caseless = flags.contains(Flag::CASELESS);
    let mut modes: Vec<(bool, bool, usize, Group)> = Vec::new();
    let mut unsupported = None;
    let mut repeatable = false;
    'scan: while let Some(ch) = chars.next() {
        let start = source.len() - chars.as_str().len() - ch.len_utf8();
        let index = if utf8 || source.len() == bytes.len() {
            prefix + start
        } else {
            // High bytes expanded into one Latin-1 scalar each for Chars.
            offset += source[consumed..start].chars().count();
            consumed = start;
            offset
        };
        let in_class = class.is_some();
        let before = out.len();
        let rest = chars.as_str();
        // Parser.rl's readQuotedClass adds each literal separately.
        // The first can end a range and the last can start another.
        // Quote markers themselves consume no class or repeat position.
        if ch == '\\' && (rest.starts_with('E') || (!quoted && rest.starts_with('Q'))) {
            quoted = chars.next() == Some('Q');
            continue;
        }
        if quoted {
            literal(&mut out, ch);
            if in_class {
                range.consume(&mut out, before, index)?;
            } else {
                repeatable = true;
            }
            continue;
        }
        let can_repeat = repeatable;
        if !in_class && !(extended && (extended_space(ch) || ch == '#')) {
            repeatable = match ch {
                '(' if rest.starts_with("?#") => can_repeat,
                '(' | '|' | '^' | '$' => false,
                '\\' if rest.starts_with(['b', 'B', 'z', 'Z', 'A']) => false,
                _ => true,
            };
        }
        if ch == '[' {
            diagnostics::posix(rest, in_class, index)?;
        }
        if matches!(range, RangeState::Dash(_))
            && in_class
            && ((ch == '[' && rest.starts_with(':'))
                || (ch == '\\'
                    && rest
                        .starts_with(['d', 'D', 's', 'S', 'w', 'W', 'h', 'H', 'v', 'V', 'p', 'P'])))
        {
            return Err(format!(
                "Invalid range in character class at index {index}."
            ));
        }
        match ch {
            '\\' => {
                // Parser.rl consumes one byte after a generic escape. The
                // lead byte can finish a class range before the remaining
                // UTF-8 continuation bytes trigger a parse error.
                if let Some(&lead) = rest.as_bytes().first().filter(|b| utf8 && !b.is_ascii()) {
                    if in_class {
                        literal(&mut out, char::from(lead));
                        range.consume(&mut out, before, index)?;
                    }
                    return Err(INVALID_UTF8.into());
                }
                if !in_class && rest.starts_with(['1', '2', '3', '4', '5', '6', '7', '8', '9']) {
                    let digits = references.reference(rest, index)?;
                    if digits != 0 {
                        chars = rest[digits..].chars();
                        references.placeholder(&mut out);
                        continue;
                    }
                }
                if !in_class {
                    if let Some(after) = rest.strip_prefix('g') {
                        chars = references.reference_g(after, index)?.chars();
                        references.placeholder(&mut out);
                        continue;
                    }
                    if let Some((name, tail)) = rest
                        .strip_prefix("k<")
                        .and_then(|s| s.split_once('>'))
                        .or_else(|| rest.strip_prefix("k'").and_then(|s| s.split_once('\'')))
                        .or_else(|| rest.strip_prefix("k{").and_then(|s| s.split_once('}')))
                    {
                        references.named(name);
                        chars = tail.chars();
                        references.placeholder(&mut out);
                        continue;
                    }
                }
                escape(&mut out, &mut chars, flags, class, index)?;
            }
            '-' if in_class => {
                if let RangeState::Start(lo) = range {
                    if !rest.starts_with(']') {
                        out.push('-');
                        range = RangeState::Dash(lo);
                        continue;
                    }
                }
                literal(&mut out, '-');
            }
            '&' if in_class && rest.starts_with('&') => {
                return Err(format!(
                    "Character class intersection/subtraction is not supported at index {index}."
                ));
            }
            '[' if in_class => {
                // The only permitted source-level nested brackets are POSIX
                // names. The translator also sees generated class unions.
                let rest = chars.as_str().strip_prefix(':').ok_or_else(|| {
                    format!("Nested character classes are not supported at index {index}.")
                })?;
                let (name, rest) = rest
                    .split_once(":]")
                    .filter(|(name, _)| !name.contains(']'))
                    .ok_or_else(|| {
                        format!("Nested character classes are not supported at index {index}.")
                    })?;
                let negated = name.starts_with('^');
                let body = name.strip_prefix('^').unwrap_or(name);
                if !matches!(
                    body,
                    "alnum"
                        | "alpha"
                        | "ascii"
                        | "blank"
                        | "cntrl"
                        | "digit"
                        | "graph"
                        | "lower"
                        | "print"
                        | "punct"
                        | "space"
                        | "upper"
                        | "word"
                        | "xdigit"
                ) {
                    return Err(format!("Invalid POSIX named class at index {index}."));
                }
                let mut current = flags;
                current.set(Flag::CASELESS, caseless);
                if let Some(body) = class_body(body, current).filter(|_| flags.contains(Flag::UCP))
                {
                    add_class(&mut out, body, negated);
                } else {
                    write!(&mut out, "[:{name}:]").unwrap();
                }
                chars = rest.chars();
            }
            '[' => {
                range = RangeState::Open;
                class = Some(index);
                out.push('[');
            }
            '^' if in_class && matches!(range, RangeState::Open) => {
                range = RangeState::Negated;
                out.push('^');
                continue;
            }
            ']' if in_class && matches!(range, RangeState::Open | RangeState::Negated) => {
                literal(&mut out, ']')
            }
            ']' if in_class => {
                class = None;
                out.push(']');
            }
            _ if in_class && (ch.is_whitespace() || matches!(ch, '#' | '~')) => {
                literal(&mut out, ch)
            }
            '(' if !in_class && chars.as_str().starts_with("?#") => {
                if !chars.any(|c| c == ')') {
                    return Err("Unterminated comment.".into());
                }
            }
            '*' | '+' | '?' | '{' if !in_class => {
                let (token, tail) = if ch == '{' {
                    if !diagnostics::quantifier(&source[start..]) {
                        literal(&mut out, ch);
                        continue;
                    }
                    let (range, tail) = rest.split_once('}').unwrap();
                    let (min, max) = range.split_once(',').unwrap_or((range, range));
                    let min = min
                        .parse::<u32>()
                        .map_err(|_| format!("Number is too big at index {index}."))?;
                    if !max.is_empty() {
                        let max = max
                            .parse::<u32>()
                            .map_err(|_| format!("Number is too big at index {index}."))?;
                        if min > max || max == 0 {
                            return Err(format!("Invalid repeat at index {index}."));
                        }
                    }
                    (&source[start..start + range.len() + 2], tail)
                } else {
                    (&source[start..start + 1], rest)
                };
                if !can_repeat {
                    return Err(format!("Invalid repeat at index {index}."));
                }
                repeatable = false;
                out.push_str(token);
                let tail = if let Some(rest) = tail.strip_prefix('+') {
                    unsupported.get_or_insert("Possessive quantifiers are not supported.");
                    rest
                } else if let Some(rest) = tail.strip_prefix('?') {
                    out.push('?');
                    rest
                } else {
                    tail
                };
                if diagnostics::quantifier(tail) {
                    return Err(format!(
                        "Invalid repeat at index {}.",
                        index + source[start..].len() - tail.len()
                    ));
                }
                chars = tail.chars();
            }
            '(' if !in_class => {
                if let Some(verb) = rest.strip_prefix('*') {
                    return Err(diagnostics::verb(verb, index));
                }
                if let Some((name, tail)) = rest.strip_prefix("?P=").and_then(|s| s.split_once(')'))
                {
                    references.named(name);
                    repeatable = true;
                    chars = tail.chars();
                    references.placeholder(&mut out);
                    continue;
                }
                references.group(rest, index)?;
                let (old_x, old_i) = (extended, caseless);
                let mut group = Group::Ordinary;
                if let Some(spec) = rest.strip_prefix('?') {
                    if let Some((modifiers, tail)) = diagnostics::modifiers(spec) {
                        let mut enable = true;
                        for c in modifiers.chars() {
                            match c {
                                'i' => caseless = enable,
                                'x' => extended = enable,
                                '-' => enable = false,
                                _ => (),
                            }
                        }
                        chars = tail[1..].chars();
                        if tail.starts_with(')') {
                            if diagnostics::quantifier(chars.as_str()) {
                                return Err(format!(
                                    "Invalid repeat at index {}.",
                                    index + rest.len() - tail.len() + 2
                                ));
                            }
                            if !modifiers.is_empty() {
                                write!(out, "(?{modifiers})").unwrap();
                            }
                            continue 'scan;
                        }
                        write!(out, "(?{modifiers}:").unwrap();
                    } else if let Some(tail) = ["=", "!", "<=", "<!"]
                        .iter()
                        .find_map(|prefix| spec.strip_prefix(prefix))
                    {
                        group = Group::Assertion(out.len());
                        unsupported.get_or_insert("Zero-width assertions are not supported.");
                        chars = tail.chars();
                        out.push_str("(?:");
                    } else if let Some(tail) = spec.strip_prefix('>') {
                        unsupported.get_or_insert("Atomic groups are unsupported.");
                        chars = tail.chars();
                        out.push_str("(?:");
                    } else if let Some(label) = spec.strip_prefix('(') {
                        unsupported.get_or_insert("Conditional references are not supported.");
                        let mut define = false;
                        if label.starts_with('?') {
                            // The nested lookaround consumes its own closing ')'.
                            chars = spec.chars();
                        } else {
                            let (name, tail) = label.split_once(')').ok_or_else(|| {
                                format!("Conditional subpattern unsupported at index {index}.")
                            })?;
                            references.condition(name, index)?;
                            define = name == "DEFINE";
                            chars = tail.chars();
                        }
                        group = Group::Conditional {
                            branches: 1,
                            define,
                        };
                        out.push_str("(?:");
                    } else if let Some((name, tail)) = spec
                        .strip_prefix('\'')
                        .and_then(|s| s.split_once('\''))
                        .or_else(|| {
                            spec.strip_prefix("P<")
                                .or_else(|| spec.strip_prefix('<'))
                                .and_then(|s| s.split_once('>'))
                        })
                    {
                        if !name.bytes().all(|c| c == b'_' || c.is_ascii_alphanumeric()) {
                            return Err(format!(
                                "Unrecognised character after (? at index {index}."
                            ));
                        }
                        if prefilter {
                            write!(out, "(?<c{}>", references.capture_id()).unwrap();
                        } else {
                            write!(out, "(?<{name}>").unwrap();
                        }
                        chars = tail.chars();
                    } else {
                        return Err(format!("Unrecognised character after (? at index {index}."));
                    }
                } else if prefilter {
                    write!(out, "(?<c{}>", references.capture_id()).unwrap();
                } else {
                    out.push('(');
                }
                modes.push((old_x, old_i, index, group));
            }
            '|' if !in_class => {
                if let Some((_, _, _, group)) = modes.last_mut() {
                    group.alternate();
                }
                out.push('|');
            }
            ')' if !in_class => {
                let group;
                (extended, caseless, _, group) = modes
                    .pop()
                    .ok_or_else(|| format!("Unmatched parentheses at index {index}."))?;
                if matches!(group, Group::Assertion(_)) && diagnostics::quantifier(rest) {
                    return Err(format!("Invalid repeat at index {}.", index + 1));
                }
                repeatable = !matches!(group, Group::Assertion(_));
                group.close(&mut out, index)?;
            }
            '#' if extended && !in_class => {
                if !chars.any(|c| c == '\n') {
                    return Err("Unterminated comment.".into());
                }
                out.push('\n');
            }
            // In (?x) mode regex-syntax discards all Unicode whitespace.
            // Parser.rl treats every multibyte UTF-8 scalar as a literal.
            _ if !ch.is_ascii() && (!utf8 || (extended && ch.is_whitespace())) => {
                literal(&mut out, ch)
            }
            _ => out.push(ch),
        }
        if in_class && class.is_some() {
            range.consume(&mut out, before, index)?;
        }
    }
    if let Some(open) = class {
        return Err(format!(
            "Unterminated character class starting at index {open}."
        ));
    }
    if let Some((_, _, index, _)) = modes.last() {
        return Err(format!(
            "Missing close parenthesis for group started at index {index}."
        ));
    }
    let targets = references.validate(prefilter)?;
    if !prefilter {
        if let Some(error) = unsupported {
            return Err(error.into());
        }
    }
    Ok((out, targets))
}

fn prepare(ast: &mut Ast, flags: &mut Flag, classes: &mut classes::Classes) -> Result<(), String> {
    let utf8 = flags.contains(Flag::UTF8);
    let ucp = flags.contains(Flag::UCP);
    let set_case = |flags: &mut Flag, state: &ast::Flags| {
        if let Some(caseless) = state.flag_state(ast::Flag::CaseInsensitive) {
            flags.set(Flag::CASELESS, caseless);
        }
    };
    match ast {
        Ast::Flags(f) => set_case(flags, &f.flags),
        Ast::Literal(_) => classes.prepare(ast, *flags)?,
        Ast::ClassBracketed(c) => {
            if !matches!(&c.kind, ClassSet::Item(_)) {
                return Err("Character class operations are not supported.".into());
            }
            classes.prepare(ast, *flags)?;
        }
        Ast::Repetition(r) => {
            if matches!(*r.ast, Ast::Repetition(_) | Ast::Assertion(_)) {
                return Err("Invalid or unsupported possessive repeat.".into());
            }
            if let RepetitionKind::Range(ref range) = r.op.kind {
                if matches!(
                    range,
                    RepetitionRange::Exactly(0) | RepetitionRange::Bounded(_, 0)
                ) {
                    return Err("Invalid repeat.".into());
                }
                let max = match *range {
                    RepetitionRange::Exactly(n)
                    | RepetitionRange::AtLeast(n)
                    | RepetitionRange::Bounded(_, n) => n,
                };
                if max > 32767 {
                    return Err("Bounded repeat is too large.".into());
                }
            }
            prepare(&mut r.ast, flags, classes)?;
        }
        Ast::Group(group) => {
            if let ast::GroupKind::CaptureName { name, .. } = &mut group.kind {
                // Keep user captures distinct from the assertion markers we
                // insert below. Source-level names were validated separately.
                if name.name.starts_with("__kfv_") {
                    name.name.insert_str(0, "user_");
                }
            }
            let mut scope = *flags;
            if let Some(local) = group.flags() {
                set_case(&mut scope, local);
            }
            prepare(&mut group.ast, &mut scope, classes)?;
        }
        Ast::Concat(c) => {
            for a in &mut c.asts {
                prepare(a, flags, classes)?;
            }
        }
        Ast::Alternation(a) => {
            for a in &mut a.asts {
                prepare(a, flags, classes)?;
            }
        }
        Ast::Assertion(a)
            if a.kind == AssertionKind::EndLine
                || (utf8 && a.kind == AssertionKind::NotWordBoundary)
                || (utf8 && ucp && a.kind == AssertionKind::WordBoundary) =>
        {
            // Preserve the distinction between '$' (also before a final LF)
            // and '\z' through HIR translation. The translator handles inline
            // (?m) scopes, yielding EndLF for a multiline marker instead.
            let span = a.span;
            let name = ast::CaptureName {
                span,
                // ASCII non-boundaries in UTF-8 still require a code point boundary.
                name: if a.kind == AssertionKind::EndLine {
                    "__kfv_eod"
                } else if ucp && a.kind == AssertionKind::WordBoundary {
                    "__kfv_ucp_boundary"
                } else if ucp {
                    "__kfv_ucp_nonword"
                } else {
                    "__kfv_utf8_nonword"
                }
                .into(),
                index: 0,
            };
            let inner = std::mem::replace(ast, Ast::empty(span));
            *ast = Ast::group(ast::Group {
                span,
                kind: ast::GroupKind::CaptureName {
                    starts_with_p: false,
                    name,
                },
                ast: Box::new(inner),
            });
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{rust::BlockDatabase, Scan};

    #[test]
    fn literal_shortcut_preserves_syntax_and_validation() {
        for byte in 0..=255u8 {
            let expr = [b'x', byte, b'y'];
            assert_eq!(
                parse_source(&expr, Flag::empty()),
                translate_tree(&expr, Flag::empty(), false, |_| {}),
                "byte {byte}"
            );
        }
        for expr in [
            &b"abc"[..],
            b"(*UTF)key",
            b"a{2,4}",
            br"\w",
            br"a|b",
            br"[az]",
            b"",
        ] {
            for flags in [Flag::empty(), Flag::CASELESS, Flag::SOM_LEFTMOST] {
                assert_eq!(
                    parse_source(expr, flags),
                    translate_tree(expr, flags, false, |_| {})
                );
            }
        }
    }

    pub(super) fn ends(expr: &[u8], flags: Flag, data: &[u8]) -> Vec<u64> {
        let db = BlockDatabase::new(vec![Pattern::new(expr.to_vec(), flags, None)]).unwrap();
        let mut ends = Vec::new();
        db.create_scanner()
            .unwrap()
            .scan(data, |_, _, to, _| {
                ends.push(to);
                Scan::Continue
            })
            .unwrap();
        ends
    }

    #[test]
    fn zero_width_and_unconditional_empty_are_distinct() {
        for expr in [r"^", r"$", r"\A", r"\z", r"\b", r"\B", "^a*$", r"\ba?\b"] {
            parse_source(expr.as_bytes(), Flag::empty()).unwrap();
            assert!(parse_source(expr.as_bytes(), Flag::SOM_LEFTMOST | Flag::ALLOWEMPTY).is_err());
        }
        for expr in ["", "a?", "a|", "(?:a?b*)+", "(a|b)*"] {
            assert!(parse_source(expr.as_bytes(), Flag::empty()).is_err());
            parse_source(expr.as_bytes(), Flag::ALLOWEMPTY).unwrap();
        }
        assert_eq!(ends(br"\b", Flag::empty(), b"a!"), [0, 1]);
    }

    #[test]
    fn rejects_invalid_repeats_flags_and_embedded_anchors() {
        for expr in [
            "a++", "a**", "a{0}", "a{0,0}", r"\b?", "a^a", "a$b", "(^a)+", "(?u:.)", "(?R:a)",
            "(?U:a+)",
        ] {
            assert!(
                parse_source(expr.as_bytes(), Flag::ALLOWEMPTY).is_err(),
                "{expr}"
            );
        }
        for expr in ["(a+)+", "a{0,}", "a{0,2}", "(?:^a|b$)", "a+?"] {
            parse_source(expr.as_bytes(), Flag::ALLOWEMPTY).unwrap();
        }
        assert!(parse_source(br"\C", Flag::UTF8).is_err());
        assert!(parse_source(br"\bw", Flag::UCP).is_err());
    }

    #[test]
    fn anchor_checks_precede_unreachable_branch_pruning() {
        for (expr, expected) in [
            (r"^\p{Han}+$\B", "Embedded end anchors not supported."),
            (r"(?m:^)\A\z\b", "Embedded end anchors not supported."),
            (r"$a^", "Embedded start anchors not supported."),
            (r"(?:\A){2}", "Embedded anchors not supported."),
            (r"\p{Greek}", "Pattern can never match."),
        ] {
            assert_eq!(
                parse_info(expr.as_bytes(), Flag::empty()).unwrap_err(),
                expected,
                "{expr}"
            );
        }
    }

    #[test]
    fn repeat_diagnostics_and_boundary_paths() {
        for (source, index) in [
            ("?", 0),
            ("^?", 1),
            ("a|+", 2),
            ("a(?m)?", 5),
            ("(?x)  *", 6),
            ("(?x)\x0b*", 5),
        ] {
            assert_eq!(
                parse_info(source.as_bytes(), Flag::empty()).unwrap_err(),
                format!("Invalid repeat at index {index}.")
            );
        }
        for source in [r"a{2,4}\B$", r"(?:a\b){2}", r"^\B\w+"] {
            assert_eq!(
                parse_info(source.as_bytes(), Flag::empty()).unwrap_err(),
                "Pattern can never match."
            );
        }
        for source in [
            r"a{2,4}\b$",
            r"(?:a\b!){2}",
            r"^\B\W+",
            r"(?:foo|bar){1000}",
        ] {
            parse_source(source.as_bytes(), Flag::empty()).unwrap();
        }
        assert_eq!(
            ends(
                r"^\bé".as_bytes(),
                Flag::PREFILTER | Flag::UTF8 | Flag::UCP,
                "é".as_bytes()
            ),
            [2]
        );
    }

    #[test]
    fn quoted_and_binary_literals() {
        let f = Flag::empty();
        assert_eq!(ends(b"\\Q\xff.[#]\\E", f, b".\xff.[#]"), [6]);
        assert_eq!(ends(br"(?x)\Q a\E[ #]", f, b" a# a "), [3, 6]);
        assert_eq!(ends(br"[]\b]", f, b"]\x08"), [1, 2]);
        assert_eq!(ends(br"\0\123\x{ff}", f, b"\x00S\xff"), [3]);
        assert_eq!(ends(br"[\Q.\E]", f, b"a."), [2]);
        assert_eq!(ends(b"(?x) a # [ ignored\n b", f, b"ab"), [2]);
    }

    #[test]
    fn quoted_class_ranges() {
        let f = Flag::empty();
        assert_eq!(ends(br"[\Qab\E-e]", f, b"-abcde"), [2, 3, 4, 5, 6]);
        assert_eq!(
            ends(br"[a-\Qcf\E-j]", f, b"abcde-fghijk"),
            [1, 2, 3, 7, 8, 9, 10, 11]
        );
        assert_eq!(
            ends(br"(?i:[\Qab\E-z])", Flag::UTF8, "-mKKſ".as_bytes()),
            [2, 3, 6, 8]
        );
        for (expr, index) in [(r"[z-\Qab\E]", 5), (r"[\Qαβ\E-A]", 10)] {
            assert_eq!(
                parse_info(expr.as_bytes(), Flag::UTF8).unwrap_err(),
                format!("Range out of order in character class at index {index}.")
            );
        }
    }

    #[test]
    fn extended_mode_whitespace() {
        // A pattern consisting of one non-ASCII space still consumes input.
        for ch in [
            '\u{85}', '\u{a0}', '\u{1680}', '\u{2009}', '\u{2028}', '\u{3000}',
        ] {
            let expr = format!("(?x) {ch} ");
            let data = format!(" {ch}\n");
            assert_eq!(
                ends(expr.as_bytes(), Flag::UTF8, data.as_bytes()),
                [1 + ch.len_utf8() as u64]
            );
        }
        assert_eq!(ends(b"(?x)a\x0bb", Flag::empty(), b"ab a\x0bb"), [2]);
        assert_eq!(ends(b"(?x)a\\\x0bb", Flag::empty(), b"ab a\x0bb"), [6]);
    }

    #[test]
    fn quoted_class_opening() {
        let f = Flag::empty();
        assert_eq!(ends(br"(?x)[\Q\E]#]", f, b"#]a"), [1, 2]);
        assert_eq!(ends(br"[\Q\E]-a]", f, b"-]^ab"), [2, 3, 4]);
        assert_eq!(ends(br"[\Q\E^\E]-a]", f, b"-]^ab"), [1, 5]);
        assert_eq!(
            parse_info(br"[\Q\E]", f).unwrap_err(),
            "Unterminated character class starting at index 0."
        );
    }

    #[test]
    fn class_ranges_and_empty_unicode_properties() {
        let f = Flag::empty();
        assert_eq!(ends(br"[--x]", f, b",-./axy"), [2, 3, 4, 5, 6]);
        assert_eq!(ends(br"[a-z--0]", f, b",-./01a"), [2, 3, 4, 5, 7]);
        assert_eq!(ends(br"\p{Greek}|a", f, b"aba"), [1, 3]);
        assert_eq!(ends(br"\p{Greek}*b", f, b"aba"), [2]);
        assert_eq!(ends(br"(?<__kfv_eod>abc)", f, b"abc!"), [3]);
        for expr in [r"\p{Cs}", r"[\p{Cs}]", r"[^\P{Cs}]"] {
            assert!(ends(expr.as_bytes(), Flag::UTF8, "字a".as_bytes()).is_empty());
        }
        assert_eq!(ends(br"[a\p{Cs}]+", Flag::UTF8, "字aa".as_bytes()), [4, 5]);
        for expr in [
            r"\p{Script=Greek}",
            r"\p{LC}",
            r"\p{ASCII}",
            r"\g{0}",
            "[a--z]",
        ] {
            assert!(parse_source(expr.as_bytes(), f).is_err(), "{expr}");
        }
    }

    #[test]
    fn escaped_utf8_scalars() {
        for expr in [r"\é", r"(?x)\α", r"[\中]", r"\🍁"] {
            assert_eq!(
                parse_info(expr.as_bytes(), Flag::UTF8).unwrap_err(),
                "Expression is not valid UTF-8."
            );
        }
        assert_eq!(
            parse_info(r"[\x{100}-\中]".as_bytes(), Flag::UTF8).unwrap_err(),
            "Range out of order in character class at index 9."
        );
        for expr in [r"\\é", r"\Q\é\E"] {
            assert_eq!(ends(expr.as_bytes(), Flag::UTF8, r"\é".as_bytes()), [3]);
        }
        assert_eq!(ends(r"\é".as_bytes(), Flag::empty(), "é".as_bytes()), [2]);
    }

    #[test]
    fn surrogate_escape_ranges() {
        let data = "\u{d7fe}\u{d7ff}\u{e000}\u{e001}".as_bytes();
        for expr in [r"\x{d800}", r"\o{154000}", r"[\x{d801}-\x{dfff}]"] {
            let hir = parse_source(expr.as_bytes(), Flag::UTF8).unwrap();
            assert_eq!(hir.properties().minimum_len(), Some(3));
            assert_eq!(hir.properties().maximum_len(), Some(3));
            assert!(ends(expr.as_bytes(), Flag::UTF8, data).is_empty());
        }
        assert_eq!(ends(br"[\x{d7ff}-\x{d800}]", Flag::UTF8, data), [6]);
        assert_eq!(ends(br"[\x{dfff}-\x{e000}]", Flag::UTF8, data), [9]);
        assert_eq!(ends(br"[^\x{dfff}-\x{e000}]", Flag::UTF8, data), [3, 6, 12]);
        assert!(parse_source(br"[\x{dfff}-\x{d800}]", Flag::UTF8).is_err());
        assert!(parse_source(br"\x{d800}", Flag::empty()).is_err());
    }

    #[test]
    fn byte_and_unicode_character_classes() {
        let data = b"\t \xa0\n\x0b\x0c\r\x85";
        assert_eq!(ends(br"\h", Flag::empty(), data), [1, 2, 3]);
        assert_eq!(ends(br"\v", Flag::empty(), data), [4, 5, 6, 7, 8]);
        assert_eq!(ends(br"[\H]", Flag::empty(), data), [4, 5, 6, 7, 8]);
        assert_eq!(ends(br"\w", Flag::UCP, b"\xe9 \xaa"), [1, 3]);
        assert_eq!(ends(br"\p{L}", Flag::empty(), b"\xe9 1Z"), [1, 4]);
        assert_eq!(ends(br"[\s\S]", Flag::UTF8, "é\n".as_bytes()), [2, 3]);
        assert_eq!(
            ends(br"(*UTF)\h", Flag::empty(), "é\u{3000}".as_bytes()),
            [5]
        );
        assert_eq!(
            ends(br"\w", Flag::UTF8 | Flag::CASELESS, "xKſ".as_bytes()),
            [1]
        );
    }
}

#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod unicode_set;
