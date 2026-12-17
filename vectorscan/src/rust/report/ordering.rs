// Copyright (c) 2015-2020, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! SINGLEMATCH aliases on a common engine transition. Ordinary accepts
//! run before offset-adjusted ones when compiled together. In particular,
//! runtime.c uses a combined DFA for small block writes only. For larger
//! writes Rose can run a floating literal table independently of outfix
//! NFAs. This affects which end offset wins even with one external ID.
//!
//! Infer the associated Rose queues for literal/mask and outfix shapes
//! we recognize. This is a reporting policy only. The full LimEx or Rose
//! expression, including all constraints, is still checked before queuing.

use super::{Index, SAME_QUEUE, SHORT_WRITE, SMALL_WRITE};
use crate::rust::{
    info,
    repeat::{byte_class, Pure},
    rose::floating::collect,
};
use crate::{Flag, Pattern};
use regex_syntax::hir::{Class, ClassUnicode, ClassUnicodeRange, Hir, HirKind, Look};
use std::collections::HashMap;

const SMALL_WRITE_PATTERNS: usize = 10_000;

pub(in crate::rust) fn pure_literal_som(hir: &Hir) -> bool {
    // NG::addLiteral handles pure nonempty literals (uniformly sensitive or
    // uniformly ASCII-caseless) via smwr->add(literal, id) without poisoning
    // SmallWriteBuildImpl. Any other SOM_LEFTMOST graph poisons smallwrite.
    fn classify(hir: &Hir) -> Option<(usize, u8)> {
        match hir.kind() {
            HirKind::Literal(l) => {
                if l.0.is_empty() {
                    return None;
                }
                let alpha = l.0.iter().any(u8::is_ascii_alphabetic);
                Some((l.0.len(), if alpha { 1 } else { 0 }))
            }
            HirKind::Class(Class::Bytes(c)) => {
                let mut iter = c.iter();
                let first = iter.next()?;
                let second = iter.next()?;
                if iter.next().is_some()
                    || first.start() != first.end()
                    || second.start() != second.end()
                {
                    return None;
                }
                let (a, b) = (first.start(), second.start());
                (a.is_ascii_alphabetic() && a.eq_ignore_ascii_case(&b) && a != b).then_some((1, 2))
            }
            HirKind::Class(Class::Unicode(c)) => {
                let mut iter = c.iter();
                let first = iter.next()?;
                let second = iter.next()?;
                if iter.next().is_some()
                    || first.start() != first.end()
                    || second.start() != second.end()
                {
                    return None;
                }
                let (a, b) = (first.start(), second.start());
                (a.is_ascii_alphabetic()
                    && b.is_ascii_alphabetic()
                    && (a as u8).eq_ignore_ascii_case(&(b as u8))
                    && a != b)
                    .then_some((1, 2))
            }
            HirKind::Capture(c) => classify(&c.sub),
            HirKind::Concat(parts) => {
                let (mut len, mut mask) = (0usize, 0u8);
                for part in parts {
                    let (n, m) = classify(part)?;
                    len += n;
                    mask |= m;
                }
                (len > 0 && mask != 3).then_some((len, mask))
            }
            _ => None,
        }
    }
    classify(hir).is_some()
}

pub(in crate::rust) fn ordered_aliases(
    patterns: &[Pattern],
    slots: &[usize],
    indices: &mut Vec<usize>,
    hirs: &mut Vec<Hir>,
    block: bool,
    small_write_allowed: bool,
    mapping: &mut Option<Vec<Index>>,
) -> bool {
    if patterns.len() > SMALL_WRITE_PATTERNS
        || patterns.iter().any(|p| p.flags.contains(Flag::COMBINATION))
    {
        return false;
    }
    let small_write = block && small_write_allowed;
    let mut triggers = HashMap::<usize, Triggers>::new();
    for (i, &slot) in slots.iter().enumerate() {
        if !patterns[i].flags.contains(Flag::SINGLEMATCH) {
            continue;
        }
        // Even one expression can have a lookahead and a consuming
        // arm competing for the same exhaustion key.
        let mixed = hirs.get(i).is_some_and(|h| {
            !h.properties().look_set().is_empty()
                && h.properties().look_set_suffix().is_empty()
                && info::delayed(h)
        });
        if i != slot || mixed {
            triggers.entry(slot).or_default();
        }
    }
    if triggers.is_empty() {
        return false;
    }
    let mut deferred = Vec::new();
    for (i, (&source, hir)) in indices.iter().zip(hirs.iter()).enumerate() {
        let slot = slots[source];
        let Some(trigger) = triggers.get_mut(&slot) else {
            continue;
        };
        if !info::delayed(hir) {
            trigger.add(hir, source);
        } else {
            let parts = split(hir);
            if let Some((plain, _)) = &parts {
                trigger.add(plain, source);
            }
            deferred.push((i, parts));
        }
    }
    let mut ordered = false;
    for (i, parts) in deferred {
        let source = indices[i];
        let hir = parts.as_ref().map_or(&hirs[i], |(_, delayed)| delayed);
        if hir.properties().look_set_suffix().is_empty() {
            continue;
        }
        // A common prefix puts both terminal arms on the same
        // transition. End-of-data assertions run after ordinary
        // reports, including one consuming a final line feed.
        let mut root = &hirs[i];
        while let HirKind::Capture(c) = root.kind() {
            root = &c.sub;
        }
        let shared = parts.is_some()
            && (hir.properties().look_set_suffix().contains(Look::End)
                || matches!(root.kind(), HirKind::Concat(_)) && shared_prefix(&patterns[source]));
        // smallwrite_build.cpp::prepEngine lowers the threshold for a
        // single floating table (rose_build_misc.cpp::roseQuality).
        // A one-byte prefix instead runs through a separate outfix.
        let priority = if shared || triggers[&slots[source]].merged(hir, source, block) {
            SAME_QUEUE
        } else if small_write && hir.properties().minimum_len().is_some_and(|n| n >= 2) {
            SHORT_WRITE
        } else if small_write {
            SMALL_WRITE
        } else {
            continue;
        };
        ordered = true;
        let out = mapping
            .get_or_insert_with(|| indices.iter().copied().map(Index::new).collect::<Vec<_>>());
        if let Some((plain, delayed)) = parts {
            // Only split the expression when at least one of its arms
            // needs queuing. Keep original keys in the main report map.
            hirs[i] = plain;
            hirs.push(delayed);
            indices.push(source);
            // Keep a distinct QUIET owner on the adjusted arm.
            out.push(Index(out[i].0 | priority));
            out[i] = Index::new(source);
        } else {
            out[i].0 |= priority;
        }
    }
    ordered
}

// HIR factoring can turn a top-level alternation such as caseless
// ab|a\B into the same tree as a(?:b|\B). Only the latter has a shared
// prefix before graph construction. Recheck the original grouping when
// this distinction affects a competing pair of SINGLEMATCH reports.
fn shared_prefix(pattern: &Pattern) -> bool {
    use regex_syntax::ast::{parse::ParserBuilder, Ast};
    let (raw, _) = crate::rust::parser::control_verbs(&pattern.expression, pattern.flags);
    if !raw.contains(&b'|') {
        return true;
    }
    let Ok(source) = std::str::from_utf8(raw) else {
        return true;
    };
    let Ok(tree) = ParserBuilder::new().nest_limit(128).build().parse(source) else {
        return true;
    };
    let mut root = &tree;
    while let Ast::Group(g) = root {
        root = &g.ast;
    }
    !matches!(root, Ast::Alternation(_))
}

fn split(hir: &Hir) -> Option<(Hir, Hir)> {
    match hir.kind() {
        HirKind::Capture(c) => split(&c.sub),
        HirKind::Alternation(parts) => {
            let (delayed, plain): (Vec<_>, Vec<_>) = parts.iter().cloned().partition(info::delayed);
            (!delayed.is_empty() && !plain.is_empty())
                .then(|| (Hir::alternation(plain), Hir::alternation(delayed)))
        }
        HirKind::Concat(parts) => {
            if let Some(pair) = split_boundary(parts) {
                return Some(pair);
            }
            let (tail, prefix) = parts.split_last()?;
            let (normal, adjusted) = split(tail)?;
            let extend = |h| Hir::concat(prefix.iter().cloned().chain([h]).collect());
            Some((extend(normal), extend(adjusted)))
        }
        _ => None,
    }
}

// A leading word assertion followed by an optional expression has
// two independent reports: the boundary itself and a consuming accept.
// Split off the boundary to preserve the ordinary accept's priority on
// the same transition. Bound the number of duplicated tail fragments.
fn split_boundary(parts: &[Hir]) -> Option<(Hir, Hir)> {
    let (head, tail) = parts.split_first()?;
    let mut guard = head;
    while let HirKind::Capture(c) = guard.kind() {
        guard = &c.sub;
    }
    if !matches!(
        guard.kind(),
        HirKind::Look(Look::WordAscii | Look::WordAsciiNegate)
    ) || tail.len() > 4
        || tail.is_empty()
        || tail.iter().any(|part| {
            part.properties().minimum_len() != Some(0) || !part.properties().look_set().is_empty()
        })
    {
        return None;
    }
    let mut branches = Vec::new();
    for (i, element) in tail.iter().enumerate() {
        let mut part = element;
        while let HirKind::Capture(c) = part.kind() {
            part = &c.sub;
        }
        let positive = match part.kind() {
            HirKind::Repetition(r)
                if r.min == 0 && r.sub.properties().minimum_len().is_some_and(|n| n != 0) =>
            {
                let mut r = r.clone();
                r.min = 1;
                Hir::repetition(r)
            }
            HirKind::Alternation(a)
                if a.iter().all(|item| {
                    matches!(item.kind(), HirKind::Empty)
                        || item.properties().minimum_len().is_some_and(|n| n != 0)
                }) =>
            {
                Hir::alternation(
                    a.iter()
                        .filter(|h| !matches!(h.kind(), HirKind::Empty))
                        .cloned()
                        .collect(),
                )
            }
            _ => return None,
        };
        branches.push(Hir::concat(
            std::iter::once(positive)
                .chain(tail[i + 1..].iter().cloned())
                .collect(),
        ));
    }
    Some((
        Hir::concat(vec![head.clone(), Hir::alternation(branches)]),
        head.clone(),
    ))
}

#[derive(Default)]
struct Triggers {
    one_byte: bool,
    anchored: Option<usize>,
    variable_anchor: bool,
    newline: bool,
    outfix: bool,
    // First literal owner by prefix length. The final mask occupies
    // one byte of the 16-byte literal expansion window.
    delayed: [Option<usize>; 16],
}

// A near-dot repeat with only a look at the front leaves no useful
// floating trigger. Treat the byte and Unicode versions alike. The
// Unicode scalar count excludes the surrogate range.
fn dot_repeat(h: &Hir) -> bool {
    match h.kind() {
        HirKind::Class(Class::Bytes(c)) => c.ranges().iter().map(|r| r.len()).sum::<usize>() >= 255,
        HirKind::Class(Class::Unicode(c)) => {
            c.ranges().iter().map(|r| r.len()).sum::<usize>() >= 0x110000 - 0x800 - 1
        }
        HirKind::Look(l) => matches!(l, Look::WordAscii | Look::WordAsciiNegate),
        HirKind::Repetition(rep) => dot_repeat(&rep.sub),
        HirKind::Capture(c) => dot_repeat(&c.sub),
        HirKind::Concat(parts) => parts.iter().all(dot_repeat),
        _ => false,
    }
}

impl Triggers {
    fn add(&mut self, hir: &Hir, source: usize) {
        let props = hir.properties();
        let prefix = props.look_set_prefix();
        self.one_byte |= props.minimum_len() == Some(1);
        if dot_repeat(hir) {
            self.outfix = true;
            return;
        }
        if prefix.contains(Look::Start) || prefix.contains(Look::WordAscii) {
            self.anchored.get_or_insert(source);
            self.variable_anchor |= props.maximum_len().is_none();
            if !prefix.contains(Look::Start)
                && matches!(hir.kind(), HirKind::Concat(parts) if parts.len() > 2)
            {
                self.outfix = true;
            }
            return;
        }
        if !props.look_set_suffix().is_empty() {
            return;
        }
        if Pure::from_hir(hir).is_some_and(|r| r.min == 1) {
            // ng_sep.cpp: a short exhaustible passthrough is an outfix.
            self.outfix = true;
            return;
        }
        if matches!(hir.kind(), HirKind::Literal(l) if l.0.last() == Some(&b'\n')) {
            self.newline = true;
        }
        let HirKind::Concat(parts) = hir.kind() else {
            return;
        };
        let Some((last, prefix)) = parts.split_last() else {
            return;
        };
        // An interior unbounded gap or a near-dot leading class can
        // leave no usable trigger, forcing the expression to an outfix.
        if prefix.len() > 1
            && prefix[1..].iter().any(|h| {
                h.properties().maximum_len().is_none() && h.properties().minimum_len() == Some(0)
            })
        {
            self.outfix = true;
            return;
        }
        if prefix.len() == 1
            && byte_class(&prefix[0]).is_some_and(|c| c.iter().filter(|&&b| b).count() >= 255)
        {
            self.outfix = true;
            return;
        }
        if matches!(last.kind(), HirKind::Literal(l) if l.0.last() == Some(&b'\n')) {
            self.newline = true;
        }
        let terminal = match last.kind() {
            HirKind::Repetition(r) if r.min == 1 => &r.sub,
            _ => last,
        };
        let mut bytes = Vec::new();
        let mut folded = None;
        let mask = byte_class(terminal).or_else(|| {
            let HirKind::Class(Class::Unicode(set)) = terminal.kind() else {
                return None;
            };
            let mut mask = [false; 256];
            // Only the ASCII arms of a Unicode class can consume one
            // byte, tying a report adjusted back by one byte.
            for r in set.iter().take_while(|r| r.start().is_ascii()) {
                mask[r.start() as usize..=(r.end() as usize).min(127)].fill(true);
            }
            Some(mask)
        });
        if let Some(mask) = mask {
            if prefix
                .iter()
                .all(|part| collect_trigger(part, &mut bytes, &mut folded).is_some())
                && !bytes.is_empty()
                && bytes.len() < 16
                && uses_delay(&bytes, mask)
            {
                self.delayed[bytes.len()].get_or_insert(source);
            }
        }
    }

    fn merged(&self, hir: &Hir, source: usize, block: bool) -> bool {
        let props = hir.properties();
        if self.outfix
            || self.delayed[1].is_some()
            || (self.one_byte
                && props.minimum_len() == Some(0)
                && props.look_set_suffix().contains_word())
        {
            return true;
        }
        if self.newline
            && (props.look_set_suffix().contains(Look::EndLF)
                || props.look_set_suffix().contains(Look::End))
        {
            return true;
        }
        // The anchored block engine runs ordinary accepts first.
        // Stream engines sharing a trigger visit roles in source order.
        if props.look_set_prefix().contains(Look::Start) {
            return self.anchored.is_some_and(|i| block || i < source);
        }
        let width = props.minimum_len().unwrap_or(0);
        (width >= 2 && self.variable_anchor)
            || width < 16 && self.delayed[width].is_some_and(|owner| owner < source)
    }
}

// The ordinary floating-literal compiler accepts byte pairs for
// caseless ASCII. Unicode literals can have more than one folded
// continuation byte. Only treat these as one trigger if every spelling
// has the same UTF-8 width and is in the same simple case-fold class.
fn collect_trigger(part: &Hir, bytes: &mut Vec<u8>, folded: &mut Option<bool>) -> Option<()> {
    let HirKind::Class(Class::Unicode(set)) = part.kind() else {
        return collect(part, bytes, folded);
    };
    let first = set.ranges().first()?.start();
    let last = set.ranges().last()?.end();
    if first.len_utf8() != last.len_utf8() || *folded == Some(false) {
        return None;
    }
    let mut singleton = ClassUnicode::new([ClassUnicodeRange::new(first, first)]);
    singleton.try_case_fold_simple().ok()?;
    if &singleton != set {
        return None;
    }
    *folded = Some(true);
    bytes.extend_from_slice(
        first
            .to_ascii_lowercase()
            .encode_utf8(&mut [0; 4])
            .as_bytes(),
    );
    Some(())
}

// ng_small_literal_set.cpp and rose_build_add_mask.cpp. For a literal
// followed by a single byte class, compare complete expansions against
// a one-byte delayed prefix. Weak expansions have a short overlap period.
fn uses_delay(prefix: &[u8], mask: [bool; 256]) -> bool {
    let mut n = 0;
    let mut min = prefix.len() + 1;
    for (b, &yes) in mask.iter().enumerate() {
        if !yes || (b as u8).is_ascii_lowercase() && mask[b - 32] {
            continue;
        }
        n += 1;
        if n > 30 {
            return true;
        }
        let mut word = [0; 16];
        word[..prefix.len()].copy_from_slice(prefix);
        word[prefix.len()] = if (b as u8).is_ascii_uppercase() && mask[b + 32] {
            b as u8 + 32
        } else {
            b as u8
        };
        min = min.min(period(&word[..=prefix.len()]));
    }
    if n <= 20 || min >= 3 {
        return false;
    }
    let score = |width: usize, p: usize, count: usize| {
        ((5 * p + width) * 100).saturating_sub(count * if width > 4 { 9 * width } else { 5 })
    };
    score(prefix.len(), period(prefix), 1) > score(prefix.len() + 1, min, n)
}

fn period(word: &[u8]) -> usize {
    (1..word.len())
        .find(|&n| word[n..] == word[..word.len() - n])
        .unwrap_or(word.len())
}
