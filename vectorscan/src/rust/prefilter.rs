// Copyright (c) 2015-2016, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Reductions from parser/prefilter.cpp. Work on the same groups and escapes
//! as the exact parser so invalid references, comments, quotes and class
//! contents are handled before a prefilter drops the unsupported construct.
//! The caller must confirm candidate matches with the original expression.

use crate::Pattern;
use regex_syntax::hir::Hir;

pub(super) fn parse(pattern: &Pattern, streaming: bool) -> Result<Hir, String> {
    super::parser::parse(pattern, streaming)
}

#[derive(Clone, Copy, Default)]
pub(super) enum Group {
    #[default]
    Ordinary,
    Assertion(usize),
    Conditional {
        branches: usize,
        define: bool,
    },
}

impl Group {
    pub(super) fn alternate(&mut self) {
        if let Self::Conditional { branches, .. } = self {
            *branches += 1;
        }
    }

    pub(super) fn close(self, out: &mut String, index: usize) -> Result<(), String> {
        match self {
            Self::Ordinary => (),
            // Both positive and negative lookarounds consume no characters.
            Self::Assertion(mark) => {
                out.truncate(mark);
                out.push_str("(?:");
            }
            // With no NO branch, skipping the YES branch is also possible.
            Self::Conditional { branches: 1, .. } => out.push('|'),
            Self::Conditional { define: true, .. } => {
                return Err(format!(
                    "DEFINE conditional group with more than one branch at index {index}."
                ));
            }
            Self::Conditional { branches: 2, .. } => (),
            Self::Conditional { .. } => {
                return Err(format!(
                    "Conditional group with more than two branches at index {index}."
                ));
            }
        }
        out.push(')');
        Ok(())
    }
}

// SafeReferentVisitor permits at most one position. A UTF-8 class is
// charged four positions even if the translated HIR happens to be ASCII.
// A nested reference must never trigger recursive substitution.
fn positions(hir: &Hir, utf8: bool) -> usize {
    use regex_syntax::hir::HirKind;
    match hir.kind() {
        HirKind::Empty => 0,
        HirKind::Look(_) => 1,
        HirKind::Literal(s) => {
            if utf8 {
                4
            } else {
                s.0.len()
            }
        }
        HirKind::Class(_) => {
            if utf8 {
                4
            } else {
                1
            }
        }
        HirKind::Capture(c) if c.name.as_deref().is_some_and(|s| s.starts_with('r')) => 2,
        HirKind::Repetition(r) => {
            let count = r.max.unwrap_or(r.min.max(1)) as usize;
            count.saturating_mul(positions(&r.sub, utf8))
        }
        _ => hir
            .kind()
            .subs()
            .iter()
            .map(|h| positions(h, utf8))
            .fold(0, usize::saturating_add),
    }
}

/// Each normalized prefilter capture has a source-level number, independent
/// of generated classes or assertions elided by the parser. Resolve names
/// and forward references after translation so copied classes retain the
/// case and mode flags at their definition.
pub(super) fn resolve(hir: Hir, targets: &[usize], utf8: bool) -> Hir {
    use regex_syntax::hir::HirKind;
    use std::collections::HashMap;

    fn collect<'a>(h: &'a Hir, caps: &mut HashMap<usize, &'a Hir>) {
        if let HirKind::Capture(cap) = h.kind() {
            if let Some(id) = cap
                .name
                .as_deref()
                .and_then(|n| n.strip_prefix('c'))
                .and_then(|n| n.parse().ok())
            {
                caps.insert(id, &cap.sub);
            }
        }
        for sub in h.kind().subs() {
            collect(sub, caps);
        }
    }

    fn replace(h: Hir, targets: &[usize], safe: &HashMap<usize, Hir>) -> Hir {
        if h.properties().explicit_captures_len() == 0 {
            return h;
        }
        match h.into_kind() {
            HirKind::Capture(mut c) => {
                if let Some(index) = c
                    .name
                    .as_deref()
                    .and_then(|n| n.strip_prefix('r'))
                    .and_then(|n| n.parse::<usize>().ok())
                {
                    return safe.get(&targets[index]).cloned().unwrap_or(*c.sub);
                }
                c.sub = Box::new(replace(*c.sub, targets, safe));
                Hir::capture(c)
            }
            HirKind::Repetition(mut r) => {
                r.sub = Box::new(replace(*r.sub, targets, safe));
                Hir::repetition(r)
            }
            HirKind::Alternation(v) => Hir::alternation(
                v.into_iter()
                    .map(|child| replace(child, targets, safe))
                    .collect(),
            ),
            HirKind::Concat(v) => Hir::concat(
                v.into_iter()
                    .map(|child| replace(child, targets, safe))
                    .collect(),
            ),
            _ => unreachable!("capture below leaf"),
        }
    }

    if targets.is_empty() {
        return hir;
    }
    let mut caps = HashMap::new();
    collect(&hir, &mut caps);
    let mut safe = HashMap::new();
    for id in targets {
        if let Some(cap) = caps.remove(id) {
            if positions(cap, utf8) <= 1 {
                safe.insert(*id, cap.clone());
            }
        }
    }
    replace(hir, targets, &safe)
}
