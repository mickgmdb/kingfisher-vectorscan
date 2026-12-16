// Copyright (c) 2015-2020, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Structural Glushkov graph construction, adapted from parser/buildstate.cpp,
//! Component{Sequence,Alternation,Repeat}.cpp and nfagraph/ng_builder.cpp.
//! Each consuming byte has a distinct vertex. Graph passes reason about
//! byte reach and adjacency. LimEx retains the run-time assertion guards.

use super::{new_nfa, Nfa, State};
use crate::{Error, Flag};
use regex_syntax::{
    ast::{self, Ast},
    hir::{Class, Hir, HirKind, Look, Repetition},
    utf8::Utf8Sequences,
};
use std::collections::BTreeSet;

const START: usize = 0;
const START_DS: usize = 1;
const ACCEPT: usize = 2;
const ACCEPT_EOD: usize = 3;
const MAX_POSITIONS: usize = 500_000;
const MAX_WORK: usize = 8_000_000;

// Preserve branch boundaries in the intermediate HIR. The translator may
// otherwise collapse (a|b) into [ab], erasing positions before equivalence
// and redundancy passes see them. Captures consume no input.
fn preserve_branches(node: &mut Ast, next: &mut u32) {
    match node {
        Ast::Repetition(rep) => preserve_branches(&mut rep.ast, next),
        Ast::Group(group) => preserve_branches(&mut group.ast, next),
        Ast::Concat(parts) => {
            for part in &mut parts.asts {
                preserve_branches(part, next);
            }
        }
        Ast::Alternation(parts) => {
            for branch in &mut parts.asts {
                preserve_branches(branch, next);
                let span = *branch.span();
                let sub = std::mem::replace(branch, Ast::empty(span));
                *branch = Ast::group(ast::Group {
                    span,
                    kind: ast::GroupKind::CaptureIndex(*next),
                    ast: Box::new(sub),
                });
                *next += 1;
            }
        }
        _ => {}
    }
}

type Frontier = Vec<usize>;
type Reach = [u64; 4];

fn range(reach: &mut Reach, lo: u8, hi: u8) {
    for b in lo..=hi {
        reach[b as usize / 64] |= 1 << (b % 64);
    }
}

fn unique(v: &mut Frontier) {
    v.sort_unstable();
    v.dedup();
}

struct Builder {
    nfa: Nfa,
    // Like GlushkovBuildState::successors, resolve each edge only once and
    // insert it in position order after the component tree is complete.
    edges: BTreeSet<(usize, usize)>,
    work: usize,
}

impl Builder {
    fn charge(&mut self, n: usize) -> Option<()> {
        self.work = self.work.checked_sub(n)?;
        Some(())
    }

    fn connect(&mut self, source: &[usize], to: usize) -> Option<()> {
        self.charge(source.len())?;
        self.edges.extend(source.iter().map(|&v| (v, to)));
        Some(())
    }

    fn position(&mut self, source: &[usize], reach: Reach) -> Option<usize> {
        if self.nfa.vertex_count() >= MAX_POSITIONS + 4 {
            return None;
        }
        let id = self.nfa.add_vertex(State {
            reach,
            reports: [0].into(),
        });
        self.connect(source, id)?;
        Some(id)
    }

    fn bytes(&mut self, source: &[usize], lo: u8, hi: u8) -> Option<usize> {
        let mut reach = [0; 4];
        range(&mut reach, lo, hi);
        self.position(source, reach)
    }

    fn repeat(&mut self, rep: &Repetition, mut parents: Frontier) -> Option<Frontier> {
        // For zero minimum, include the incoming positions in the result.
        // The first copy still supplies the start of the optional tail.
        let skipped = (rep.min == 0).then(|| parents.clone());
        let mandatory = rep.min.max(1);
        for i in 0..mandatory {
            if rep.max.is_none() && i + 1 == mandatory {
                let base = self.nfa.vertex_count();
                let last = self.walk(&rep.sub, parents.clone())?;
                let mut first = Vec::new();
                for &p in &parents {
                    first.extend(
                        self.edges
                            .range((p, base)..=(p, usize::MAX))
                            .map(|&(_, q)| q),
                    );
                }
                unique(&mut first);
                for q in first {
                    self.connect(&last, q)?;
                }
                parents = last;
            } else {
                parents = self.walk(&rep.sub, parents)?;
            }
        }
        if let Some(max) = rep.max.filter(|&n| n > mandatory) {
            // Enter any suffix of the optional chain from the final
            // mandatory copy. This keeps the graph linear in max-min.
            let prev = parents.clone();
            for i in mandatory..max {
                if i != mandatory {
                    parents.extend(&prev);
                    unique(&mut parents);
                }
                parents = self.walk(&rep.sub, parents)?;
            }
            parents.extend(prev);
        }
        if let Some(start) = skipped {
            parents.extend(start);
        }
        unique(&mut parents);
        Some(parents)
    }

    fn end(&mut self, parents: &[usize], allow_lf: bool, multiline: bool) -> Option<Frontier> {
        self.connect(parents, ACCEPT_EOD)?;
        if multiline {
            let newline = self.bytes(parents, b'\n', b'\n')?;
            self.connect(&[newline], ACCEPT)?;
        }
        if allow_lf {
            let newline = self.bytes(parents, b'\n', b'\n')?;
            self.connect(&[newline], ACCEPT_EOD)?;
        }
        Some(vec![])
    }

    fn walk(&mut self, hir: &Hir, mut parents: Frontier) -> Option<Frontier> {
        self.charge(1)?;
        match hir.kind() {
            HirKind::Empty => {}
            HirKind::Literal(lit) => {
                for &b in lit.0.iter() {
                    let v = self.bytes(&parents, b, b)?;
                    parents.clear();
                    parents.push(v);
                }
            }
            HirKind::Class(Class::Bytes(c)) => {
                let mut reach = [0; 4];
                for r in c.iter() {
                    range(&mut reach, r.start(), r.end());
                }
                parents = vec![self.position(&parents, reach)?];
            }
            HirKind::Class(Class::Unicode(c)) => {
                let mut ascii = [0; 4];
                let mut last = vec![];
                for r in c.iter() {
                    for seq in Utf8Sequences::new(r.start(), r.end()) {
                        let (head, tail) = seq.as_slice().split_first()?;
                        if tail.is_empty() {
                            range(&mut ascii, head.start, head.end);
                            continue;
                        }
                        let mut p = self.bytes(&parents, head.start, head.end)?;
                        for b in tail {
                            p = self.bytes(&[p], b.start, b.end)?;
                        }
                        last.push(p);
                    }
                }
                if ascii != [0; 4] {
                    last.push(self.position(&parents, ascii)?);
                }
                parents = last;
            }
            HirKind::Capture(c)
                if c.name.as_deref() == Some("__kfv_eod")
                    && matches!(c.sub.kind(), HirKind::Look(Look::End)) =>
            {
                return self.end(&parents, true, false);
            }
            HirKind::Capture(c) => return self.walk(&c.sub, parents),
            HirKind::Look(Look::Start) => parents.retain(|&p| p == START),
            HirKind::Look(Look::StartLF) => {
                let newline = self.bytes(&parents, b'\n', b'\n')?;
                parents.retain(|&p| p == START);
                parents.push(newline);
            }
            HirKind::Look(Look::End) => return self.end(&parents, false, false),
            HirKind::Look(Look::EndLF) => return self.end(&parents, true, true),
            HirKind::Look(_) => {} // boundary guard on a position edge
            HirKind::Repetition(r) => return self.repeat(r, parents),
            HirKind::Concat(parts) => {
                for p in parts {
                    parents = self.walk(p, parents)?;
                }
            }
            HirKind::Alternation(parts) => {
                let mut last = vec![];
                for p in parts {
                    self.charge(parents.len())?;
                    last.extend(self.walk(p, parents.clone())?);
                }
                unique(&mut last);
                parents = last;
            }
        }
        Some(parents)
    }

    fn finish(mut self, hir: &Hir) -> Option<Nfa> {
        let last = self.walk(hir, vec![START, START_DS])?;
        self.connect(&last, ACCEPT)?;
        for (u, v) in self.edges {
            self.nfa.add_edge(u, v, ())?;
        }
        Some(self.nfa)
    }
}

/// Build the unreduced position graph for a single expression.
pub fn build(expression: &str, flags: Flag) -> Result<Nfa, Error> {
    let hir = super::super::parser::translate_tree(
        expression.as_bytes(),
        flags | Flag::ALLOWEMPTY,
        true,
        |tree| {
            preserve_branches(tree, &mut 0x8000_0000);
        },
    )
    .map_err(|msg| Error::HyperscanCompile(msg, 0))?;
    from_hir(&hir).ok_or_else(|| Error::HyperscanCompile("Pattern is too large".into(), 0))
}

pub(in super::super) fn from_hir(hir: &Hir) -> Option<Nfa> {
    Builder {
        nfa: new_nfa(),
        edges: BTreeSet::new(),
        work: MAX_WORK,
    }
    .finish(hir)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shape(pattern: &str, expected: &[&[usize]]) {
        let g = build(pattern, Flag::DOTALL).unwrap();
        assert_eq!(g.vertex_count(), expected.len());
        assert!(!g.has_parallel_edge());
        for (id, next) in expected.iter().enumerate() {
            assert_eq!(
                g.successors(id).collect::<Vec<_>>(),
                *next,
                "{pattern} state {id}"
            );
            if id != ACCEPT && id != ACCEPT_EOD {
                assert_eq!(g.vertex(id).unwrap().reports, [0].into());
            }
        }
    }

    #[test]
    fn distinct_positions_survive_parser_normalization() {
        shape(
            "(a|b)c",
            &[&[1, 4, 5], &[1, 4, 5], &[3], &[], &[6], &[6], &[2]],
        );
        shape(
            "^(.*|.*)a",
            &[&[1, 4, 5, 6], &[1], &[3], &[], &[4, 6], &[5, 6], &[2]],
        );
        shape("^.+a", &[&[1, 4], &[1], &[3], &[], &[4, 5], &[2]]);
    }

    #[test]
    fn bounded_copies_and_unbounded_alternatives() {
        shape(
            "ab{0,4}c",
            &[
                &[1, 4],
                &[1, 4],
                &[3],
                &[],
                &[5, 9],
                &[6, 7, 8, 9],
                &[7],
                &[8],
                &[9],
                &[2],
            ],
        );
        shape(
            "(?:xy|zb)+",
            &[
                &[1, 4, 6],
                &[1, 4, 6],
                &[3],
                &[],
                &[5],
                &[2, 4, 6],
                &[7],
                &[2, 4, 6],
            ],
        );
        shape("a$", &[&[1, 4], &[1, 4], &[3], &[], &[3, 5], &[3]]);
    }
}
