// Copyright (c) 2015-2018, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! A complete McClellan-16 table for overlapping unbounded leading
//! subexpressions. The high bit on a transition indicates an accepting
//! destination. Each worker needs only a row ID, even on the first write.

mod snapshot;
use super::{Limex, State, ACCEPT, ROW_LIMIT, UNKNOWN};
use crate::rust::{shufti::Shufti, Noodle};
use regex_syntax::{
    hir::{Hir, HirKind, Look},
    is_word_byte,
};
use std::{collections::HashMap, mem::size_of_val, rc::Rc};

const REPORT: u16 = 1 << 15;
const _: () = assert!(ROW_LIMIT < REPORT as usize);
const WORD: u32 = Look::WordAscii as u32;

#[derive(Clone, Debug)]
pub(in super::super) struct McClellan16 {
    remap: [u8; 256],
    width: usize,
    rows: Box<[u16]>,
    reports: Box<[u16]>,
    boundary: bool,
    fresh: u64,
    // Per-column destination after the first byte following a trigger.
    // Zero rules out this trigger. UNKNOWN requires full verification.
    follow: Box<[u16]>,
    full_rows: usize,
    sparse: Box<[Sherman]>,
    reset: Shufti,
    loops: Box<[(u16, Shufti)]>,
    triggers: Box<[Noodle]>,
    pairs: Option<Box<crate::rust::shufti::DoubleShufti>>,
}

// A Sherman row falls back to a full parent for unchanged classes.
// For remapped alphabets of at most 32 classes, a bitmask replaces
// the byte search in mcclellan_common_impl.h::doSherman16 when every
// exception has the same destination.
#[derive(Clone, Debug)]
struct Sherman {
    parent: u16,
    target: u16,
    mask: u32,
}

const HOT: usize = 16;

fn row_limit(width: usize, words: usize) -> usize {
    ROW_LIMIT
        .min((256 << 10) / width)
        .min((1 << 20) / words)
        .min((32 << 20) / width / words)
}

fn compact(rows: &mut Vec<u16>, width: usize) -> Box<[Sherman]> {
    if !(6..=32).contains(&width) || rows.len() <= HOT * width {
        return Box::default();
    }
    let mut sparse = Vec::new();
    let parents = &rows[..HOT * width];
    for row in rows[HOT * width..].chunks_exact(width).rev() {
        let Some(special) = parents
            .chunks_exact(width)
            .enumerate()
            .find_map(|(parent, other)| {
                let mut target = UNKNOWN;
                let mut mask = 0u32;
                for (i, (&to, &old)) in row.iter().zip(other).enumerate() {
                    if to == old {
                        continue;
                    }
                    if target != UNKNOWN && target != to {
                        return None;
                    }
                    target = to;
                    mask |= 1 << i;
                }
                Some(Sherman {
                    parent: parent as u16,
                    target,
                    mask,
                })
            })
        else {
            break;
        };
        sparse.push(special);
    }
    sparse.reverse();
    rows.truncate(rows.len() - sparse.len() * width);
    sparse.into_boxed_slice()
}

fn suffix_literal(hir: &Hir, offset: usize) -> Option<&[u8]> {
    let HirKind::Concat(parts) = hir.kind() else {
        return None;
    };
    let HirKind::Literal(lit) = parts.get(offset)?.kind() else {
        return None;
    };
    Some(&lit.0[..lit.0.len().min(8)])
}

fn triggers(prefix: &[Hir], patterns: &[(&Hir, bool)]) -> Option<Box<[Noodle]>> {
    // Prefer a literal shared by all of the suffixes. Only the common
    // initial bytes are mandatory when the rest of a literal diverges.
    if let Some(mut literal) = suffix_literal(patterns.first()?.0, prefix.len()) {
        for (hir, _) in patterns.iter().skip(1) {
            let other = suffix_literal(hir, prefix.len()).unwrap_or_default();
            let same = literal
                .iter()
                .zip(other)
                .take_while(|(a, b)| a == b)
                .count();
            literal = &literal[..same];
            if same < 2 {
                break;
            }
        }
        if literal.len() >= 2 {
            return Some(Box::new([Noodle::exact(literal)?]));
        }
    }
    // Alternatively every arm of the shared leading alternation can
    // supply a required literal of its own.
    let HirKind::Alternation(arms) = prefix.last()?.kind() else {
        return None;
    };
    if arms.len() > 4 {
        return None;
    }
    arms.iter()
        .map(|arm| {
            let HirKind::Concat(parts) = arm.kind() else {
                return None;
            };
            let bytes = parts
                .iter()
                .filter_map(|part| match part.kind() {
                    HirKind::Literal(lit) if lit.0.len() >= 2 => Some(&*lit.0),
                    _ => None,
                })
                .max_by_key(|s| s.len())?;
            Noodle::exact(&bytes[bytes.len().saturating_sub(8)..])
        })
        .collect()
}

fn leading(hir: &Hir) -> Option<&[Hir]> {
    let HirKind::Concat(parts) = hir.kind() else {
        return None;
    };
    let end = parts
        .iter()
        .position(|p| p.properties().maximum_len().is_none())?;
    if parts[..end]
        .iter()
        .any(|p| matches!(p.kind(), HirKind::Literal(_)))
    {
        return None;
    }
    Some(&parts[..=end])
}

struct Column {
    word: bool,
    reach: Vec<u64>,
    starts: [Vec<u64>; 2],
}

impl Limex {
    pub(in crate::rust) fn static_table(&self) -> bool {
        matches!(
            self.dfa.as_deref(),
            Some(super::super::dfa::Dfa::McClellan16(_))
        )
    }
}

impl McClellan16 {
    pub(in super::super) fn bytes(&self) -> usize {
        size_of_val(self)
            + size_of_val(self.loops.as_ref())
            + size_of_val(self.follow.as_ref())
            + size_of_val(self.rows.as_ref())
            + size_of_val(self.reports.as_ref())
            + size_of_val(self.sparse.as_ref())
            + size_of_val(self.triggers.as_ref())
            + self.pairs.as_deref().map_or(0, size_of_val)
    }

    pub(in super::super) fn states(&self) -> usize {
        self.reports.len()
    }

    pub(in super::super) fn compile(nfa: &Limex, patterns: &[(&Hir, bool)]) -> Option<Box<Self>> {
        let alphabet = nfa.alphabet.as_ref()?;
        if nfa.som
            || nfa.looks & !WORD != 0
            || !(17..=4096).contains(&nfa.reports)
            || nfa.first != 0
        {
            return None;
        }
        // Focus determinisation on banks that duplicate an unbounded
        // left context. Literal starts already have cheaper alternatives.
        let prefix = leading(patterns.first()?.0)?;
        if !patterns.iter().all(|(hir, _)| leading(hir) == Some(prefix)) {
            return None;
        }

        // Outgoing arcs are independent of the right byte except at
        // initial positions and at reports. One common terminal guard
        // lets us settle the boundary at the first byte of a new write.
        if nfa
            .guarded
            .iter()
            .any(|edge| edge.dest & ACCEPT != 0 || edge.guard != WORD)
        {
            return None;
        }
        let guard = nfa.edges.iter().find(|e| e.dest & ACCEPT != 0)?.guard;
        if nfa
            .edges
            .iter()
            .any(|edge| edge.guard != if edge.dest & ACCEPT != 0 { guard } else { 0 })
        {
            return None;
        }
        let words = nfa.words.len();
        let width = alphabet.width;
        // Bound the emitted table, the live subsets and the number of
        // LimEx word intersections independently. If any bound is reached
        // the original graph and its on-demand cache remain available.
        let limit = row_limit(width, words);
        if limit < nfa.reports {
            return None;
        }
        // A nullable repeated sequence can also introduce many arcs
        // between distinct positions. Charge that work separately.
        let mut arcs = (16usize << 20).checked_sub(width * nfa.guarded.len())?;
        let mut chars = vec![0; width];
        for b in 0..=255u8 {
            chars[alphabet.column(b) as usize] = b;
        }
        let columns: Vec<_> = chars
            .into_iter()
            .map(|b| {
                let word = is_word_byte(b);
                let reach: Vec<_> = (0..words).map(|w| nfa.reach(w, b)).collect();
                let starts = std::array::from_fn(|left| {
                    let mut starts = vec![0u64; words];
                    if let Some(row) = nfa.starts.get(b as usize) {
                        for &(w, bits) in row {
                            starts[w] |= bits;
                        }
                    }
                    if (left != 0) != word {
                        for edge in &nfa.guarded {
                            let p = edge.dest as usize;
                            starts[p / 64] |= (1 << (p % 64)) & reach[p / 64];
                        }
                    }
                    starts
                });
                Column {
                    word,
                    reach,
                    starts,
                }
            })
            .collect();

        // Reachable subsets receive stable IDs in byte class order.
        // Left word status is needed only when an initial arc tests it.
        let initial: Rc<[u64]> = vec![0u64; words].into();
        let mut index = [HashMap::new(), HashMap::new()];
        index[0].insert(initial.clone(), 0u16);
        let mut states = vec![(0, initial)];
        let mut rows = Vec::new();
        let mut reports = Vec::new();
        let mut enabled = vec![0u64; words];
        let mut next = vec![0u64; words];
        while reports.len() < states.len() {
            let (left, bits) = &states[reports.len()];
            let left = *left;
            let mut report = UNKNOWN;
            enabled.fill(0);
            for (w, (&bits, word)) in bits.iter().zip(&nfa.words).enumerate() {
                if bits == 0 {
                    continue;
                }
                let shift = bits & word.shift;
                enabled[w] |= (shift << 1) | (bits & word.stay);
                if shift >> 63 != 0 {
                    enabled[w + 1] |= 1;
                }
                let mut special = bits & word.exception;
                while special != 0 {
                    let pos = w * 64 + special.trailing_zeros() as usize;
                    special &= special - 1;
                    let edges = nfa.outgoing(pos);
                    arcs = arcs.checked_sub(edges.len())?;
                    for edge in edges {
                        if edge.dest & ACCEPT != 0 {
                            let id = (edge.dest & !ACCEPT) as u16;
                            if report != UNKNOWN && report != id {
                                return None;
                            }
                            report = id;
                        } else {
                            let p = edge.dest as usize;
                            enabled[p / 64] |= 1 << (p % 64);
                        }
                    }
                }
            }
            reports.push(report);
            for col in &columns {
                for (((to, &before), &mask), &roots) in next
                    .iter_mut()
                    .zip(&enabled)
                    .zip(&col.reach)
                    .zip(&col.starts[left])
                {
                    *to = (before & mask) | roots;
                }
                let word = usize::from(!nfa.guarded.is_empty() && col.word);
                let id = if let Some(&id) = index[word].get(next.as_slice()) {
                    id
                } else {
                    if states.len() == limit {
                        return None;
                    }
                    let id = states.len() as u16;
                    let subset: Rc<[u64]> = next.as_slice().into();
                    index[word].insert(subset.clone(), id);
                    states.push((word, subset));
                    id
                };
                rows.push(id);
            }
        }
        for id in &mut rows {
            if reports[*id as usize] != UNKNOWN {
                *id |= REPORT;
            }
        }
        let resets: Vec<_> = (0..width)
            .map(|col| rows.chunks_exact(width).all(|row| row[col] == 0))
            .collect();
        let reset = std::array::from_fn(|i| resets[alphabet.remap[i] as usize]);
        let sparse = compact(&mut rows, width);
        let mut table = Box::new(Self {
            fresh: 0,
            follow: Box::default(),
            full_rows: rows.len() / width,
            pairs: None,
            loops: Box::default(),
            sparse,
            reset: Shufti::new(&reset),
            triggers: triggers(prefix, patterns).unwrap_or_default(),
            remap: *alphabet.remap,
            width,
            rows: rows.into_boxed_slice(),
            reports: reports.into_boxed_slice(),
            boundary: guard != 0,
        });
        table.fresh = table.fresh_rows()?;
        table.pairs = table.build_pairs();
        table.loops = table.build_loops();
        Some(table)
    }

    // A transition bearing REPORT is never a silent self-loop, even
    // when its destination is the same row. Favor broad classes near
    // the start of the graph to accelerate long words with no resets.
    fn build_loops(&self) -> Box<[(u16, Shufti)]> {
        let mut candidates = Vec::new();
        for id in 0..self.states().min(HOT) {
            let mask = std::array::from_fn(|b| self.transition(id, b as u8) == id as u16);
            let count = mask
                .iter()
                .enumerate()
                .filter(|(b, on)| **on && (*b as u8).is_ascii_alphanumeric())
                .count();
            if count >= 8 {
                candidates.push((count, id as u16, Shufti::new(&mask)));
            }
        }
        candidates.sort_by_key(|(count, _, _)| std::cmp::Reverse(*count));
        candidates
            .into_iter()
            .take(2)
            .map(|(_, id, set)| (id, set))
            .collect()
    }

    fn build_pairs(&self) -> Option<Box<crate::rust::shufti::DoubleShufti>> {
        // A common literal can recur frequently without any viable
        // continuation. In this case the pair filter straddles its end.
        if let [trigger] = self.triggers.as_ref() {
            if self.follow.is_empty() {
                return None;
            }
            let last = *trigger.exact_bytes().last()?;
            let pairs: Vec<_> = (0..=255u8)
                .filter(|&b| self.follow[self.remap[b as usize] as usize] != 0)
                .map(|b| [last, b])
                .collect();
            if pairs.len() > 32 {
                return None;
            }
            return crate::rust::shufti::DoubleShufti::new(&[], &pairs).map(Box::new);
        }
        if self.triggers.is_empty() {
            return None;
        }
        let mut pairs = [[0u8; 2]; 4];
        for (pair, t) in pairs.iter_mut().zip(self.triggers.iter()) {
            let lit = t.exact_bytes();
            pair.copy_from_slice(&lit[lit.len() - 2..]);
        }
        crate::rust::shufti::DoubleShufti::new(&[], &pairs[..self.triggers.len()]).map(Box::new)
    }

    #[inline]
    fn possible(&self, data: &[u8]) -> bool {
        if let [trigger] = self.triggers.as_ref() {
            if self.follow.is_empty() {
                return trigger.scan(data, 0, |_| true);
            }
            // This region ends at a reset or EOD. The compiler proved
            // the trigger itself cannot report, so a missing successor
            // here is a safe rejection. For harder cases, follow a few
            // more silent transitions looking for a fresh start.
            let viable = |end: usize| {
                let Some(&next) = data.get(end) else {
                    return false;
                };
                let mut row = self.follow[self.remap[next as usize] as usize];
                if row == 0 {
                    return false;
                }
                if row == UNKNOWN {
                    return true;
                }
                for &b in data[end + 1..].iter().take(4) {
                    row = self.transition(row as usize, b);
                    if row < 64 && self.fresh & (1 << row) != 0 {
                        return false;
                    }
                    if row & REPORT != 0 {
                        return true;
                    }
                }
                true
            };
            if let Some(pairs) = &self.pairs {
                // Retain Noodle's fast negative path. On its first hit,
                // start the pair scan at the final literal byte.
                let mut at = 0;
                if !trigger.scan(data, 0, |end| {
                    at = end;
                    true
                }) {
                    return false;
                }
                return pairs.scan_pairs(&data[at - 1..], |i| {
                    let end = i + at;
                    data[..end].ends_with(trigger.exact_bytes()) && viable(end)
                });
            }
            return trigger.scan(data, 0, viable);
        }
        // Scan all alternatives with one DoubleShufti key. Switch back
        // to full Noodle probes when the short keys collide frequently.
        if let Some(pairs) = &self.pairs {
            let mut remaining = 4;
            let found = pairs.scan_pairs(data, |idx| {
                if self
                    .triggers
                    .iter()
                    .any(|t| data[..idx + 2].ends_with(t.exact_bytes()))
                {
                    return true;
                }
                remaining -= 1;
                remaining == 0
            });
            if remaining != 0 {
                return found;
            }
        }
        self.triggers.iter().any(|t| t.scan(data, 0, |_| true))
    }

    #[inline]
    fn transition(&self, id: usize, byte: u8) -> u16 {
        self.successor(id, self.remap[byte as usize] as usize)
    }

    #[inline]
    fn successor(&self, id: usize, col: usize) -> u16 {
        let mut row = id;
        if id >= self.full_rows {
            let s = &self.sparse[id - self.full_rows];
            if s.mask & (1 << col) != 0 {
                return s.target;
            }
            row = s.parent as usize;
        }
        self.rows[row * self.width + col]
    }

    // A reset byte sends all states to row zero, without reporting.
    // In the absence of a mandatory trigger we can skip from one reset
    // to the next, preserving partial matches on both sides of a write.
    fn skip(&self, data: &[u8], id: usize, eod: bool) -> Option<(usize, usize)> {
        let n = data.len();
        if n < 64 || self.triggers.is_empty() {
            return None;
        }
        // A single silent self-loop covers a uniform buffer. Verify it
        // with an overlapping comparison before probing several literals.
        if n >= 256
            && self.triggers.len() > 1
            && id == 0
            && data[..8] == [data[0]; 8]
            && self.transition(0, data[0]) == 0
            && data[8..] == data[..n - 8]
        {
            return Some((0, n));
        }
        let tail = if eod {
            n
        } else {
            n - 64 + 1 + self.reset.rfind(&data[n - 64..])?
        };
        let head = if id < 64 && self.fresh & (1 << id) != 0 {
            0
        } else {
            1 + self.reset.find(&data[..64])?
        };
        if tail <= head || self.possible(&data[head..tail]) {
            return None;
        }
        Some((head, tail))
    }

    pub(in super::super) fn scan(
        &self,
        state: &mut State,
        data: &[u8],
        eod: bool,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        let mut id = state.current.bits[0] as usize;
        let base = state.offset;
        let boundary = |prev: u8, next: Option<&u8>| {
            (eod || next.is_some()) && is_word_byte(prev) != next.copied().is_some_and(is_word_byte)
        };
        if self.boundary
            && self.reports[id] != UNKNOWN
            && state.previous.is_some_and(|b| boundary(b, data.first()))
            && report(self.reports[id] as usize, 0, base)
        {
            return true;
        }
        if (16..=128).contains(&data.len())
            && self
                .loops
                .iter()
                .any(|(row, class)| *row as usize == id && class.all(data))
        {
            state.previous = data.last().copied();
            state.offset += data.len() as u64;
            return false;
        }
        let mut used = data.len();
        let mut stopped = false;
        let (head, tail) = self.skip(data, id, eod).unwrap_or((0, 0));
        // No prefix to process if the current row requires a fresh
        // trigger. Resume after the reset, with the initial context.
        if head == 0 && tail != 0 {
            id = 0;
        }
        'chunks: for (lo, hi) in [(0, head), (tail, data.len())] {
            let mut i = lo;
            while i < hi {
                let byte = data[i];
                let dest = self.transition(id, byte);
                if dest as usize == id && hi - i >= 64 && data[i..i + 8] == [byte; 8] {
                    i += super::super::flood::span(&data[i..hi], [byte; 8]);
                    continue;
                }
                if dest as usize == id && hi - i >= 16 {
                    if let Some((_, class)) = self.loops.iter().find(|(row, _)| *row == dest) {
                        i += 1;
                        i += class.find_nonmember(&data[i..hi]).unwrap_or(hi - i);
                        continue;
                    }
                }
                id = (dest & !REPORT) as usize;
                if dest & REPORT != 0
                    && (!self.boundary || boundary(byte, data.get(i + 1)))
                    && report(self.reports[id] as usize, 0, base + (i + 1) as u64)
                {
                    used = i + 1;
                    stopped = true;
                    break 'chunks;
                }
                i += 1;
            }
        }
        if used != 0 {
            if state.current.bits[0] != id as u64 {
                state.current.clear();
                state.current.insert(0, id as u64);
            }
            state.previous = Some(data[used - 1]);
            state.offset += used as u64;
        }
        stopped
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rust::{checkpoint::Reader, limex::dfa::Dfa};

    fn compile(pattern: impl Fn(usize) -> String) -> Limex {
        let mut parser = regex_syntax::ParserBuilder::new();
        parser.unicode(false).utf8(false);
        let expressions: Vec<_> = (0..64)
            .map(|i| parser.build().parse(&pattern(i)).unwrap())
            .collect();
        let patterns: Vec<_> = expressions.iter().map(|p| (p, false)).collect();
        Limex::compile_stream(&patterns).unwrap()
    }

    #[test]
    fn pending_word_boundary_survives_a_wide_row_checkpoint() {
        let nfa = compile(|i| format!(r"\b[a-z]{{2,9}}[a-z0-9]+token{i:03}[0-9]{{2,8}}\b"));
        let Some(Dfa::McClellan16(table)) = nfa.dfa.as_deref() else {
            panic!()
        };
        assert!(!nfa.byte_dfa() && !nfa.can_select() && !table.sparse.is_empty());
        let mut state = nfa.start();
        let first = b"abcdtoken06312345678";
        assert!(!nfa.scan(&mut state, first, false, |_, _, _| panic!()));
        assert!(state.current.bits[0] > 255);
        let mut bytes = Vec::new();
        state.pack(&mut bytes);
        let mut trusted = Vec::new();
        state.save_stream(&mut trusted);
        let offset = state.offset;
        let mut resumed = nfa.start();
        nfa.load_stream(&mut resumed, &mut &trusted[..], offset);
        let mut restored = nfa.start();
        nfa.unpack(&mut restored, &mut Reader(&bytes), offset, false)
            .unwrap();
        assert!(!nfa.scan(&mut state, b"x!", true, |_, _, _| panic!()));
        for (mut worker, suffix) in [(resumed, &b"!"[..]), (restored, &b""[..])] {
            assert!(!nfa.scan(&mut worker, b"", false, |_, _, _| panic!()));
            let mut reports = Vec::new();
            assert!(nfa.scan(&mut worker, suffix, true, |id, from, to| {
                reports.push((id, from, to));
                true
            }));
            assert_eq!(reports, [(63, 0, offset)]);
        }
        state.current.clear();
        state.current.insert(0, table.states() as u64);
        bytes.clear();
        state.pack(&mut bytes);
        assert!(nfa
            .unpack(&mut nfa.start(), &mut Reader(&bytes), state.offset, false)
            .is_none());
    }

    #[test]
    fn a_silent_middle_keeps_partial_triggers_on_both_sides() {
        let nfa = compile(|i| format!(r"(?:[A-Z][ab]+aba|[0-9][A-Za-z]+cdc){i:03}"));
        let Some(Dfa::McClellan16(table)) = nfa.dfa.as_deref() else {
            panic!()
        };
        let mut state = nfa.start();
        let mut middle = b"a034!".to_vec();
        middle.extend(b" abc xyz 123 ".repeat(40));
        middle.extend(b" 0Abcd");
        let mut hits = Vec::new();
        let mut emit = |id, from, to| {
            hits.push((id, from, to));
            false
        };
        assert!(!nfa.scan(&mut state, b"Xbab", false, &mut emit));
        assert!(table
            .skip(&middle, state.current.bits[0] as usize, false)
            .is_some());
        assert!(!nfa.scan(&mut state, &middle, false, &mut emit));
        assert!(!nfa.scan(&mut state, b"c058", true, &mut emit));
        assert_eq!(hits, [(34, 0, 8), (58, 0, middle.len() as u64 + 8)]);
    }

    #[test]
    fn fresh_rows_and_verified_floods_preserve_late_reports() {
        let nfa = compile(|i| format!(r"(?:[A-Z][ab]+aba|[0-9][A-Za-z]+cdc){i:03}"));
        let Some(Dfa::McClellan16(table)) = nfa.dfa.as_deref() else {
            panic!()
        };
        assert!(table.pairs.is_some());
        let mut state = nfa.start();
        let run = |data: &[u8], state: &mut State| {
            let mut hits = Vec::new();
            assert!(!nfa.scan(state, data, false, |id, _, end| {
                hits.push((id, end));
                false
            }));
            hits
        };
        assert!(run(b"Xb", &mut state).is_empty());
        let row = state.current.bits[0] as usize;
        assert_ne!(row, 0);
        let idle = b"____!___".repeat(16);
        assert_eq!(table.skip(&idle, row, false), Some((0, idle.len())));
        assert!(run(&idle, &mut state).is_empty());
        assert_eq!(state.current.bits[0], 0);
        assert!(run(b"aba033 ", &mut state).is_empty());
        let mut flood = vec![b'a'; 4096];
        assert!(run(&flood, &mut state).is_empty());
        flood.extend(b"Xbaba009");
        let expected = state.offset + flood.len() as u64;
        assert_eq!(run(&flood, &mut state), [(9, expected)]);
        let mut collisions = b"ba dc!".repeat(64);
        assert!(!table.possible(&collisions));
        collisions.extend(b"Xbaba046");
        let expected = state.offset + collisions.len() as u64;
        assert_eq!(run(&collisions, &mut state), [(46, expected)]);
    }

    #[test]
    fn competing_reports_and_mixed_assertions_keep_the_nfa() {
        let shared = compile(|i| format!(r"[a-z]+token{:03}[0-9]{{2,8}}", i / 2));
        assert!(!shared.static_table());
        let mut hits = Vec::new();
        assert!(
            !shared.scan(&mut shared.start(), b"xxxtoken00344", true, |id, _, _| {
                hits.push(id);
                false
            })
        );
        hits.sort_unstable();
        assert_eq!(hits, [6, 7]);
        let mixed = compile(|i| {
            format!(
                r"[a-z]+token{i:03}[0-9]{{2,8}}{}",
                if i % 2 == 0 { r"\b" } else { "" }
            )
        });
        assert!(!mixed.static_table());
    }
    #[test]
    fn accelerated_rows_match_scalar_steps_with_false_triggers() {
        for kind in 0..3 {
            let nfa = compile(|i| match kind {
                0 => format!(r"\b[a-z]{{2,9}}[a-z0-9]+token{i:03}[0-9]{{2,8}}\b"),
                1 => format!(r"[a-z]+ababa{i:03}[0-9]"),
                _ => format!(r"(?:[A-Z][ab]+aba|[0-9][A-Za-z]+cdc){i:03}"),
            });
            let Some(Dfa::McClellan16(table)) = nfa.dfa.as_deref() else {
                panic!()
            };
            if kind == 0 {
                assert!(!table.loops.is_empty());
                assert!(!table.follow.is_empty());
                assert!(table.pairs.is_some());
            }
            let mut scalar = (**table).clone();
            scalar.triggers = Box::default();
            scalar.loops = Box::default();
            let mut input = b"abc... --abc token88888! abctoken06410! ".repeat(4);
            input.extend(b"ae234aws2343cdef".repeat(128));
            input.extend_from_slice(b"token021123! Xabababa009 ! 1Abcdcdc061 abcabababa0112!");
            input.extend(b"abcdefghijklmno".repeat(21));
            input.extend_from_slice(b"token06398");
            for width in [
                1, 7, 15, 16, 17, 31, 32, 63, 64, 65, 92, 127, 128, 129, 257, 511, 512, 4096,
            ] {
                let (mut a, mut b) = (nfa.start(), nfa.start());
                for part in input.chunks(width).chain([&[][..]]) {
                    let scan = |dfa: &McClellan16, state: &mut State| {
                        let mut reports = Vec::new();
                        assert!(!dfa.scan(state, part, part.is_empty(), &mut |id, _, end| {
                            reports.push((id, end));
                            false
                        }));
                        reports
                    };
                    assert_eq!(
                        scan(table, &mut a),
                        scan(&scalar, &mut b),
                        "kind {kind}, width {width}"
                    );
                    assert_eq!(a.current.bits, b.current.bits);
                    assert_eq!(a.previous, b.previous);
                }
            }
        }
    }
}
