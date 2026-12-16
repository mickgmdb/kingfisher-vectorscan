// Copyright (c) 2015-2020, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Eagerly determinized LimEx graphs. Untagged engines store one or two bytes of
//! stream state. The initial ID is encoded as zero for reset and sparse
//! checkpoints, even when acceleration has reordered the states.

use super::{
    accel::Accel,
    gough::Gough,
    mcclellan::{McClellan16, McClellan8},
    sheng::Sheng,
    Active, Limex, State, ACCEPT,
};
use regex_syntax::hir::{Hir, HirKind};

#[derive(Clone, Debug)]
pub(super) enum Dfa {
    Sheng(Sheng),
    Gough(Gough),
    McClellan8(McClellan8),
    McClellan16(Box<McClellan16>),
}

impl Limex {
    // Fixed-width SOM programs may use a byte DFA while still needing
    // the relative start offset computed by Limex::scan.
    pub(in crate::rust) fn direct_byte_table(&self) -> bool {
        self.byte_dfa() && self.relative_width == 0
    }

    pub(in crate::rust) fn scan_table(
        &self,
        state: &mut State,
        data: &[u8],
        eod: bool,
        mut report: impl FnMut(usize, u64, u64) -> bool,
    ) -> Option<bool> {
        match self.dfa.as_deref()? {
            Dfa::McClellan16(table) => Some(table.scan(state, data, eod, &mut report)),
            dfa if self.direct_byte_table() => Some(
                !self.skip_impossible(state, data, eod)
                    && dfa.scan_byte(state, data, self.accel.as_ref(), &mut report),
            ),
            _ => None,
        }
    }
}

// Rose delivers a delayed mask before an immediate literal with the same
// end (rose_internal.h). A leading word followed by a bounded class can
// expand into masks while another role enumerates a literal repetition.
// For a disjoint one- or two-byte prefix there is no overlap with the tail
// or conversion of the repeated literal into a flood-prone suffix. Thus
// each shared accepting state has a single repeat depth.
impl Limex {
    pub(in crate::rust) fn order_mask_literals(&mut self, patterns: &[(&Hir, bool)], stream: bool) {
        let Some(dfa) = self.dfa.as_deref_mut() else {
            return;
        };
        let [(literal, false), (mask, false)] = patterns else {
            return;
        };
        let Some((word, letter, count, immediate)) = mask_trigger(literal, mask) else {
            return;
        };
        // grey.cpp, smallWriteLargestBufferBad. Only block databases
        // may substitute an immediate small-write DFA for Rose.
        let short = if stream { 0 } else { 35 };
        let mut id = dfa.start();
        for (i, b) in word
            .iter()
            .copied()
            .chain(std::iter::repeat_n(letter, count as usize))
            .enumerate()
        {
            let delayed = i >= word.len() + immediate as usize;
            id = match dfa {
                Dfa::Sheng(table) => table.order_step(id, b, delayed, short),
                Dfa::McClellan8(table) => table.order_step(id, b, delayed, short),
                _ => return,
            }
        }
    }
}

fn mask_trigger<'a>(literal: &Hir, mask: &'a Hir) -> Option<(&'a [u8], u8, u32, u32)> {
    use crate::rust::{repeat::byte_class, rose::floating::collect};
    let HirKind::Concat(parts) = mask.kind() else {
        return None;
    };
    let [head, run] = parts.as_slice() else {
        return None;
    };
    let (HirKind::Literal(word), HirKind::Repetition(rep)) = (head.kind(), run.kind()) else {
        return None;
    };
    let prefix: &[u8] = &word.0;
    // Restrict this estimate to at most six class positions. Longer
    // runs can be assigned to separate queues instead of masks.
    let max = rep.max?;
    if !(1..=2).contains(&prefix.len())
        || matches!(prefix, [a,b] if a.eq_ignore_ascii_case(b))
        || rep.min == 0
        || !(2..=6).contains(&max)
        || rep.min >= max
    {
        return None;
    }
    let class = byte_class(&rep.sub)?;
    // ng_small_literal_set.cpp and initFmlCandidates use one candidate
    // for both spellings of a caseless byte.
    let mut n = 0u32;
    let mut last_folded = false;
    for b in 0..=u8::MAX {
        if !class[b as usize] || b.is_ascii_lowercase() && class[b.to_ascii_uppercase() as usize] {
            continue;
        }
        last_folded = b.is_ascii_uppercase() && class[b.to_ascii_lowercase() as usize];
        n += 1;
    }
    // Rose can enumerate up to 30 spellings as ordinary literals. At
    // least three alternatives ensure that any candidate entirely inside
    // the repeated class has lower priority than the prefixed candidate.
    if !(3..=30).contains(&n)
        || (rep.min..=max).map(|k| n.pow(k)).sum::<u32>() <= 30
        || prefix.iter().any(|&b| class[b as usize])
    {
        return None;
    }
    let HirKind::Concat(parts) = literal.kind() else {
        return None;
    };
    let (suffix, head) = parts.split_last()?;
    let HirKind::Repetition(tail) = suffix.kind() else {
        return None;
    };
    // The first role must fit the weak-literal enumeration budget.
    let tail_max = tail.max?;
    if tail.min == 0
        || tail_max > 20
        || tail.sub.properties().maximum_len() != Some(1)
        || tail.sub.properties().minimum_len() != Some(1)
    {
        return None;
    }
    let mut bytes = Vec::new();
    let mut folded = None;
    for part in head {
        collect(part, &mut bytes, &mut folded)?;
    }
    collect(&tail.sub, &mut bytes, &mut folded)?;
    let letter = bytes.pop()?;
    let mut common = letter;
    if folded == Some(true) {
        if !bytes.eq_ignore_ascii_case(prefix) {
            return None;
        }
        if !class[letter as usize] {
            common = letter.to_ascii_uppercase();
        }
    } else if bytes.as_slice() != prefix {
        return None;
    }
    if !class[common as usize] || prefix.iter().any(|b| b.eq_ignore_ascii_case(&letter)) {
        return None;
    }

    // findMaskLiterals / scoreFmlCandidates in rose_build_add_mask.cpp.
    // Every expanded literal has period equal to its width. Candidates
    // entirely inside the class run have minimum period one.
    // The score uses the case flag of the final candidate and prefers
    // later triggers on ties. A longer mask delays this trigger.
    let mut best = 0;
    let mut immediate = 0;
    let mut choices = 1;
    for count in 0..=max {
        if choices > 30 {
            break;
        }
        let width = prefix.len() as u32 + count;
        let weight = if count != 0 && last_folded { 540 } else { 600 };
        let score = (weight * width).saturating_sub(if width > 4 {
            9 * width * choices
        } else {
            5 * choices
        });
        if score >= best {
            best = score;
            immediate = count;
        }
        choices *= n;
    }
    Some((prefix, common, max.min(tail_max), immediate))
}

impl Dfa {
    pub(super) fn compile(
        nfa: &Limex,
        patterns: &[(&Hir, bool)],
        exact: bool,
    ) -> Option<Box<Self>> {
        if exact && nfa.som && patterns.iter().all(|&(_, som)| som) {
            return Gough::compile(nfa).map(|table| Box::new(Self::Gough(table)));
        }
        if exact && nfa.reports > 16 {
            return McClellan16::compile(nfa, patterns)
                .map(|table| Box::new(Self::McClellan16(table)));
        }
        if !(1..=8).contains(&nfa.words.len())
            || nfa.som
            || nfa.looks != 0
            || !nfa.guarded.is_empty()
            || nfa.reports > 16
        {
            return None;
        }
        if nfa.words.len() == 1 {
            if let Some(table) = Sheng::compile(nfa, patterns, exact) {
                return Some(Box::new(Self::Sheng(table)));
            }
        }
        McClellan8::compile(nfa).map(|table| Box::new(Self::McClellan8(table)))
    }

    pub(super) fn bytes(&self) -> usize {
        std::mem::size_of_val(self)
            + match self {
                Self::Gough(table) => table.bytes(),
                Self::Sheng(table) => table.bytes() - std::mem::size_of_val(table),
                Self::McClellan8(table) => table.heap_bytes(),
                Self::McClellan16(table) => table.bytes(),
            }
    }

    fn start(&self) -> u8 {
        match self {
            Self::Sheng(_) | Self::Gough(_) | Self::McClellan16(_) => 0,
            Self::McClellan8(table) => table.start,
        }
    }

    pub(super) fn recognizes(&self, active: &Active, offset: u64) -> bool {
        let encoded = active.bits[0];
        let count = match self {
            Self::Gough(table) => return table.accepts(active, offset),
            Self::Sheng(table) => table.states(),
            Self::McClellan8(table) => table.states(),
            Self::McClellan16(table) => table.states(),
        };
        encoded ^ u64::from(self.start()) < count as u64
    }

    pub(super) fn scan(
        &self,
        state: &mut State,
        data: &[u8],
        accel: Option<&Accel>,
        eod: bool,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        if let Self::McClellan16(table) = self {
            return table.scan(state, data, eod, report);
        }
        if let Self::Gough(table) = self {
            if eod && state.offset == 0 && data.len() >= 64 && !table.possible(data) {
                state.offset = data.len() as u64;
                state.previous = data.last().copied();
                return false;
            }
            return table.scan(state, data, accel, report);
        }
        self.scan_byte(state, data, accel, report)
    }

    fn scan_byte(
        &self,
        state: &mut State,
        data: &[u8],
        accel: Option<&Accel>,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        let start = self.start();
        let mut id = state.current.bits[0] as u8 ^ start;
        let base = state.offset;
        let deliver = |r: u32, end: usize| {
            state
                .selection
                .as_ref()
                .is_none_or(|s| s.enabled[r as usize])
                && report(r as usize, 0, base + end as u64)
        };
        let (consumed, stopped) = match self {
            Self::Gough(_) | Self::McClellan16(_) => unreachable!(),
            Self::Sheng(dfa) => dfa.execute(&mut id, data, accel, deliver),
            Self::McClellan8(dfa) => dfa.execute::<false>(&mut id, data, deliver),
        };
        state.current.clear();
        state.current.insert(0, u64::from(id ^ start));
        if consumed > 0 {
            state.previous = Some(data[consumed - 1]);
            state.offset += consumed as u64;
        }
        stopped
    }
}

// On both graphs, a subset has one set of enabled destinations
// before applying the next byte's reach mask.
pub(super) fn outgoing(nfa: &Limex, bits: u64, hits: &mut Vec<u32>) -> u64 {
    let word = &nfa.words[0];
    let mut next = ((bits & word.shift) << 1) | (bits & word.stay);
    let mut special = bits & word.exception;
    while special != 0 {
        let p = special.trailing_zeros() as usize;
        special &= special - 1;
        for edge in nfa.outgoing(p) {
            if edge.dest & ACCEPT != 0 {
                let report = edge.dest & !ACCEPT;
                if !hits.contains(&report) {
                    hits.push(report);
                }
            } else {
                next |= 1 << edge.dest;
            }
        }
    }
    next
}

#[inline]
pub(super) fn successor(nfa: &Limex, next: u64, byte: usize) -> u64 {
    let roots = nfa
        .starts
        .get(byte)
        .and_then(|row| row.first())
        .map_or(0, |&(_, bits)| bits);
    roots | ((next | nfa.first) & nfa.reach(0, byte as u8))
}
