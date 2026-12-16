// Copyright (c) 2015-2020, Intel Corporation
// Copyright (c) 2024, VectorCamp PC
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Rose floating triggers for LimEx suffixes. Follow each initial arc
//! through a straight line of literal positions. A confirmed literal can
//! enter the last position of that chain directly, preserving the start
//! offset. Interleave triggers with the existing NFA in end-offset order.

use super::super::{
    hwlm::Triggers,
    rose::{Rose, StreamLeftfix},
    shufti::compare::matches_uppercase,
};
use super::{assertions, Edge, Limex, State, ACCEPT, FINAL_LF, SOM, UNICODE, UTF8_BOUNDARY};
use regex_syntax::hir::Hir;
use std::{collections::BTreeMap, mem::size_of_val};

mod history;
mod tail;
pub(in crate::rust) use tail::BlockTail;

const START_LF: u32 = regex_syntax::hir::Look::StartLF as u32;

pub(super) const WIDTH: usize = 16;
const TINY: usize = 64;
const SMALL: usize = 512;
const LARGE: usize = 1024;

#[derive(Debug, Clone)]
pub(super) enum Program {
    General(Prefixes),
    Fixed {
        rose: Rose,
        history: usize,
        alphabet: Option<Box<history::Alphabet>>,
    },
    Leftfix(Box<StreamLeftfix>),
}

impl Program {
    pub(super) fn width(&self) -> usize {
        match self {
            Self::General(prefixes) => prefixes.width,
            Self::Fixed { history, .. } => *history,
            Self::Leftfix(role) => role.history(),
        }
    }

    pub(super) fn heap_bytes(&self) -> usize {
        size_of_val(self)
            + match self {
                Self::General(prefixes) => prefixes.heap_bytes() - size_of_val(prefixes),
                Self::Fixed { rose, alphabet, .. } => {
                    rose.heap_bytes() + alphabet.as_deref().map_or(0, size_of_val)
                }
                Self::Leftfix(role) => size_of_val(&**role),
            }
    }

    pub(super) fn scan(
        &self,
        engine: &Limex,
        state: &mut State,
        data: &[u8],
        eod: bool,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        if let Self::General(prefixes) = self {
            return prefixes.scan(engine, state, data, eod, report);
        }
        if data.is_empty() {
            return false;
        }
        // Bridge each write boundary with the bytes that can still start
        // a crossing match. Variable suffix widths can finish inside the
        // saved history or the first part of the new write. Suppress the
        // former in the bridge and the latter in the whole-write scan.
        let history = self.width();
        let mut origin = (!state.current.live.is_empty()).then(|| state.current.origins.get(0));
        let mut scan = |window: &[u8], base: u64, skip: usize| match self {
            Self::Fixed { rose, .. } => rose.scan(window, |i, from, to| {
                to > skip as u64 && report(i, base + from, base + to)
            }),
            Self::Leftfix(role) => role.scan(&mut origin, window, base, skip, |from, to| {
                report(0, from, to)
            }),
            Self::General(_) => unreachable!(),
        };
        let base = state.offset;
        let prev = base.min(history as u64) as usize;
        let n = history.min(data.len());
        state.offset += data.len() as u64;
        state.previous = data.last().copied();
        if prev != 0 {
            let mut bridge = [0u8; 2 * WIDTH];
            bridge[..prev].copy_from_slice(&state.prefix_history[..prev]);
            bridge[prev..prev + n].copy_from_slice(&data[..n]);
            if scan(&bridge[..prev + n], base - prev as u64, prev) {
                return true;
            }
        }
        let skip = if prev == 0 { 0 } else { n };
        if data.len() > skip && scan(data, base, skip) {
            return true;
        }
        if matches!(self, Self::Leftfix(_)) {
            state.current.clear();
            if let Some(from) = origin {
                state.current.insert(0, 1);
                state.current.origins.write(0, from, false);
            }
        }
        let keep = prev.min(history - n);
        state.prefix_history.copy_within(prev - keep..prev, 0);
        state.prefix_history[keep..keep + n].copy_from_slice(&data[data.len() - n..]);
        false
    }
}

#[derive(Debug, Clone)]
pub(super) struct Prefixes {
    matcher: Triggers,
    tails: Box<[tail::Tail]>,
    groups: GroupedRoles,
    pub(super) width: usize,
}

#[derive(Clone, Debug)]
struct GroupedRoles {
    roles: Box<[Role]>,
    ranges: Box<[std::ops::Range<u16>]>,
}

impl GroupedRoles {
    fn len(&self) -> usize {
        if self.ranges.is_empty() {
            self.roles.len()
        } else {
            self.ranges.len()
        }
    }

    #[inline]
    fn get(&self, id: usize) -> &[Role] {
        if self.ranges.is_empty() {
            return std::slice::from_ref(&self.roles[id]);
        }
        let group = &self.ranges[id];
        &self.roles[group.start as usize..group.end as usize]
    }
}

#[derive(Clone, Copy, Debug)]
struct Role {
    last: u32,
    guard: u32,
    width: u8,
    tail: u8,
    report: u16,
    confirm: Confirmation,
}

#[derive(Clone, Copy, Debug)]
enum Confirmation {
    Folded([u8; WIDTH]),
    Exact([u8; WIDTH]),
    Mixed,
}

impl Limex {
    pub(in super::super) fn compile_stream(
        patterns: &[(&Hir, bool)],
    ) -> Result<Self, (usize, &'static str)> {
        if let [(hir, true)] = patterns {
            if let Some(role) = StreamLeftfix::build(hir).filter(|role| role.history() <= WIDTH) {
                return Ok(Self {
                    prefixes: Some(Box::new(Program::Leftfix(Box::new(role)))),
                    ends: vec![1],
                    som: true,
                    reports: 1,
                    ..Self::default()
                });
            }
        }
        if let Some((rose, history)) = Rose::stream_suffixes(patterns, WIDTH) {
            return Ok(Self {
                prefixes: Some(Box::new(Program::Fixed {
                    rose,
                    history,
                    alphabet: history::Alphabet::suffixes(patterns, history),
                })),
                reports: patterns.len(),
                ..Self::default()
            });
        }
        let Some(width) = patterns
            .first()
            .and_then(|(hir, _)| hir.properties().maximum_len())
            .filter(|&w| (2..=u16::MAX as usize).contains(&w))
        else {
            return Self::compile(patterns);
        };
        if !patterns.iter().all(|(hir, _)| {
            let props = hir.properties();
            props.minimum_len() == Some(width)
                && props.maximum_len() == Some(width)
                && props.look_set().is_empty()
        }) {
            return Self::compile(patterns);
        }
        if width - 1 <= WIDTH {
            if let Some(rose) = Rose::compact(patterns) {
                return Ok(Self {
                    prefixes: Some(Box::new(Program::Fixed {
                        rose,
                        history: width - 1,
                        alphabet: history::Alphabet::build(patterns, width - 1),
                    })),
                    reports: patterns.len(),
                    ..Self::default()
                });
            }
        }
        // SOM_EXTERNAL_CALLBACK_REL in som_runtime.c needs no live
        // origin slots. Every successful path consumes this many bytes,
        // so the DFA can report its end directly across any write split.
        if patterns.iter().any(|&(_, som)| som) {
            let untagged: Vec<_> = patterns.iter().map(|&(hir, _)| (hir, false)).collect();
            let mut engine = Self::compile(&untagged)?;
            engine.relative_width = width as u16;
            return Ok(engine);
        }
        Self::compile(patterns)
    }

    pub(in super::super) fn enable_prefixes(&mut self, streaming: bool) {
        // For medium block banks with long residuals, a complete set
        // of triggers avoids allocating a large per-worker cache. Short
        // patterns and larger sets use the whole-buffer group selector.
        if self.prefixes.is_some()
            || self.dfa.is_some()
            || (!streaming
                && self.guarded.is_empty()
                && (self.alphabet.is_none()
                    || self.reports >= 128
                    || self.positions() < 16 * self.reports))
        {
            return;
        }
        if let Some(prefixes) = Prefixes::build(self) {
            self.prefixes = Some(Box::new(Program::General(prefixes)));
            self.guarded = Vec::new();
            self.guarded_accepts = false;
            self.starts = Vec::new();
            self.accel = None;
            self.alphabet = None;
        }
    }

    pub(in super::super) fn can_select(&self) -> bool {
        self.prefixes.is_none()
            && !self.static_table()
            && self.mpv.is_none()
            && self.castle.is_none()
            && matches!(
                self.run_class.as_deref(),
                None | Some(super::fixed::Run::Classes(_))
            )
    }

    // Between triggers a single live word can advance in place. With
    // just one active position and one unguarded report, no other path
    // can supply an earlier start, so emit without a temporary queue.
    #[inline]
    fn suffix_step(
        &self,
        state: &mut State,
        byte: u8,
        last: bool,
        eod: bool,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        let current = &mut state.current;
        let [w] = current.live[..] else {
            return self.consume(state, byte, None, last, eod, report);
        };
        let bits = current.bits[w];
        let word = &self.words[w];
        let shifted = bits & word.shift;
        if shifted >> 63 != 0 {
            return self.consume(state, byte, None, last, eod, report);
        }
        let mut transfer = None;
        if bits & word.exception != 0 {
            if !bits.is_power_of_two() {
                return self.consume(state, byte, None, last, eod, report);
            }
            let pos = w * 64 + bits.trailing_zeros() as usize;
            let (accept, som_next) = match self.outgoing(pos) {
                [a] if a.guard == 0 && a.dest & ACCEPT != 0 => (Some(a.dest), None),
                [a] if a.guard == 0 && a.dest & (ACCEPT | SOM) == SOM => (None, Some(a.dest)),
                [a, b]
                    if a.guard == 0
                        && b.guard == 0
                        && a.dest & ACCEPT != 0
                        && b.dest & (ACCEPT | SOM) == SOM =>
                {
                    (Some(a.dest), Some(b.dest))
                }
                [a, b]
                    if a.guard == 0
                        && b.guard == 0
                        && b.dest & ACCEPT != 0
                        && a.dest & (ACCEPT | SOM) == SOM =>
                {
                    (Some(b.dest), Some(a.dest))
                }
                _ => return self.consume(state, byte, None, last, eod, report),
            };
            if let Some(dest) = accept {
                let index = (dest & !(ACCEPT | SOM)) as usize;
                let from = if dest & SOM != 0 {
                    current.origins.get(pos)
                } else {
                    0
                };
                if !state.reports.probed(state.offset)
                    && state.reports.claim(index, state.offset)
                    && report(index, from, state.offset)
                {
                    return true;
                }
            }
            if let Some(next) = som_next {
                transfer = Some((pos, (next & !SOM) as usize));
            }
        }
        if let Some((pos, next)) = transfer {
            current.bits[w] = 0;
            let next_bit = 1 << (next % 64);
            if self.reach(next / 64, byte) & next_bit != 0 {
                current.live[0] = next / 64;
                current.bits[next / 64] = next_bit;
                current.origins.transfer(pos, next);
            } else {
                current.live.clear();
                current.origins.clear();
            }
        } else {
            let next = ((shifted << 1) | (bits & word.stay)) & self.reach(w, byte);
            if next == 0 {
                current.live.clear();
                current.origins.clear();
            }
            current.bits[w] = next;
        }
        state.previous = Some(byte);
        state.offset += 1;
        false
    }
}

// One pass over the alphabet classifies all 64 positions of a word.
// Exclude a position after its second distinct folded spelling.
pub(super) struct LiteralWord {
    word: usize,
    bytes: [u8; 64],
    literals: u64,
    caseless: u64,
}

impl LiteralWord {
    pub(super) fn new() -> Self {
        Self {
            word: usize::MAX,
            bytes: [0; 64],
            literals: 0,
            caseless: 0,
        }
    }
    pub(super) fn get(&mut self, engine: &Limex, pos: usize) -> Option<(u8, bool)> {
        let w = pos / 64;
        if self.word != w {
            self.word = w;
            self.caseless = 0;
            let mut seen = 0;
            let mut repeated = 0;
            for b in 0..=255u8 {
                let mut mask = engine.reach(w, b);
                if b.is_ascii_lowercase() {
                    let folded = mask & engine.reach(w, b.to_ascii_uppercase());
                    self.caseless |= folded;
                    mask &= !folded;
                }
                repeated |= seen & mask;
                let mut fresh = mask & !seen;
                seen |= mask;
                while fresh != 0 {
                    self.bytes[fresh.trailing_zeros() as usize] = b;
                    fresh &= fresh - 1;
                }
            }
            self.literals = seen & !repeated;
        }
        let bit = 1 << (pos % 64);
        (self.literals & bit != 0).then(|| (self.bytes[pos % 64], self.caseless & bit != 0))
    }
}

impl Limex {
    fn role(&self, edge: Edge, literals: &mut LiteralWord) -> Option<(Vec<u8>, Role, bool)> {
        if edge.dest & ACCEPT != 0 || edge.guard & FINAL_LF != 0 {
            return None;
        }
        let mut pos = (edge.dest & !SOM) as usize;
        let mut fold = false;
        let mut sensitive = false;
        let mut word = Vec::new();
        while let Some((b, caseless)) = literals.get(self, pos) {
            word.push(b);
            fold |= caseless;
            sensitive |= !caseless && b.is_ascii_alphabetic();
            let w = &self.words[pos / 64];
            let bit = 1 << (pos % 64);
            if word.len() == WIDTH || w.stay & bit != 0 {
                break;
            }
            // Only bypass a position with a single unconditional successor.
            let next = match (w.shift & bit != 0, self.outgoing(pos)) {
                (true, []) => true,
                (false, [e]) => e.guard == 0 && e.dest & !SOM == (pos + 1) as u32,
                _ => false,
            };
            if !next {
                break;
            }
            pos += 1;
        }
        if word.len() < 3 {
            return None;
        }
        let confirm = if sensitive && fold {
            Confirmation::Mixed
        } else {
            let mut text = [0; WIDTH];
            text[..word.len()].copy_from_slice(&word);
            if fold {
                // Every alphabetic position in this role is caseless.
                // Use a single pre-folded spelling for packed confirmation.
                text[..word.len()].make_ascii_uppercase();
                Confirmation::Folded(text)
            } else {
                Confirmation::Exact(text)
            }
        };
        let role = Role {
            tail: u8::MAX,
            report: 0,
            last: edge.dest + word.len() as u32 - 1,
            guard: edge.guard,
            width: word.len() as u8,
            confirm,
        };
        Some((word, role, fold))
    }
}

impl Prefixes {
    // Every role skips a contiguous chain of literal positions. Restore
    // the original start edge from the last position and chain width.
    pub(super) fn roots(&self) -> impl Iterator<Item = Edge> + '_ {
        self.groups.roles.iter().map(|role| Edge {
            dest: role.last + 1 - u32::from(role.width),
            guard: role.guard,
        })
    }

    pub(super) fn build(engine: &Limex) -> Option<Self> {
        // Keep short, nullable or mixed starts on the regular NFA path.
        if !(4..=4096).contains(&engine.reports)
            || engine.guarded.len() > 4096
            || engine.looks & (UNICODE | UTF8_BOUNDARY) != 0
        {
            return None;
        }
        let mut initial = vec![0; engine.words.len()];
        for row in &engine.starts {
            for &(w, bits) in row {
                initial[w] |= bits;
            }
        }
        let mut roots = engine.guarded.clone();
        for (w, mut bits) in initial.into_iter().enumerate() {
            while bits != 0 {
                if roots.len() == 4096 {
                    return None;
                }
                roots.push(Edge {
                    dest: (w as u32) * 64 + bits.trailing_zeros(),
                    guard: 0,
                });
                bits &= bits - 1;
            }
        }
        if roots.is_empty() {
            return None;
        }
        let mut roles = Vec::with_capacity(roots.len());
        let mut fold = false;
        let mut width = 0;
        let mut literals = LiteralWord::new();
        for edge in roots {
            let (word, role, caseless) = engine.role(edge, &mut literals)?;
            fold |= caseless;
            width = width.max(word.len());
            roles.push((word, role));
        }
        let mut groups = BTreeMap::<Vec<u8>, Vec<Role>>::new();
        let count = roles.len();
        for (mut word, role) in roles {
            if fold {
                word.make_ascii_lowercase();
            }
            groups.entry(word).or_default().push(role);
        }
        if groups.len() < 4 {
            return None;
        }
        let literals: Vec<_> = groups.keys().map(Vec::as_slice).collect();
        let matcher = Triggers::new(&literals, fold);
        // A trigger often has only one role. Pack the groups in matcher
        // order instead of allocating a separate slice for each literal.
        // The 4096-root limit above bounds both ends of every range.
        let mut roles = Vec::with_capacity(count);
        let shared = groups.len() != count;
        let mut ranges = Vec::new();
        if shared {
            ranges.reserve_exact(groups.len());
        }
        for group in groups.into_values() {
            let first = roles.len() as u16;
            roles.extend(group);
            if shared {
                ranges.push(first..roles.len() as u16);
            }
        }
        let tails = tail::compile(engine, &mut roles);
        let groups = GroupedRoles {
            roles: roles.into_boxed_slice(),
            ranges: ranges.into_boxed_slice(),
        };
        debug_assert!(groups.len() >= 4);
        Some(Self {
            matcher,
            groups,
            tails,
            width,
        })
    }

    pub(super) fn heap_bytes(&self) -> usize {
        size_of_val(self)
            + self.matcher.heap_bytes()
            + self.tails.iter().map(tail::Tail::heap_bytes).sum::<usize>()
            + size_of_val(&*self.groups.ranges)
            + size_of_val(&*self.groups.roles)
    }

    pub(super) fn scan(
        &self,
        engine: &Limex,
        state: &mut State,
        data: &[u8],
        eod: bool,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        if data.is_empty() {
            return false;
        }
        // Keep small writes from clearing a large window. All paths
        // use the same code for trigger confirmation and suffix execution.
        if data.len() <= TINY {
            self.scan_window(engine, state, data, eod, report, &mut [0; TINY + WIDTH])
        } else if data.len() <= SMALL {
            self.scan_window(engine, state, data, eod, report, &mut [0; SMALL + WIDTH])
        } else {
            self.scan_window(engine, state, data, eod, report, &mut [0; LARGE + WIDTH])
        }
    }

    #[inline(never)]
    fn scan_window(
        &self,
        engine: &Limex,
        state: &mut State,
        mut data: &[u8],
        eod: bool,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
        bytes: &mut [u8],
    ) -> bool {
        while !data.is_empty() {
            let n = data.len().min(bytes.len() - WIDTH);
            let prev = state.offset.min(self.width as u64) as usize;
            let len = prev + n;
            // Copy a fixed register then overwrite its unused bytes.
            // On short writes this avoids two runtime-length copies.
            bytes[..WIDTH].copy_from_slice(&state.prefix_history);
            let input = &mut bytes[..len];
            input[prev..].copy_from_slice(&data[..n]);
            let mut i = prev;
            let mut pending = None;
            // Defer the last newline to consume() for the multiline replay.
            let fast_end = if n == data.len()
                && !eod
                && !engine.multiline.is_empty()
                && input[len - 1] == b'\n'
            {
                len - 1
            } else {
                len
            };
            let advance = |end: usize,
                           state: &mut State,
                           i: &mut usize,
                           pending: &mut Option<&Role>,
                           report: &mut _| {
                if let Some(role) = pending.take() {
                    let stop = end.min(fast_end).max(*i);
                    if self.tails[role.tail as usize].run(role, state, &input[*i..stop], report) {
                        return true;
                    }
                    *i = stop;
                }
                // The NFA has no independent starts. Once the last active
                // suffix dies, jump to the next trigger or window boundary.
                while *i < end && !state.current.live.is_empty() {
                    let last = *i + 1 == len && n == data.len();
                    if engine.suffix_step(state, input[*i], last, eod, report) {
                        return true;
                    }
                    *i += 1;
                }
                if *i < end {
                    state.offset += (end - *i) as u64;
                    state.previous = Some(input[end - 1]);
                    *i = end;
                }
                false
            };
            if self.matcher.candidates(input, |id, end| {
                if end <= prev {
                    return false;
                }
                for role in self.groups.get(id) {
                    let width = role.width as usize;
                    let Some(start) = end.checked_sub(width) else {
                        continue;
                    };
                    // A real trigger supplies the right-hand byte, so a
                    // multiline start needs only the preceding LF or BOF.
                    if role.guard & START_LF != 0 && start != 0 && input[start - 1] != b'\n' {
                        continue;
                    }
                    if role.tail != u8::MAX
                        && end < len
                        && self.tails[role.tail as usize].rejects(input[end])
                    {
                        continue;
                    }
                    if role.guard & !START_LF != 0 {
                        let left = start.checked_sub(1).map(|p| input[p]);
                        let mask = assertions(left, Some(input[start]), false, false, None);
                        if role.guard & !mask != 0 {
                            continue;
                        }
                    }
                    let pos = (role.last & !SOM) as usize;
                    match &role.confirm {
                        Confirmation::Folded(text)
                            if matches_uppercase(&input[start..end], &text[..width]) => {}
                        Confirmation::Exact(exact) if exact[..width] == input[start..end] => {}
                        Confirmation::Mixed
                            if input[start..end].iter().enumerate().all(|(j, &b)| {
                                let p = pos + 1 - width + j;
                                engine.reach(p / 64, b) & (1 << (p % 64)) != 0
                            }) => {}
                        _ => continue,
                    }
                    if advance(end, state, &mut i, &mut pending, report) {
                        return true;
                    }
                    // A lone trigger can use its anchored DFA until the
                    // next trigger. Concurrent starts stay on LimEx.
                    if role.tail != u8::MAX && state.current.live.is_empty() {
                        pending = Some(role);
                        continue;
                    }
                    let word = pos / 64;
                    let bit = 1 << (pos % 64);
                    if role.last & SOM != 0 {
                        let from = state.offset - width as u64;
                        state
                            .current
                            .origins
                            .write(pos, from, state.current.bits[word] & bit != 0);
                    }
                    state.current.insert(word, bit);
                }
                false
            }) || advance(len, state, &mut i, &mut pending, report)
            {
                return true;
            }
            // Keep one byte of left context in addition to a partial key.
            let keep = len.min(self.width);
            // The window reserves WIDTH bytes beyond n. Since prev <= keep,
            // the entire load fits even if the left context is shorter.
            let start = len - keep;
            state
                .prefix_history
                .copy_from_slice(&bytes[start..start + WIDTH]);
            data = &data[n..];
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CompiledDatabase, Flag, Pattern, Scan, ScanMode};

    const EXPRESSIONS: &[&str] = &[
        r"\Aalpha[a-z]*",
        r"(?m:^alpha[0-9]{3,5}$)",
        r"\balpha[0-9]+\b",
        r"(?i:cat)Nap(?:[0-9]{2})?",
        r"(?i:catnap)[0-9]?",
        r"catnap.*xy",
        r"(?i:catnap)\b",
        r"(?:abc)+[bcd]*",
        r"abcabc(?:abc)?",
        r"\babcdefghijklmnop[a-z]{2,8}",
        r"\b0123456789abcdef",
        r"\x80\x00\xff[\x80-\xff]*",
        r"zzzz+",
        r"aaa(?:a+|b+)",
        r"(?m:^end[0-9]+$)",
        r"end[0-9]+(?P<__kfv_eod>\z)",
    ];

    fn engines() -> (Limex, Limex) {
        let hirs: Vec<_> = EXPRESSIONS
            .iter()
            .map(|expr| {
                regex_syntax::ParserBuilder::new()
                    .unicode(false)
                    .utf8(false)
                    .build()
                    .parse(expr)
                    .unwrap()
            })
            .collect();
        let patterns: Vec<_> = hirs
            .iter()
            .enumerate()
            .map(|(i, hir)| (hir, i % 3 != 1))
            .collect();
        let mut optimized = Limex::compile(&patterns).unwrap();
        optimized.enable_prefixes(true);
        assert!(optimized.prefixes.is_some());
        // Original start arcs form an independent reference for triggered runs.
        let reference = Limex::compile(&patterns).unwrap();
        assert!(reference.prefixes.is_none());
        (optimized, reference)
    }

    fn events(engine: &Limex, data: &[u8], chunk: usize) -> Vec<(usize, u64, u64)> {
        let mut state = engine.start();
        let mut hits = vec![];
        let mut collect = |i, from, to| {
            hits.push((i, from, to));
            false
        };
        if chunk == 0 {
            engine.scan(&mut state, data, true, &mut collect);
        } else {
            for piece in data.chunks(chunk) {
                engine.scan(&mut state, piece, false, &mut collect);
                engine.scan(&mut state, &[], false, &mut collect);
            }
            engine.scan(&mut state, &[], true, &mut collect);
        }
        hits.sort_unstable();
        hits
    }

    #[test]
    fn resumed_literal_does_not_replay_a_different_guarded_alternative() {
        let mut hirs = vec![regex_syntax::parse(r"foo|bar(?-u:\b)").unwrap()];
        for i in 0..8 {
            hirs.push(regex_syntax::parse(&format!("service{i}[0-9]+")).unwrap());
        }
        let patterns: Vec<_> = hirs.iter().map(|h| (h, false)).collect();
        let mut engine = Limex::compile(&patterns).unwrap();
        engine.enable_boundary_replay(|_| true, |_| false);
        engine.enable_prefixes(true);
        assert!(engine.prefixes.is_some());
        let mut state = engine.start();
        let mut hits = Vec::new();
        for part in [b"foo".as_slice(), b"!", b"bar", b"!", b"foo", b"foo", b""] {
            engine.begin_write(&mut state);
            engine.scan(&mut state, part, part.is_empty(), |id, _, to| {
                hits.push((id, to));
                false
            });
        }
        assert_eq!(hits, [(0, 3), (0, 7), (0, 11), (0, 14)]);
    }

    #[test]
    fn suffix_entry_preserves_reports_and_assertions() {
        let (prefix, reference) = engines();
        let sample=b"alpha123\nalphaABC alpha\nalpha54321\nCAtNap123 cATNaP1 catnap xy abcabcabcdd abcdefghijklmnopxyz 0123456789abcdef \x80\0\xff\xff\x80 zzzzzzz aaaaabbbb\nend12\n";
        let mut data = sample.repeat(12);
        for size in [
            0, 1, 2, 3, 4, 7, 15, 16, 17, 37, 53, 120, 257, 1024, 1025, 4096,
        ] {
            let expected = events(&reference, &data, size);
            assert!(!expected.is_empty());
            assert_eq!(events(&prefix, &data, size), expected, "write size {size}");
        }
        let mut seed = 99u64;
        for i in 1..=64 {
            for _ in 0..40 {
                seed = seed.wrapping_mul(0x9e3779b97f4a7c15).wrapping_add(1);
                let j = (seed >> 32) as usize % data.len();
                data[j] = seed as u8;
            }
            assert_eq!(events(&prefix, &data, i), events(&reference, &data, i));
        }
        let mut state = prefix.start();
        for _ in 0..2 {
            state.reset();
            let mut count = 0;
            assert!(prefix.scan(&mut state, sample, true, |_, _, _| {
                count += 1;
                true
            }));
            assert_eq!(count, 1);
        }
    }

    #[test]
    fn packed_role_groups_preserve_shared_and_distinct_snapshot_roots() {
        use crate::rust::checkpoint::Reader;

        for distinct in [4, 48] {
            let hirs: Vec<_> = (0..48)
                .map(|i| {
                    let name = i % distinct;
                    regex_syntax::parse(&format!(
                        r"(?:token{i:03}|name{name:03})=[a-z0-9]{{8,24}}(?:!|q+)[;#]?"
                    ))
                    .unwrap()
                })
                .collect();
            let patterns: Vec<_> = hirs.iter().map(|hir| (hir, false)).collect();
            let reference = Limex::compile(&patterns).unwrap();
            let mut bank = reference.clone();
            bank.enable_prefixes(false);
            assert!(bank.can_snapshot());
            let Some(Program::General(prefixes)) = bank.prefixes.as_deref() else {
                panic!("missing trigger program")
            };
            assert_eq!(prefixes.roots().count(), 96);
            assert_eq!(prefixes.groups.len(), 48 + distinct);
            let mut image = Vec::new();
            bank.write_snapshot(&mut image);
            let mut reader = Reader(&image);
            let restored = Limex::read_snapshot(&mut reader, patterns.len()).unwrap();
            assert!(reader.0.is_empty());
            let mut copy = Vec::new();
            restored.write_snapshot(&mut copy);
            assert_eq!(image, copy);
            assert_eq!(restored.heap_bytes(), bank.heap_bytes());

            let data = b"name003=abcdef12qq; token047=abcd1234!# name001=abba1234!";
            for chunk in [0, 1, 8, 29] {
                let expected = events(&reference, data, chunk);
                assert!(!expected.is_empty());
                assert_eq!(events(&bank, data, chunk), expected);
                assert_eq!(events(&restored, data, chunk), expected);
            }
        }
    }

    #[test]
    fn alternative_literals_share_the_reachable_suffixes() {
        let mut hirs = Vec::new();
        let mut data = Vec::new();
        for i in 0..64 {
            let rule = format!(r"(?:token{i:03}|name{i:03})=[a-z0-9]{{8,24}}(?:!|q+)[;#]?");
            hirs.push(regex_syntax::parse(&rule).unwrap());
            data.extend_from_slice(
                format!("token{i:03}=abcd1234!# name{i:03}=abcd1234qqq; ").as_bytes(),
            );
        }
        let patterns: Vec<_> = hirs.iter().map(|h| (h, false)).collect();
        let reference = Limex::compile(&patterns).unwrap();
        let mut accelerated = reference.clone();
        accelerated.enable_prefixes(false);
        let Some(Program::General(prefixes)) = accelerated.prefixes.as_deref() else {
            panic!("missing trigger program")
        };
        assert_eq!(prefixes.groups.len(), 128);
        assert_eq!(prefixes.tails.len(), 2);
        for width in [0, 1, 9, 127, 512] {
            let expected = events(&reference, &data, width);
            assert!(!expected.is_empty());
            assert_eq!(events(&accelerated, &data, width), expected);
        }
    }

    #[test]
    fn shared_suffix_dfas_preserve_som_and_competing_triggers() {
        let mut hirs = Vec::new();
        let mut data = Vec::new();
        for i in 0..48 {
            let expr = match i % 3 {
                0 => format!(r"unit{i:02}:(?:[a-z]+|[0-9]{{2,4}})\b"),
                1 => format!(r"unit{i:02}:[a-z0-9:]{{1,62}}"),
                _ => format!(r"unit{i:02}:.*done"),
            };
            hirs.push(
                regex_syntax::ParserBuilder::new()
                    .unicode(false)
                    .utf8(false)
                    .build()
                    .parse(&expr)
                    .unwrap(),
            );
            data.extend_from_slice(format!("unit{i:02}:abcunit{i:02}:123 done\n").as_bytes());
        }
        let patterns: Vec<_> = hirs
            .iter()
            .enumerate()
            .map(|(i, h)| (h, i % 2 == 0))
            .collect();
        let reference = Limex::compile(&patterns).unwrap();
        let mut accelerated = reference.clone();
        accelerated.enable_prefixes(true);
        let Some(Program::General(prefixes)) = accelerated.prefixes.as_deref() else {
            panic!("missing trigger program")
        };
        assert_eq!(prefixes.tails.len(), 3);
        for width in [0, 1, 3, 7, 16, 31, 64, 65, 257, 384, 385, 512, 513, 1024] {
            assert_eq!(
                events(&accelerated, &data, width),
                events(&reference, &data, width)
            );
        }
    }

    #[test]
    fn overlapping_starts_promote_sparse_origins_and_resume() {
        let mut patterns: Vec<_> = (0..129)
            .map(|i| Pattern::new(b"shared.*finish".to_vec(), Flag::SOM_LEFTMOST, Some(i)))
            .collect();
        for id in 129..140 {
            patterns.push(Pattern::new(
                format!("other{id}x+").into_bytes(),
                Flag::empty(),
                Some(id),
            ));
        }
        let db = CompiledDatabase::compile(
            patterns,
            vec![],
            ScanMode::STREAM | ScanMode::SOM_LARGE,
            false,
        )
        .unwrap();
        let mut stream = db.scanner();
        let initial = stream.size();
        stream.scan(b"0shared xyz sh", |_, _, _, _| panic!());
        assert!(stream.size() > initial);
        stream = db.expand(&stream.compress().unwrap()).unwrap();
        let mut events = Vec::new();
        let mut record = |id, from, to, _| {
            events.push((id, from, to));
            Scan::Continue
        };
        stream.scan(b"ared finish", &mut record);
        stream = db.expand(&stream.compress().unwrap()).unwrap();
        stream.scan(b" finish", &mut record);
        stream.finish(record);
        events.sort_unstable();
        let expected: Vec<_> = (0..129).flat_map(|id| [(id, 1, 25), (id, 1, 32)]).collect();
        assert_eq!(events, expected);
    }

    #[test]
    fn checkpoint_restores_trigger_history_and_suffix_state() {
        let patterns: Vec<_> = (0..32)
            .map(|i| {
                Pattern::new(
                    format!(r"\bcomponent{i:03}:[a-z]{{3,7}}\b").into_bytes(),
                    Flag::SOM_LEFTMOST,
                    Some(i),
                )
            })
            .collect();
        let db = CompiledDatabase::compile(
            patterns,
            vec![],
            ScanMode::STREAM | ScanMode::SOM_LARGE,
            false,
        )
        .unwrap();
        let input = b" component007:abc xcomponent003:xyz component011:hello";
        let mut stream = db.scanner();
        let mut hits = vec![];
        let mut collect = |id, from, to, _| {
            hits.push((id, from, to));
            Scan::Continue
        };
        for byte in input {
            stream.scan(std::slice::from_ref(byte), &mut collect);
            stream = db.expand(&stream.compress().unwrap()).unwrap();
        }
        stream.finish(collect);
        assert_eq!(hits, [(7, 1, 17), (11, 36, 54)]);
    }
}
