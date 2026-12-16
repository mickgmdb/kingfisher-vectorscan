/*
 * Copyright (c) 2015-2021, Intel Corporation
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 *  * Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *  * Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *  * Neither the name of Intel Corporation nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

//! Logical combinations, ported from Vectorscan's `parser/logical_combination.cpp`,
//! `report.h` and `rose/program_runtime.c`. See LICENSE-VECTORSCAN.
//! Leaf values persist for the entire scan. Only combinations that depend on
//! an ID matched at the current offset become active for that offset.

mod region;
use crate::{Error, Flag, Pattern};
use regex_syntax::hir::{Hir, HirKind, Look};
use region::Region;
use std::{mem::size_of, ops::Range};

#[derive(Clone, Debug)]
struct Input {
    id: u32,
    single: bool,
    combination: bool,
    region: Region,
    dependents: Dependents,
}

// Most operands can activate all of their combinations in a single OR.
// Keep a sparse list for expressions reaching beyond the first word.
#[derive(Clone, Debug)]
enum Dependents {
    Mask(u64),
    List(Vec<usize>),
}

impl Dependents {
    fn insert(&mut self, i: usize) {
        if let Self::Mask(mask) = self {
            if i < 64 {
                *mask |= 1 << i;
                return;
            }
            let users = (0..64).filter(|&b| *mask & (1 << b) != 0).collect();
            *self = Self::List(users);
        }
        if let Self::List(users) = self {
            if users.last() != Some(&i) {
                users.push(i);
            }
        }
    }

    #[inline]
    fn activate(&self, active: &mut [u64]) -> bool {
        match self {
            Self::Mask(0) => return false,
            Self::Mask(mask) => active[0] |= mask,
            Self::List(users) => {
                for &i in users {
                    active[i / 64] |= 1 << (i % 64);
                }
            }
        }
        true
    }
}

// Equal-precedence operators are reduced left to right, including '!'.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Operator {
    Or,
    And,
    Not,
}

#[derive(Clone, Debug)]
struct Operation {
    op: Operator,
    left: usize,
    right: usize,
}

#[derive(Clone, Debug)]
struct Combination {
    pattern: usize,
    ops: Range<usize>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct Logic {
    inputs: Vec<Input>,
    ops: Vec<Operation>,
    combinations: Vec<Combination>,
}

#[derive(Clone, Debug)]
pub(super) struct State {
    // Leaf keys first, followed by operation results in reduction order.
    values: Vec<bool>,
    active: Vec<u64>,
    pending: u64,
    single_hits: u32,
    exhausted: bool,
    deferred: bool,
}

impl State {
    pub(super) fn exhausted(&self) -> bool {
        self.exhausted
    }

    pub(super) fn is_empty(&self) -> bool {
        self.values.is_empty() && self.active.is_empty()
    }
    pub(super) fn reset(&mut self) {
        self.values.fill(false);
        self.active.fill(0);
        self.pending = u64::MAX;
        self.single_hits = 0;
        self.exhausted = false;
        self.deferred = false;
    }

    pub(super) fn heap_bytes(&self) -> usize {
        self.values.capacity() + self.active.capacity() * size_of::<u64>()
    }
}

fn invalid(message: &str) -> Error {
    Error::HyperscanCompile(message.into(), -1)
}

// Vectorscan refuses subexpressions whose reporting offset may be adjusted
// backwards. Trailing word boundaries and '$' need a following byte, '\z'
// is decided at end of data without adjusting the reported offset.
fn unordered(hir: &Hir) -> bool {
    match hir.kind() {
        HirKind::Look(look) => !matches!(
            look,
            Look::Start | Look::StartLF | Look::StartCRLF | Look::End
        ),
        HirKind::Capture(c) => c.name.as_deref() == Some("__kfv_eod") || unordered(&c.sub),
        HirKind::Repetition(r) => unordered(&r.sub),
        HirKind::Alternation(parts) => parts.iter().any(unordered),
        HirKind::Concat(parts) => {
            for part in parts.iter().rev() {
                if unordered(part) {
                    return true;
                }
                if part.properties().minimum_len() != Some(0)
                    || matches!(part.kind(), HirKind::Look(Look::End))
                {
                    break;
                }
            }
            false
        }
        HirKind::Empty | HirKind::Literal(_) | HirKind::Class(_) => false,
    }
}

impl Logic {
    pub(super) fn compile(patterns: &[Pattern]) -> Result<Self, Error> {
        let mut logic = Self::default();
        for (index, p) in patterns.iter().enumerate() {
            if !p.flags.contains(Flag::COMBINATION) {
                continue;
            }
            let valid = Flag::COMBINATION | Flag::QUIET | Flag::SINGLEMATCH;
            if !valid.contains(p.flags) {
                return Err(Error::HyperscanCompile(
                    "only HS_FLAG_QUIET and HS_FLAG_SINGLEMATCH are supported in combination with HS_FLAG_COMBINATION.".into(),
                    index as i32,
                ));
            }
            // A quiet combination is neither reported nor usable as an operand.
            if p.flags.contains(Flag::QUIET) {
                continue;
            }
            if logic.inputs.is_empty() {
                logic.inputs = patterns
                    .iter()
                    .map(|p| Input {
                        id: p.id.unwrap_or(0),
                        single: p.flags.contains(Flag::SINGLEMATCH),
                        combination: p.flags.contains(Flag::COMBINATION),
                        region: Region::Floating,
                        dependents: Dependents::Mask(0),
                    })
                    .collect();
                logic.inputs.sort_unstable_by_key(|key| key.id);
                logic.inputs.dedup_by_key(|key| key.id);
            }
            logic.parse(&p.expression, index)?;
        }
        if !logic.inputs.is_empty() {
            for p in patterns {
                let Some(key) = logic.lookup(p.id.unwrap_or(0)) else {
                    continue;
                };
                if matches!(logic.inputs[key].dependents, Dependents::Mask(0)) {
                    continue;
                }
                if p.flags.contains(Flag::COMBINATION) {
                    return Err(invalid("Have combination of combination."));
                }
                if p.flags.contains(Flag::SOM_LEFTMOST) {
                    return Err(invalid("Have SOM flag in sub-expression."));
                }
                if p.flags.contains(Flag::PREFILTER) {
                    return Err(invalid("Have PREFILTER flag in sub-expression."));
                }
                let hir = super::parser::parse(p, false)
                    .map_err(|_| invalid("Run hs_expression_info() failed."))?;
                if unordered(&hir) {
                    return Err(invalid("Have unordered match in sub-expressions."));
                }
            }
        }
        Ok(logic)
    }

    #[inline]
    fn lookup(&self, id: u32) -> Option<usize> {
        let direct = id.wrapping_sub(self.inputs.first()?.id) as usize;
        if self.inputs.get(direct).is_some_and(|input| input.id == id) {
            return Some(direct);
        }
        self.inputs.binary_search_by_key(&id, |key| key.id).ok()
    }

    // Shunting yard with explicit depth, as in ParsedLogical. No recursion
    // even for deeply nested parentheses. All operands are slots in State.
    fn parse(&mut self, text: &[u8], pattern: usize) -> Result<(), Error> {
        let start = self.ops.len();
        let mut depth = 0usize;
        let mut operators = Vec::<(usize, Operator)>::new();
        let mut operands = Vec::new();
        let mut unknown = false;
        let error = |message: &str, at: usize| {
            Error::HyperscanCompile(format!("{message} at index {at}."), pattern as i32)
        };
        let mut i = 0;
        loop {
            let next = match text.get(i) {
                Some(b'0'..=b'9') => {
                    let digit = i;
                    while text.get(i).is_some_and(u8::is_ascii_digit) {
                        i += 1;
                    }
                    if i - digit > 9 {
                        return Err(error("Expression id too large", i));
                    }
                    let id = text[digit..i]
                        .iter()
                        .fold(0u32, |n, b| n * 10 + (b - b'0') as u32);
                    // ParsedLogical performs the syntax checks before
                    // resolving any references against the pattern set.
                    let Some(key) = self.lookup(id) else {
                        unknown = true;
                        operands.push(0);
                        continue;
                    };
                    self.inputs[key].dependents.insert(self.combinations.len());
                    operands.push(key);
                    continue;
                }
                Some(b' ') => {
                    i += 1;
                    continue;
                }
                Some(b'(') => {
                    depth += 1;
                    i += 1;
                    continue;
                }
                Some(b')') => {
                    depth = depth
                        .checked_sub(1)
                        .ok_or_else(|| error("Not enough left parentheses", i))?;
                    i += 1;
                    continue;
                }
                Some(b'!') => Some(Operator::Not),
                Some(b'&') => Some(Operator::And),
                Some(b'|') => Some(Operator::Or),
                Some(_) => return Err(error("Unknown character", i)),
                None if depth != 0 => return Err(error("Not enough right parentheses", i)),
                None => None,
            };
            while let Some(&(level, op)) = operators.last() {
                if next.is_some_and(|new| (level, op) < (depth, new)) {
                    break;
                }
                operators.pop();
                let missing = || error("Not enough operand", i);
                let right = operands.pop().ok_or_else(missing)?;
                let left = if op == Operator::Not {
                    right
                } else {
                    operands.pop().ok_or_else(missing)?
                };
                operands.push(self.inputs.len() + self.ops.len());
                self.ops.push(Operation { op, left, right });
            }
            let Some(op) = next else { break };
            operators.push((depth, op));
            i += 1;
        }
        if operands.len() != 1 {
            return Err(error("Not enough operator", i));
        }
        if start == self.ops.len() {
            return Err(Error::HyperscanCompile(
                "No logical operation.".into(),
                pattern as i32,
            ));
        }
        if unknown {
            return Err(invalid("Unknown sub-expression id."));
        }
        self.combinations.push(Combination {
            pattern,
            ops: start..self.ops.len(),
        });
        Ok(())
    }

    #[inline]
    pub(super) fn start(&self) -> State {
        let leaves = self.inputs.iter().filter(|key| key.region.leaf()).count();
        State {
            values: vec![false; self.inputs.len() + self.ops.len() + leaves],
            active: vec![0; self.combinations.len().div_ceil(64)],
            pending: u64::MAX,
            single_hits: 0,
            exhausted: false,
            deferred: false,
        }
    }

    // ng_extparam.cpp anchors floating patterns with a short max_offset
    // by prepending at most max_offset - min_width optional bytes.
    // A stream with no remaining groups skips the EOD combination flush.
    pub(super) fn configure_stream(
        &mut self,
        patterns: &[Pattern],
        indices: &[usize],
        hirs: &[Hir],
        ext: &[super::Ext],
    ) {
        if self.inputs.len() != patterns.len() {
            return;
        }
        for (&index, hir) in indices.iter().zip(hirs) {
            let p = &patterns[index];
            let key = self.lookup(p.id.unwrap_or(0)).unwrap();
            self.inputs[key].region =
                Region::compile(hir, p.flags, ext.get(index).copied().unwrap_or_default());
        }
        region::merge_small_suffixes(&mut self.inputs);
    }

    fn past_anchors(&self, state: &mut State, end: u64, data: &[u8]) -> bool {
        let mut anchored = false;
        let mut live = state.deferred && state.pending == end;
        let (values, mut leaves) = state
            .values
            .split_at_mut(self.inputs.len() + self.ops.len());
        for (key, input) in self.inputs.iter().enumerate() {
            if input.combination {
                continue;
            }
            let r = input.region;
            anchored |= !matches!(r, Region::Floating | Region::Deferred);
            live |= r.live(values[key], input.single, end, data, leaves);
            if r.leaf() {
                leaves = &mut leaves[1..];
            }
            if live && leaves.is_empty() {
                return false;
            }
        }
        anchored && !live
    }

    pub(super) fn heap_bytes(&self) -> usize {
        self.inputs.capacity() * size_of::<Input>()
            + self.ops.capacity() * size_of::<Operation>()
            + self.combinations.capacity() * size_of::<Combination>()
            + self
                .inputs
                .iter()
                .map(|i| match &i.dependents {
                    Dependents::Mask(_) => 0,
                    Dependents::List(v) => v.capacity() * size_of::<usize>(),
                })
                .sum::<usize>()
    }

    // The purely negative check is only for programs with no matched leaves.
    // If any operand matched, the expression was already tested at that offset.
    fn evaluate(&self, values: &mut [bool], combo: &Combination, negative: bool) -> bool {
        let base = self.inputs.len();
        if combo.ops.len() == 1 {
            let Operation { op, left, right } = self.ops[combo.ops.start];
            let (a, b) = (values[left], values[right]);
            return !(negative && (a || b))
                && match op {
                    Operator::Not => !b,
                    Operator::And => a & b,
                    Operator::Or => a | b,
                };
        }
        for i in combo.ops.clone() {
            let Operation { op, left, right } = self.ops[i];
            if negative && ((left < base && values[left]) || (right < base && values[right])) {
                return false;
            }
            values[base + i] = match op {
                Operator::Not => !values[right],
                Operator::And => values[left] & values[right],
                Operator::Or => values[left] | values[right],
            };
        }
        values[base + combo.ops.end - 1]
    }

    fn flush(&self, state: &mut State, callback: &mut impl FnMut(usize, u64) -> bool) -> bool {
        let end = std::mem::replace(&mut state.pending, u64::MAX);
        state.deferred = false;
        if end == u64::MAX {
            return false;
        }
        for (word, bits) in state.active.iter_mut().enumerate() {
            let mut active = std::mem::take(bits);
            while active != 0 {
                let key = word * 64 + active.trailing_zeros() as usize;
                active &= active - 1;
                let combo = &self.combinations[key];
                if self.evaluate(&mut state.values, combo, false) && callback(combo.pattern, end) {
                    return true;
                }
            }
        }
        false
    }

    #[inline]
    pub(super) fn hit(
        &self,
        state: &mut State,
        id: u32,
        end: u64,
        mut callback: impl FnMut(usize, u64) -> bool,
    ) -> bool {
        // Most databases have no combinations. Keep them off the lookup path.
        if self.inputs.is_empty() || state.exhausted {
            return false;
        }
        let Some(key) = self.lookup(id) else {
            return false;
        };
        if self.inputs[key].single && state.values[key] {
            return false;
        }
        if end > state.pending && self.flush(state, &mut callback) {
            return true;
        }
        if self.inputs[key].single {
            state.single_hits += 1;
            // rose_build_program.cpp emits SET_EXHAUST before SET_LOGICAL.
            // The last exhausted key stops this report program before it
            // can activate its combinations.
            if state.single_hits as usize
                >= self.inputs.len().saturating_sub(self.combinations.len())
                && self.inputs.iter().enumerate().all(|(i, input)| {
                    if input.combination {
                        !input.single
                    } else {
                        input.single && (i == key || state.values[i])
                    }
                })
            {
                state.exhausted = true;
                return false;
            }
        }
        if self.inputs[key].region.deferred() {
            state.deferred = true;
            state.pending = end;
        }
        state.values[key] = true;
        if self.inputs[key].dependents.activate(&mut state.active) {
            state.pending = end;
        }
        false
    }

    pub(super) fn finish(
        &self,
        state: &mut State,
        end: u64,
        eod: bool,
        write: Option<&[u8]>,
        mut callback: impl FnMut(usize, u64) -> bool,
    ) -> bool {
        if self.inputs.is_empty() || (write.is_some() && state.exhausted) {
            return false;
        }
        if !eod {
            // A later write can supply new matches at this exact boundary,
            // but not at earlier offsets. Rose flushes those before testing
            // the stream's active groups (rose/stream.c: can_never_match).
            if state.pending < end && self.flush(state, &mut callback) {
                return true;
            }
            state.exhausted = self.past_anchors(state, end, write.unwrap_or(&[]));
            return false;
        }
        self.flush(state, &mut callback)
            || self.combinations.iter().any(|combo| {
                self.evaluate(&mut state.values, combo, true) && callback(combo.pattern, end)
            })
    }

    // The final active word may include padding bits. Reject a checkpoint
    // that would let flush() treat one of those as a combination index.
    pub(super) fn valid_checkpoint(&self, state: &State, end: u64, terminated: bool) -> bool {
        let used = self.combinations.len() % 64;
        if used != 0 && state.active.last().is_some_and(|word| word >> used != 0) {
            return false;
        }
        if state.pending == u64::MAX {
            if state.deferred || (!terminated && state.active.iter().any(|&word| word != 0)) {
                return false;
            }
        } else if state.pending > end {
            return false;
        }
        let hits = self
            .inputs
            .iter()
            .zip(&state.values)
            .filter(|(input, seen)| input.single && **seen)
            .count();
        let total = state.single_hits as usize;
        // The final exhaustion key halts before setting its logical bit.
        total == hits || state.exhausted && total == hits + 1
    }
}

impl State {
    pub(super) fn pack(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.pending.to_le_bytes());
        if !self.is_empty() {
            // Prior nonempty logical records started with a boolean.
            // Tag the extended record without changing unrelated streams.
            out.push(0x80 | self.exhausted as u8 | (self.deferred as u8) << 1);
            out.extend_from_slice(&self.single_hits.to_le_bytes());
        }
        out.extend(self.values.iter().map(|&v| v as u8));
        for word in &self.active {
            out.extend_from_slice(&word.to_le_bytes())
        }
    }
    pub(super) fn unpack(&mut self, r: &mut super::checkpoint::Reader<'_>) -> Option<()> {
        self.pending = r.u64()?;
        if !self.is_empty() {
            let [flags] = r.bytes()?;
            if flags & !3 != 0x80 {
                return None;
            }
            self.single_hits = r.u32()?;
            if self.single_hits as usize > self.values.len() {
                return None;
            }
            self.exhausted = flags & 1 != 0;
            self.deferred = flags & 2 != 0;
        }
        for v in &mut self.values {
            *v = r.boolean()?;
        }
        for word in &mut self.active {
            *word = r.u64()?;
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn combination(source: &str, id: u32) -> Pattern {
        Pattern::new(source.as_bytes().to_vec(), Flag::COMBINATION, Some(id))
    }

    fn compile(sources: &[&str]) -> Logic {
        let mut ps = vec![
            Pattern::new(b"a".to_vec(), Flag::QUIET, Some(1)),
            Pattern::new(b"b".to_vec(), Flag::QUIET, Some(2)),
            Pattern::new(b"c".to_vec(), Flag::default(), Some(3)),
        ];
        ps.extend(
            sources
                .iter()
                .enumerate()
                .map(|(i, source)| combination(source, i as u32 + 10)),
        );
        Logic::compile(&ps).unwrap()
    }

    #[test]
    fn persistent_operands_and_pending_reports() {
        let logic = compile(&["1 & !2", "(1 | 2) & 3", "1 | 2 & 3", "!(!1 | 2)"]);
        let mut state = logic.start();
        let mut hits = Vec::new();
        let mut record = |i, end| {
            hits.push((i, end));
            false
        };
        assert!(!logic.hit(&mut state, 1, 1, &mut record));
        assert!(!logic.finish(&mut state, 1, false, None, &mut record));
        assert!(!logic.hit(&mut state, 3, 1, &mut record));
        assert!(!logic.hit(&mut state, 2, 4, &mut record));
        assert!(!logic.hit(&mut state, 1, 5, &mut record));
        assert!(!logic.finish(&mut state, 5, true, None, &mut record));
        assert_eq!(
            hits,
            [
                (3, 1),
                (4, 1),
                (5, 1),
                (6, 1),
                (4, 4),
                (5, 4),
                (4, 5),
                (5, 5)
            ]
        );
    }

    #[test]
    fn same_offset_and_purely_negative_at_close() {
        let logic = compile(&["1 & !2", "1 & 2", "!3", "!3 | 1"]);
        let mut state = logic.start();
        let mut hits = Vec::new();
        let mut record = |i, end| {
            hits.push((i, end));
            false
        };
        logic.hit(&mut state, 1, 2, &mut record);
        logic.finish(&mut state, 2, false, None, &mut record);
        logic.hit(&mut state, 2, 2, &mut record);
        logic.finish(&mut state, 6, true, None, &mut record);
        assert_eq!(hits, [(4, 2), (6, 2), (5, 6)]);

        state.reset();
        hits.clear();
        logic.finish(&mut state, 0, true, None, |i, end| {
            hits.push((i, end));
            false
        });
        assert_eq!(hits, [(5, 0), (6, 0)]);
    }

    #[test]
    fn active_mask_rejects_invalid_combination_slots() {
        let logic = compile(&["1 | 2"; 65]);
        let mut state = logic.start();
        logic.hit(&mut state, 1, 2, |_, _| unreachable!());
        assert!(logic.valid_checkpoint(&state, 2, false));
        assert!(!logic.valid_checkpoint(&state, 1, false));
        state.active[1] |= 1 << 1;
        assert!(!logic.valid_checkpoint(&state, 2, false));
    }

    #[test]
    fn active_mask_and_early_termination() {
        let logic = compile(&["1 | 1"; 80]);
        let mut state = logic.start();
        assert!(logic.heap_bytes() > 0 && state.heap_bytes() > 0);
        assert!(!logic.hit(&mut state, 1, 0, |_, _| unreachable!()));
        let mut n = 0;
        assert!(logic.hit(&mut state, 3, 1, |i, end| {
            assert_eq!((i, end), (n + 3, 0));
            n += 1;
            n == 65
        }));
        assert_eq!(n, 65);
    }

    #[test]
    fn single_match_leaves_do_not_reactivate_a_combination() {
        let logic = Logic::compile(&[
            Pattern::new(b"a".to_vec(), Flag::SINGLEMATCH | Flag::QUIET, Some(1)),
            Pattern::new(b"b".to_vec(), Flag::QUIET, Some(2)),
            combination("1 | 2", 3),
        ])
        .unwrap();
        let mut state = logic.start();
        let mut ends = Vec::new();
        let mut record = |_, end| {
            ends.push(end);
            false
        };
        for (i, id) in [1, 1, 1, 2, 1].into_iter().enumerate() {
            logic.hit(&mut state, id, i as u64 + 1, &mut record);
        }
        logic.finish(&mut state, 5, true, None, &mut record);
        assert_eq!(ends, [1, 4]);
    }

    #[test]
    fn combination_validation() {
        let literal = Pattern::new(b"a".to_vec(), Flag::default(), Some(1));
        for source in [
            "",
            "1",
            "!!1",
            "1 && 1",
            "1\t|1",
            "1 | 0000000001",
            "(1 | 1",
            "1 | 1)",
            "1 1",
        ] {
            let res = Logic::compile(&[literal.clone(), combination(source, 2)]);
            assert!(
                matches!(res, Err(Error::HyperscanCompile(_, 1))),
                "{source}"
            );
        }
        for source in ["!2", "1 | 3"] {
            let res = Logic::compile(&[literal.clone(), combination(source, 2)]);
            assert!(
                matches!(res, Err(Error::HyperscanCompile(_, -1))),
                "{source}"
            );
        }
        for (expr, flags) in [
            ("a", Flag::SOM_LEFTMOST),
            ("a", Flag::PREFILTER),
            (r"a\b", Flag::default()),
            (r"a$", Flag::default()),
            (r"a\Z", Flag::default()),
            (r"a(?m:$)", Flag::default()),
        ] {
            let p = Pattern::new(expr.as_bytes().to_vec(), flags, Some(1));
            let res = Logic::compile(&[p, combination("!1", 2)]);
            assert!(matches!(res, Err(Error::HyperscanCompile(_, -1))), "{expr}");
        }
        let p = Pattern::new(br"\ba\z".to_vec(), Flag::default(), Some(1));
        Logic::compile(&[p, combination("!1", 2)]).unwrap();
        let mut combo = combination("!1", 2);
        combo.flags |= Flag::DOTALL;
        assert!(Logic::compile(&[literal, combo]).is_err());
    }
}
