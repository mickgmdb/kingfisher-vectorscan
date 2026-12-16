// Copyright (c) 2015-2018 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Bounded-offset LimEx acceleration. See src/nfa/limex_compile.cpp
//! and src/nfa/accelcompile.cpp for stop sets and acceleration offsets.

use super::super::{State, Step};
use super::{Accel, Limex, Shufti, ACCEPT, MIN_LEN, SOM};
type Row = Box<[(usize, u64)]>;

#[derive(Clone, Debug)]
pub(in crate::rust) struct Offset {
    stop: Shufti,
    distance: u8,
    remap: [u8; 256],
    transitions: Box<[u8]>,
    states: Box<[Row]>,
    prefix: Box<[u64]>,
}

impl Limex {
    // Vectorscan's LimEx accelerator stores an offset for a stop
    // class reached after a bounded number of transitions. Pick one
    // mandatory byte on each nonbranching prefix. A match on any
    // path must reach this set before we can skip the initial state.
    pub(super) fn offset_accel(&self, first: &[u64]) -> Option<Accel> {
        // Each entry records the last singleton reached by the depth
        // limit, or the first mandatory byte if that comes later.
        let mut paths = Vec::new();
        let mut masks = [[false; 256]; 5];
        for (w, &bits) in first.iter().enumerate() {
            let mut bits = bits;
            while bits != 0 {
                if paths.len() == 256 {
                    return None;
                }
                let mut p = w * 64 + bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let mut chain = [0; 5];
                let mut found = [None; 5];
                let mut best = None;
                for depth in 0..=4 {
                    chain[depth] = p;
                    if p >= self.positions() {
                        return None;
                    }
                    let bit = 1 << (p % 64);
                    let word = &self.words[p / 64];
                    let mut bytes = (0..=u8::MAX).filter(|&b| self.reach(p / 64, b) & bit != 0);
                    if let (Some(b), None) = (bytes.next(), bytes.next()) {
                        if best.is_none() {
                            found[..depth].fill(Some((b, depth)));
                        }
                        best = Some((b, depth));
                    }
                    found[depth..].fill(best);
                    if word.stay & bit != 0 || self.exception(p).1.is_some() {
                        break;
                    }
                    p = match (word.shift & bit != 0, self.outgoing(p)) {
                        (true, []) => p + 1,
                        (false, [edge]) if edge.dest & ACCEPT == 0 => (edge.dest & !SOM) as usize,
                        _ => break,
                    };
                }
                for (mask, choice) in masks.iter_mut().zip(found) {
                    mask[choice?.0 as usize] = true;
                }
                paths.push((chain, found));
            }
        }
        let (limit, stops) = masks
            .iter()
            .enumerate()
            .rev()
            .min_by_key(|(_, mask)| mask.iter().filter(|&&b| b).count())?;
        if stops.iter().filter(|&&b| b).count() > 4 {
            return None;
        }
        let mut prefix = vec![0u64; self.words.len()];

        let mut offset = 0;
        for (chain, found) in paths {
            let (_, depth) = found[limit]?;
            for &pos in &chain[..depth] {
                prefix[pos / 64] |= 1 << (pos % 64);
            }
            offset = offset.max(depth as u8);
        }
        if offset == 0 {
            return None;
        }
        Offset::compile(self, stops, prefix, offset)
    }
}

impl Offset {
    // Build only the transitions that cannot reach a stop byte. The
    // original graph supplies every row, including its live-word order.
    // Any other transition, an early report or budget exhaustion falls
    // back to ordinary LimEx acceleration.
    fn compile(nfa: &Limex, stops: &[bool; 256], prefix: Vec<u64>, offset: u8) -> Option<Accel> {
        let mut chars = Vec::<u8>::new();
        let mut remap = [0u8; 256];
        for b in 0..=255u8 {
            if stops[b as usize] {
                continue;
            }
            let class = chars
                .iter()
                .position(|&c| {
                    nfa.starts.get(b as usize) == nfa.starts.get(c as usize)
                        && prefix
                            .iter()
                            .enumerate()
                            .all(|(w, &mask)| mask & (nfa.reach(w, c) ^ nfa.reach(w, b)) == 0)
                })
                .unwrap_or_else(|| {
                    chars.push(b);
                    chars.len() - 1
                });
            if class >= 8 {
                return None;
            }
            remap[b as usize] = class as u8;
        }
        let mut state = nfa.start();
        let mut transitions = Vec::new();
        let mut states = vec![Vec::new().into_boxed_slice()];
        let mut row = 0;
        let mut total = 0;
        while row < states.len() {
            state.current.clear();
            for &(w, bits) in &states[row] {
                state.current.insert(w, bits);
            }
            for &b in &chars {
                nfa.advance(
                    &state.current,
                    Step {
                        selection: None,
                        next: &mut state.next,
                        reports: &mut state.reports,
                        byte: Some(b),
                        mask: 0,
                        offset: 1,
                        final_lf_only: false,
                    },
                );
                if !state.reports.ready.is_empty() {
                    return None;
                }
                let mut next = Vec::new();
                for &w in &state.next.live {
                    let bits = state.next.bits[w];
                    if bits & !prefix[w] != 0 {
                        return None;
                    }
                    next.push((w, bits));
                }
                let dest = states
                    .iter()
                    .position(|s| s.as_ref() == next)
                    .unwrap_or_else(|| {
                        total += next.len();
                        states.push(next.into_boxed_slice());
                        states.len() - 1
                    });
                if dest >= 16 || total > 192 {
                    return None;
                }
                transitions.push(dest as u8);
            }
            transitions.resize((row + 1) * 8, 0);
            row += 1;
        }
        if !synchronized(&transitions, offset) {
            return None;
        }
        Some(Accel::Offset(Box::new(Offset {
            stop: Shufti::new(stops),
            distance: offset,
            remap,
            transitions: transitions.into_boxed_slice(),
            states: states.into_boxed_slice(),
            prefix: prefix.into_boxed_slice(),
        })))
    }
}

// Equivalent after zero bytes means identical. Two rows are equivalent
// after n+1 bytes if all their successors agree after n. Require every
// row to agree with the empty start after the retained suffix, including
// simultaneous-report order. Unused columns lead to the same empty row.
fn synchronized(transitions: &[u8], distance: u8) -> bool {
    let (rows, rest) = transitions.as_chunks::<8>();
    debug_assert!(rest.is_empty() && rows.len() <= 16);
    let mut eq: [u16; 16] = std::array::from_fn(|i| 1 << i);
    for _ in 0..distance {
        let prior = eq;
        for (i, a) in rows.iter().enumerate() {
            for (j, b) in rows[..i].iter().enumerate() {
                if a.iter()
                    .zip(b)
                    .all(|(&x, &y)| prior[x as usize] & (1 << y) != 0)
                {
                    eq[i] |= 1 << j;
                    eq[j] |= 1 << i;
                }
            }
        }
    }
    eq[0].count_ones() as usize == rows.len()
}

impl Offset {
    // An open stream must keep the last distance bytes, even with no
    // hit. The next write may complete a prefix beginning in this tail.
    pub(super) fn skip(&self, tail: &[u8]) -> usize {
        self.stop
            .find(tail)
            .unwrap_or(tail.len())
            .saturating_sub(usize::from(self.distance))
    }

    pub(in crate::rust::limex) fn heap_bytes(&self) -> usize {
        std::mem::size_of_val(self)
            + std::mem::size_of_val(&*self.prefix)
            + self.transitions.len()
            + std::mem::size_of_val(&*self.states)
            + self
                .states
                .iter()
                .map(|s| std::mem::size_of_val(&**s))
                .sum::<usize>()
    }
    #[inline]
    pub(in crate::rust::limex) fn skip_start(&self, state: &mut State, data: &[u8]) -> bool {
        if data.len() < MIN_LEN
            || state.selection.is_some()
            || !state.reports.ready.is_empty()
            || state
                .current
                .live
                .iter()
                .any(|&w| state.current.bits[w] & !self.prefix[w] != 0)
            || self.stop.find(data).is_some()
        {
            return false;
        }
        // No earlier state can pass its required byte. Only restarts
        // within the final distance bytes can still be active.
        let mut row = 0;
        for &byte in &data[data.len() - self.distance as usize..] {
            row = usize::from(self.transitions[row * 8 + self.remap[byte as usize] as usize]);
        }
        state.current.clear();
        for &(w, bits) in &self.states[row] {
            state.current.insert(w, bits);
        }
        state.offset += data.len() as u64;
        state.previous = data.last().copied();
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_requires_all_rows_to_forget_the_initial_state() {
        let mut transitions = [0u8; 24];
        transitions[0] = 1;
        transitions[8] = 2;
        transitions[16] = 2;
        assert!(!synchronized(&transitions, 1));
        assert!(synchronized(&transitions, 2));
        transitions[16] = 0;
        assert!(!synchronized(&transitions, 4));
    }

    #[test]
    fn stop_free_writes_preserve_prefixes_and_later_callbacks() {
        let parser = || {
            regex_syntax::ParserBuilder::new()
                .unicode(false)
                .utf8(false)
                .build()
        };
        let mut expressions: Vec<_> = (0..124)
            .map(|i| parser().parse(&format!("act{i:03}[a-z]+!")).unwrap())
            .collect();
        expressions.push(parser().parse("[0-9]{4}Q").unwrap());
        let patterns: Vec<_> = expressions.iter().map(|h| (h, false)).collect();
        let mut nfa = Limex::compile(&patterns).unwrap();
        nfa.enable_boundary_replay(|_| true, |_| false);
        let Some(Accel::Offset(plan)) = &nfa.accel else {
            panic!("expected bounded offset")
        };
        assert_eq!(plan.distance, 4);
        let mut reference = nfa.clone();
        reference.accel = None;
        reference.alphabet = None;
        let mut candidates = vec![];
        for a in [b'a', b'c', b'8', 0xff] {
            for b in [b'a', b'c', b'8', 0xff] {
                for c in [b'a', b'c', b'8', 0xff] {
                    for d in [b'a', b'c', b'8', 0xff] {
                        candidates.push([a, b, c, d]);
                    }
                }
            }
        }
        let mut fast = nfa.start();
        let mut slow = reference.start();
        let mut block = [b'8'; 37];
        for tail in candidates {
            block[33..].copy_from_slice(&tail);
            for part in [
                &block[..],
                b"Qact012abc",
                b"aaaaaaaaaaaaaaaaaaaaa",
                b"!1234Qact100def!a",
                b"ccccaaaaa8888888888ac",
                b"t033xx!",
            ] {
                let run = |e: &Limex, state: &mut State| {
                    e.begin_write(state);
                    let mut out = Vec::new();
                    assert!(!e.scan(state, part, false, |id, from, to| {
                        out.push((id, from, to));
                        false
                    }));
                    out
                };
                assert_eq!(run(&nfa, &mut fast), run(&reference, &mut slow));
                assert_eq!(fast.current.bits, slow.current.bits);
                assert_eq!(fast.current.live, slow.current.live);
                assert_eq!(fast.previous, slow.previous);
                assert_eq!(fast.offset, slow.offset);
            }
        }
    }
}
