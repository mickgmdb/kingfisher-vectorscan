// Copyright (c) 2015-2020, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! LimEx message-queue execution. The queue holds a fixed-width model's
//! live position vector. Tops activate the graph's start, and accepting
//! positions are queried separately from the transitions so a Rose caller
//! can request the reports at a single location or stop on the next hit.
//! See src/nfa/limex_{internal.h,runtime_impl.h} and nfagraph/ng_limex.cpp.

use super::{Edge, Limex, Step, Word};
use crate::graph::{new_nfa, Nfa};
use std::collections::{BTreeMap, BTreeSet};
use std::mem::swap;

const START: usize = 0;
const START_DS: usize = 1;
const ACCEPT: usize = 2;
const ACCEPT_EOD: usize = 3;
const FIRST: usize = 4;

type Masks = BTreeMap<u32, [u64; 8]>;

#[derive(Clone, Debug)]
pub struct QueueProgram {
    engine: Limex,
    accepts: Masks,
    eod: Masks,
    zombies: [u64; 8],
    width: usize,
}

fn intersects(bits: &[u64], mask: &[u64; 8]) -> bool {
    bits.iter().zip(mask).any(|(&word, &m)| word & m != 0)
}

fn words(data: &[u8]) -> [u64; 8] {
    let mut bits = [0; 8];
    for (word, chunk) in bits.iter_mut().zip(data.chunks(8)) {
        let mut value = [0; 8];
        value[..chunk.len()].copy_from_slice(chunk);
        *word = u64::from_le_bytes(value);
    }
    bits
}

fn set(bits: &mut [u64], p: usize) {
    bits[p / 64] |= 1 << (p % 64);
}

/// Reverse an NFA for a backward scan anchored at the supplied end offset.
/// The old accept predecessors are the new initial positions.
pub fn reverse_prefix(g: &Nfa) -> Option<Nfa> {
    let mut reversed = new_nfa();
    let mut map = BTreeMap::new();
    for v in g.vertices().filter(|&v| v >= FIRST) {
        let mut state = g.vertex(v)?.clone();
        state.reports.clear();
        map.insert(v, reversed.add_vertex(state));
    }
    let mut edges = BTreeSet::new();
    for e in g.edges() {
        let (u, v) = g.endpoints(e)?;
        let src = match v {
            ACCEPT | ACCEPT_EOD if u != ACCEPT => START,
            FIRST.. => map[&v],
            _ => continue,
        };
        let dest = match u {
            START | START_DS => ACCEPT,
            FIRST.. => map[&u],
            _ => continue,
        };
        edges.insert((src, dest));
    }
    for (u, v) in edges {
        reversed.add_edge(u, v, ())?;
    }
    Some(reversed)
}

impl QueueProgram {
    // In a floating, single-expression graph the first two vertices
    // implement unanchored search. Sheng injects startDs on each byte
    // and stores only the remaining 62 consuming positions.
    pub(super) fn floating(self) -> Option<(Limex, u64)> {
        if self.width != 64 || !self.eod.is_empty() || self.accepts.len() != 1 {
            return None;
        }
        let accepts = self.accepts.get(&0)?[0];
        if accepts & 3 != 0 {
            return None;
        }
        Some((self.engine, accepts))
    }

    /// Compile an explicit position graph into the specified LimEx model.
    /// State widths are in bits. Every edge between consuming vertices is
    /// compiled as a shift, a self-loop, or a direct exception transition.
    pub fn compile(g: &Nfa, width: usize) -> Option<Self> {
        if !matches!(width, 32 | 64 | 128 | 256 | 384 | 512)
            || g.vertex_count() < FIRST
            || g.vertex_count() - 2 > width
        {
            return None;
        }
        let positions: Vec<_> = g
            .vertices()
            .filter(|&v| v != ACCEPT && v != ACCEPT_EOD)
            .collect();
        if !positions.starts_with(&[START, START_DS])
            || g.vertex(ACCEPT).is_none()
            || g.vertex(ACCEPT_EOD).is_none()
        {
            return None;
        }
        let ids: BTreeMap<_, _> = positions
            .iter()
            .copied()
            .enumerate()
            .map(|(p, v)| (v, p))
            .collect();
        let count = width.div_ceil(64);
        let mut engine = Limex {
            words: (0..count)
                .map(|i| Word {
                    reach_base: (i * 256) as u32,
                    ..Word::default()
                })
                .collect(),
            reach_maps: vec![std::array::from_fn(|i| i as u8)],
            reach_table: vec![0; count * 256],
            ends: vec![positions.len()],
            reports: 1,
            edge_sets: vec![0],
            ..Limex::default()
        };
        let mut accepts = Masks::new();
        let mut eod = Masks::new();
        let mut zombies = [0; 8];
        for (p, &v) in positions.iter().enumerate() {
            let state = g.vertex(v)?;
            let w = p / 64;
            let bit = 1 << (p % 64);
            for b in 0..256 {
                if state.reach[b / 64] & (1 << (b % 64)) != 0 {
                    engine.reach_table[w * 256 + b] |= bit;
                }
            }
            let mut terminal = false;
            let mut looped = false;
            for next in g.successors(v) {
                if next == ACCEPT || next == ACCEPT_EOD {
                    terminal |= next == ACCEPT;
                    let reports = if next == ACCEPT {
                        &mut accepts
                    } else {
                        &mut eod
                    };
                    if state.reports.is_empty() {
                        set(reports.entry(0).or_default(), p);
                    }
                    for &id in &state.reports {
                        set(reports.entry(id).or_default(), p);
                    }
                    continue;
                }
                let dest = *ids.get(&next)?;
                let word = &mut engine.words[w];
                if dest == p + 1 {
                    word.shift |= bit;
                } else if dest == p {
                    word.stay |= bit;
                    looped = true;
                } else {
                    word.exception |= bit;
                    engine.edges.push(Edge {
                        dest: dest as u32,
                        guard: 0,
                    });
                }
            }
            engine.exceptions.push(p as u32);
            engine.edge_sets.push(engine.edges.len() as u32);
            if terminal && looped && state.reach == [u64::MAX; 4] {
                set(&mut zombies, p);
            }
        }
        // A zombie must account for all reports on every future input.
        if !eod.is_empty() {
            zombies.fill(0);
        }
        for mask in accepts.values() {
            for (z, &a) in zombies.iter_mut().zip(mask) {
                *z &= a;
            }
        }
        Some(Self {
            engine,
            accepts,
            eod,
            zombies,
            width,
        })
    }

    pub fn scratch_size(&self) -> usize {
        // NFATraits in limex_compile.cpp reserves a full m128 for the
        // 64-state model. Only the low eight bytes hold live positions.
        if self.width == 64 {
            16
        } else {
            self.width / 8
        }
    }
    pub fn stream_size(&self) -> usize {
        self.engine.positions().div_ceil(8)
    }
    pub fn has_zombies(&self) -> bool {
        self.zombies != [0; 8]
    }
    pub fn has_eod(&self) -> bool {
        !self.eod.is_empty()
    }

    pub fn initialize(&self, state: &mut [u8], offset: u64) {
        state.fill(0);
        state[0] = if offset == 0 {
            1 << START
        } else {
            1 << START_DS
        };
    }
    pub fn top(&self, state: &mut [u8]) {
        state[0] |= 1 << START;
    }

    // The stream stores only actual position bytes. On expansion, unused
    // high bytes in a wider model must be restored to zero.
    pub fn compress(&self, full: &[u8], packed: &mut [u8]) {
        packed.copy_from_slice(&full[..self.stream_size()]);
    }
    pub fn expand(&self, packed: &[u8], full: &mut [u8]) {
        full.fill(0);
        full[..self.stream_size()].copy_from_slice(packed);
    }

    pub fn zombie(&self, state: &[u8]) -> bool {
        intersects(&words(state), &self.zombies)
    }

    pub fn current(&self, state: &[u8], eod: bool, mut report: impl FnMut(u32) -> bool) -> bool {
        let live = words(state);
        let masks = if eod { &self.eod } else { &self.accepts };
        masks
            .iter()
            .any(|(&id, m)| intersects(&live, m) && report(id))
    }

    /// Execute until the supplied data ends or a callback requests a pause.
    /// A pause leaves the accepting states available to current() and the
    /// next execution begins with the following byte.
    pub fn run(
        &self,
        state: &mut [u8],
        input: impl IntoIterator<Item = u8>,
        mut report: impl FnMut(u32, usize) -> bool,
    ) -> (usize, bool) {
        let mut work = self.engine.start();
        let live = words(state);
        for (w, &bits) in live[..self.engine.words.len()].iter().enumerate() {
            work.current.insert(w, bits);
        }
        let mut used = 0;
        let mut stopped = false;
        for byte in input {
            self.engine.advance(
                &work.current,
                Step {
                    next: &mut work.next,
                    reports: &mut work.reports,
                    byte: Some(byte),
                    mask: 0,
                    offset: used as u64,
                    final_lf_only: false,
                    selection: None,
                },
            );
            swap(&mut work.current, &mut work.next);
            used += 1;
            if self
                .accepts
                .iter()
                .any(|(&id, m)| intersects(&work.current.bits, m) && report(id, used))
            {
                stopped = true;
                break;
            }
        }
        for (chunk, word) in state.chunks_mut(8).zip(work.current.bits) {
            chunk.copy_from_slice(&word.to_le_bytes()[..chunk.len()]);
        }
        (used, stopped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scratch_padding_is_not_serialized() {
        let graph = new_nfa();
        for (width, bytes) in [
            (32, 4),
            (64, 16),
            (128, 16),
            (256, 32),
            (384, 48),
            (512, 64),
        ] {
            let model = QueueProgram::compile(&graph, width).unwrap();
            assert_eq!(model.scratch_size(), bytes);
            let mut live = vec![0xff; bytes];
            model.initialize(&mut live, 0);
            let mut packed = vec![0; model.stream_size()];
            model.compress(&live, &mut packed);
            assert_eq!(packed, [1]);
            let mut restored = vec![0xff; bytes];
            model.expand(&packed, &mut restored);
            assert_eq!(live, restored);
        }
    }
}
