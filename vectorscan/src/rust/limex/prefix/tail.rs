// Copyright (c) 2015-2020, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! A small anchored McClellan DFA for the interval between two triggers.
//! At a competing trigger or stream boundary, restore the live LimEx
//! subset. All paths in this subset have the same start and report ID.

use super::{assertions, Limex, Role, State, ACCEPT, FINAL_LF, SOM};
use std::{collections::HashMap, mem::size_of_val};

const NO_REPORT: u32 = u32::MAX;
const MAX_STATES: usize = 64;
const MAX_TABLES: usize = 64;

#[derive(Clone, Debug)]
pub(super) struct Tail {
    alphabet: [u8; 256],
    states: Box<[Node]>,
    transitions: Box<[u8]>,
}

#[derive(Clone, Copy, Debug)]
struct Node {
    live: u64,
    guard: u32,
    start: u16,
}

#[derive(Hash, PartialEq, Eq)]
struct Graph {
    masks: [u64; 256],
    rows: Vec<(u64, u32)>,
}

impl Graph {
    fn build(engine: &Limex, last: u32) -> Option<(Self, u16)> {
        let first = (last & !SOM) as usize;
        let id = engine.ends.partition_point(|&end| end <= first);
        let end = engine.ends[id];
        let width = end - first;
        if !(2..=64).contains(&width) {
            return None;
        }
        let mut rows = Vec::with_capacity(width);
        // Normalize edges relative to the last trigger position. Omitting
        // the absolute report index lets equivalent suffixes share a DFA.
        for p in first..end {
            let w = &engine.words[p / 64];
            let bit = 1 << (p % 64);
            let mut next = 0;
            if w.shift & bit != 0 {
                next |= 1u64.checked_shl((p + 1 - first) as u32)?;
            }
            if w.stay & bit != 0 {
                next |= 1u64 << (p - first);
            }
            let mut guard = NO_REPORT;
            for edge in engine.outgoing(p) {
                if (edge.dest ^ last) & SOM != 0 || edge.guard & FINAL_LF != 0 {
                    return None;
                }
                let dest = (edge.dest & !(SOM | ACCEPT)) as usize;
                if edge.dest & ACCEPT != 0 {
                    if id != dest || guard != NO_REPORT && guard != edge.guard {
                        return None;
                    }
                    guard = edge.guard;
                } else {
                    if edge.guard != 0 || !(first..end).contains(&dest) {
                        return None;
                    }
                    next |= 1 << (dest - first);
                }
            }
            rows.push((next, guard));
        }
        // A trigger can jump over other literal alternatives in the same
        // expression. Those positions can contain a different spelling
        // for each rule, but cannot affect this trigger's anchored DFA.
        let mut reachable = 0;
        let mut pending = rows[0].0;
        while pending != 0 {
            let pos = pending.trailing_zeros() as usize;
            reachable |= pending;
            pending &= pending - 1;
            pending |= rows.get(pos)?.0 & !reachable;
        }
        for (pos, row) in rows.iter_mut().enumerate().skip(1) {
            if reachable & (1 << pos) == 0 {
                *row = (0, NO_REPORT);
            }
        }
        let mut masks = [0u64; 256];
        for (b, mask) in masks.iter_mut().enumerate() {
            let shift = first % 64;
            *mask = engine.reach(first / 64, b as u8) >> shift;
            if shift + width > 64 {
                *mask |= engine.reach(first / 64 + 1, b as u8) << (64 - shift);
            }
            // A byte can reach only a destination of the local graph.
            // In particular, ignore incidental bits from adjacent rules.
            *mask &= reachable;
        }
        Some((Self { masks, rows }, id as u16))
    }

    fn determinize(&self) -> Option<Tail> {
        let mut alphabet = [0u8; 256];
        let mut classes = Vec::new();
        for (c, &mask) in alphabet.iter_mut().zip(&self.masks) {
            let id = if let Some(i) = classes.iter().position(|&m| m == mask) {
                i
            } else {
                if classes.len() >= 32 {
                    return None;
                }
                classes.push(mask);
                classes.len() - 1
            };
            *c = id as u8;
        }
        // Zero is the dead state. State one is the initial trigger.
        let mut subsets = vec![0u64, 1];
        let mut states = Vec::new();
        let mut transitions = Vec::new();
        while states.len() < subsets.len() {
            let live = subsets[states.len()];
            let mut bits = live;
            let mut next = 0;
            let mut guard = NO_REPORT;
            while bits != 0 {
                let (dest, accept) = self.rows[bits.trailing_zeros() as usize];
                if accept != NO_REPORT {
                    if guard != NO_REPORT && guard != accept {
                        return None;
                    }
                    guard = accept;
                }
                next |= dest;
                bits &= bits - 1;
            }
            states.push(Node {
                live,
                guard,
                start: u16::try_from(transitions.len()).ok()?,
            });
            for &mask in &classes {
                let dest = next & mask;
                let id = if let Some(i) = subsets.iter().position(|&s| s == dest) {
                    i
                } else {
                    if subsets.len() >= MAX_STATES {
                        return None;
                    }
                    subsets.push(dest);
                    subsets.len() - 1
                };
                transitions.push(id as u8);
            }
        }
        Some(Tail {
            alphabet,
            states: states.into_boxed_slice(),
            transitions: transitions.into_boxed_slice(),
        })
    }
}

pub(super) fn compile(engine: &Limex, roles: &mut [Role]) -> Box<[Tail]> {
    let mut graph_ids = HashMap::new();
    let mut tails = Vec::new();
    for role in roles {
        let Some((graph, id)) = Graph::build(engine, role.last) else {
            continue;
        };
        role.report = id;
        if let Some(&id) = graph_ids.get(&graph) {
            role.tail = id;
        } else if graph_ids.len() < MAX_TABLES {
            if let Some(tail) = graph.determinize() {
                role.tail = tails.len() as u8;
                tails.push(tail);
            }
            graph_ids.insert(graph, role.tail);
        }
    }
    tails.into_boxed_slice()
}

impl Tail {
    pub(super) fn heap_bytes(&self) -> usize {
        size_of_val(self) + size_of_val(&*self.states) + self.transitions.len()
    }

    #[inline]
    pub(super) fn rejects(&self, byte: u8) -> bool {
        let entry = &self.states[1];
        entry.guard == NO_REPORT
            && self.transitions[entry.start as usize + self.alphabet[byte as usize] as usize] == 0
    }

    #[inline]
    pub(super) fn run(
        &self,
        role: &Role,
        state: &mut State,
        data: &[u8],
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        let base = state.offset;
        let from = if role.last & SOM != 0 {
            base - u64::from(role.width)
        } else {
            0
        };
        let mut q = 1;
        for (i, &byte) in data.iter().enumerate() {
            let node = &self.states[q];
            if node.guard != NO_REPORT {
                let prev = if i == 0 {
                    state.previous
                } else {
                    Some(data[i - 1])
                };
                if node.guard == 0
                    || node.guard & !assertions(prev, Some(byte), false, false, None) == 0
                {
                    let offset = base + i as u64;
                    let id = role.report as usize;
                    if state.reports.claim(id, offset) && report(id, from, offset) {
                        return true;
                    }
                }
            }
            q = self.transitions[node.start as usize + self.alphabet[byte as usize] as usize]
                as usize;
            if q == 0 {
                break;
            }
        }
        state.offset += data.len() as u64;
        if let Some(&b) = data.last() {
            state.previous = Some(b);
        }
        let mut live = self.states[q].live;
        while live != 0 {
            let pos = (role.last & !SOM) as usize + live.trailing_zeros() as usize;
            if role.last & SOM != 0 {
                state.current.origins.write(pos, from, false);
            }
            state.current.insert(pos / 64, 1 << (pos % 64));
            live &= live - 1;
        }
        false
    }
}

// Each trigger ends in a byte that kills every live suffix. No state
// can survive a competing top, so the block matcher can run its private
// DFA to completion and throw away the original position graph.
#[derive(Clone, Debug)]
pub(in crate::rust) struct BlockTail(Tail);
impl BlockTail {
    pub(in crate::rust) fn build(suffix: &[regex_syntax::hir::Hir], escape: u8) -> Option<Self> {
        use regex_syntax::hir::Hir;
        if suffix.is_empty()
            || suffix
                .iter()
                .any(|part| !part.properties().look_set().is_empty())
        {
            return None;
        }
        let hir = Hir::concat(
            std::iter::once(Hir::literal([escape]))
                .chain(suffix.iter().cloned())
                .collect(),
        );
        let nfa = Limex::position_graph(&[(&hir, false)], &[]).ok()?;
        let (graph, _) = Graph::build(&nfa, 0)?;
        if graph.masks[escape as usize] != 0 {
            return None;
        }
        graph.determinize().map(Self)
    }
    pub(in crate::rust) fn heap_bytes(&self) -> usize {
        self.0.heap_bytes() - size_of_val(self)
    }
    pub(in crate::rust) fn run(&self, data: &[u8], mut report: impl FnMut(usize) -> bool) -> bool {
        let t = &self.0;
        let mut q = 1;
        if t.states[q].guard == 0 && report(0) {
            return true;
        }
        for (i, &b) in data.iter().enumerate() {
            q = t.transitions[t.states[q].start as usize + t.alphabet[b as usize] as usize]
                as usize;
            if q == 0 {
                break;
            }
            if t.states[q].guard == 0 && report(i + 1) {
                return true;
            }
        }
        false
    }
}
