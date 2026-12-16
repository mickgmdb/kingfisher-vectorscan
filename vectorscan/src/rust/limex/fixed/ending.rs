// Copyright (c) 2015-2021 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! A floating A{p} B{q} $ chain. Each completed prefix posts a top
//! to an exact bounded repeat. Consecutive tops may overlap, so the
//! queue needs one bit per age. An escape invalidates all ages.

use super::super::{assertions, FINAL_LF};
use super::{insert_word, Active, Chain, Limex, Run, RunState, State};
use crate::rust::repeat::Escape;
use regex_syntax::hir::{Hir, HirKind};

#[derive(Clone, Debug)]
pub(in crate::rust::limex) struct Ending {
    pub(super) classes: Box<[u8; 256]>,
    enter: Escape,
    width: u16,
    prefix: u8,
}

#[derive(Clone, Copy, Debug)]
pub(in crate::rust::limex) struct Queue {
    // The ring occupies the graph positions prefix..width. The oldest
    // age is the next slot to overwrite. Only the newest valid ages
    // may contribute after an escape, even when stale bits remain.
    width: u16,
    oldest: u16,
    valid: u16,
    // Consecutive B bytes without a new top. Once the last top has
    // expired, future writes may skip directly to another prefix.
    silent: u16,
    prefix: u8,
    age: u8,
}

const A: u8 = 1;
const B: u8 = 2;

impl Limex {
    #[inline]
    pub(in crate::rust) fn feed_final_repeat(&self, state: &mut State, data: &[u8]) -> bool {
        let Some(Run::Ending(end)) = self.run_class.as_deref() else {
            return false;
        };
        end.scan(state, data, false, &mut |_, _, _| unreachable!());
        true
    }

    pub(in crate::rust) fn accelerate_final_repeat(&mut self, hir: &Hir) {
        if self.looks == FINAL_LF && crate::rust::report::final_pair(hir) {
            if let Some(end) = Ending::from_graph(self, hir) {
                *self = Self {
                    run_class: Some(Box::new(Run::Ending(end))),
                    reports: 1,
                    ends: std::mem::take(&mut self.ends),
                    ..Self::default()
                };
            }
        }
    }
}

impl Ending {
    fn from_graph(graph: &Limex, hir: &Hir) -> Option<Self> {
        let width = Chain::verified_width(graph, FINAL_LF, 4156)?;
        let HirKind::Concat(parts) = hir.kind() else {
            return None;
        };
        let prefix = parts.len().checked_sub(4)?;
        if !(1..=58).contains(&prefix) || !(67..=4098).contains(&width.checked_sub(prefix)?) {
            return None;
        }
        // Every position of A must have the same class, and similarly
        // for B. This also checks the two unrolled positions at the end.
        let mask = (1u64 << prefix) - 1;
        let mut classes = Box::new([0u8; 256]);
        for byte in 0..=u8::MAX {
            let reach = graph.reach(0, byte);
            let a = reach & 1 != 0;
            let b = reach & (1 << prefix) != 0;
            for (i, word) in graph.words.iter().enumerate() {
                let all = word.shift | word.exception;
                let left = if i == 0 { mask } else { 0 };
                let expected = (if a { left } else { 0 }) | (if b { all ^ left } else { 0 });
                if graph.reach(i, byte) != expected {
                    return None;
                }
            }
            classes[usize::from(byte)] = (u8::from(a) * A) | (u8::from(b) * B);
        }
        let enter = Escape::new(&classes.map(|v| v & A == 0));
        (classes[10] & B != 0).then_some(Self {
            classes,
            enter,
            width: width as u16,
            prefix: prefix as u8,
        })
    }

    pub(in crate::rust::limex) fn scan(
        &self,
        state: &mut State,
        data: &[u8],
        eod: bool,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        if data.is_empty() && !eod {
            return false;
        }
        let mut q = match state.run {
            RunState::Ending(q) => q,
            RunState::Plain => {
                // A fresh scanner and a restored checkpoint both start
                // in canonical graph order, with the oldest B age last.
                let valid = if state.current.live.is_empty() {
                    0
                } else {
                    self.width - u16::from(self.prefix)
                };
                state.current.live.clear();
                Queue {
                    width: self.width,
                    oldest: self.width - 1,
                    valid,
                    // A checkpoint may have an older first active age.
                    // Counting from zero is conservative after restore.
                    silent: 0,
                    prefix: self.prefix,
                    age: (state.current.bits[0].trailing_ones() as u8).min(self.prefix),
                }
            }
            _ => unreachable!(),
        };
        let bits = &mut state.current.bits;
        let previous = if let Some(&last) = data.last() {
            state.final_lf = None;
            let ordinary = if last == b'\n' {
                &data[..data.len() - 1]
            } else {
                data
            };
            // A complete width flushes every prior top and prefix.
            let start = ordinary.len().saturating_sub(usize::from(self.width));
            let mut run = &ordinary[start..];
            if start != 0 {
                q.valid = 0;
                q.age = 0;
            }
            if q.valid == 0 && q.age == 0 {
                let first = if run.len() >= 16 {
                    self.enter.find(run)
                } else {
                    run.iter()
                        .position(|&b| self.classes[usize::from(b)] & A != 0)
                };
                run = &run[first.unwrap_or(run.len())..];
            }
            for &b in run {
                q.push(bits, self.classes[usize::from(b)]);
            }
            let pending = last == b'\n' && q.accepts(bits);
            if last == b'\n' {
                if !eod {
                    let before = ordinary.last().copied().or(state.previous);
                    state.final_lf =
                        Some(assertions(before, Some(last), false, false, None) | FINAL_LF);
                    state.next.clear();
                    q.restore(bits, &mut state.next);
                }
                q.push(bits, self.classes[10]);
            }
            state.offset += data.len() as u64;
            state.previous = Some(last);
            pending
        } else {
            state.final_lf.take().is_some() && bit(&state.next.bits, self.width - 1)
        };
        state.run = RunState::Ending(q);
        // A caller can flush again or restore a checkpoint taken after
        // the flush. Preserve the graph's per-end claims in both cases.
        eod && (q.accepts(bits)
            && state.reports.claim(0, state.offset)
            && report(0, 0, state.offset)
            || previous
                && state.reports.claim(0, state.offset - 1)
                && report(0, 0, state.offset - 1))
    }
}

#[inline]
fn bit(bits: &[u64], pos: u16) -> bool {
    bits[usize::from(pos / 64)] & (1 << (pos % 64)) != 0
}

impl Queue {
    #[inline]
    fn accepts(self, bits: &[u64]) -> bool {
        self.valid == self.width - u16::from(self.prefix) && bit(bits, self.oldest)
    }

    #[inline]
    fn push(&mut self, bits: &mut [u64], class: u8) {
        if class & B == 0 {
            self.valid = 0;
        } else if self.valid != 0 || self.age == self.prefix {
            let mask = 1u64 << (self.oldest % 64);
            let word = &mut bits[usize::from(self.oldest / 64)];
            *word = (*word & !mask) | if self.age == self.prefix { mask } else { 0 };
            let p = u16::from(self.prefix);
            self.oldest = if self.oldest == p {
                self.width - 1
            } else {
                self.oldest - 1
            };
            let span = self.width - p;
            self.silent = if self.age == self.prefix {
                0
            } else {
                self.silent + 1
            };
            self.valid = if self.silent == span {
                0
            } else {
                (self.valid + 1).min(span)
            };
        }
        self.age = if class & A == 0 {
            0
        } else {
            (self.age + 1).min(self.prefix)
        };
    }

    // VSS5 and the internal stream codec both use ordinary LimEx
    // positions. Restore a contiguous prefix and at most two spans of
    // the ring in ascending order. Discard all invalidated ages.
    pub(super) fn restore(self, bits: &[u64], dst: &mut Active) {
        insert_word(dst, 0, (1u64 << self.age) - 1);
        let mut src = usize::from(self.oldest) + 1;
        let mut pos = usize::from(self.prefix);
        let end = pos + usize::from(self.valid);
        while pos < end {
            if src == usize::from(self.width) {
                src = usize::from(self.prefix);
            }
            let take = (end - pos)
                .min(usize::from(self.width) - src)
                .min(64 - src % 64)
                .min(64 - pos % 64);
            let mask = u64::MAX >> (64 - take);
            let value = (bits[src / 64] >> (src % 64)) & mask;
            insert_word(dst, pos / 64, value << (pos % 64));
            src += take;
            pos += take;
        }
    }
}

#[test]
fn a_quiet_repeat_expires_only_after_the_last_possible_end() {
    for span in [67, 254, 256, 4098] {
        let mut bits = vec![0; usize::from(58u16 + span).div_ceil(64)];
        let mut q = Queue {
            width: 58 + span,
            oldest: 58 + span - 1,
            valid: 0,
            silent: 0,
            prefix: 58,
            age: 58,
        };
        for _ in 0..2 {
            q.push(&mut bits, A | B);
            q.push(&mut bits, B);
            for _ in 2..span {
                assert!(!q.accepts(&bits));
                q.push(&mut bits, B);
            }
            assert!(q.accepts(&bits));
            q.push(&mut bits, B);
            assert!(q.accepts(&bits));
            q.push(&mut bits, B);
            assert_eq!(q.valid, 0);
            for _ in 0..58 {
                q.push(&mut bits, A);
            }
        }
    }
}
