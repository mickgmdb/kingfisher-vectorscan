// Copyright (c) 2015-2021, Intel Corporation
// Copyright (c) 2021, Arm Limited
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Multiple-puff vector, ported from nfa/mpvcompile.cpp and nfa/mpv.c.
//! Each cluster ("kilopuff") shares a byte class and restart policy. A
//! min-heap schedules changes to the set of reports. Between changes the
//! same report list applies at every end offset. Only the run lengths
//! survive a stream checkpoint.

use super::{
    checkpoint::Reader,
    containers::pqueue,
    repeat::{Escape, Pure},
    shufti::Shufti,
};
use regex_syntax::hir::Hir;
use std::{
    cmp::Reverse,
    collections::BTreeMap,
    mem::{size_of, size_of_val},
};

#[derive(Debug, Clone)]
pub(super) struct Mpv {
    clusters: Box<[Cluster]>,
    // Zero for ordinary reports. SOM reports retain the maximum length
    // whose start may still be returned at a given end.
    widths: Box<[u64]>,
}

#[derive(Debug, Clone)]
struct Cluster {
    restart: bool,
    escape: Escape,
    enter: Shufti,
    thresholds: Box<[Threshold]>,
    cap: u64,
}

#[derive(Debug, Clone, Copy)]
struct Threshold {
    count: u64,
    id: usize,
    enable: bool,
}

#[derive(Debug, Clone, Default)]
struct Counter {
    length: u64,
    packed_bytes: usize,
    // Scratch for the current run. limit is the end immediately before
    // the first escape. next points to the next change of reporting state.
    origin: u64,
    limit: usize,
    next: usize,
}

#[derive(Debug, Clone, Copy)]
struct Reporter {
    id: usize,
    origin: u64,
    width: u64,
}

type Event = Reverse<(usize, usize)>;

#[derive(Debug, Clone)]
pub(super) struct State {
    counters: Box<[Counter]>,
    heap: Vec<Event>,
    active: Vec<Reporter>,
    slots: Box<[usize]>,
}

impl Mpv {
    pub(super) fn compile(patterns: &[(&Hir, bool)]) -> Option<Box<Self>> {
        if patterns.len() < 2 {
            return None;
        }
        // populateClusters: group untriggered puffs by auto_restart
        // and CharReach. Anchored clusters die on their first escape.
        let mut groups = BTreeMap::new();
        let mut widths = Vec::with_capacity(patterns.len());
        for (id, &(hir, som)) in patterns.iter().enumerate() {
            let pure = Pure::from_hir(hir)?;
            if pure.min == 0 {
                return None;
            }
            let max = pure.max.map_or(u64::MAX, u64::from);
            widths.push(if som { max } else { 0 });
            let changes = groups
                .entry((!pure.anchored, pure.class))
                .or_insert_with(Vec::new);
            changes.push(Threshold {
                count: pure.min.into(),
                id,
                enable: true,
            });
            // A floating report remains live past its maximum, as later
            // starts take over. An anchored interval expires permanently.
            if pure.anchored && pure.max.is_some() {
                changes.push(Threshold {
                    count: max + 1,
                    id,
                    enable: false,
                });
            }
        }
        let clusters = groups
            .into_iter()
            .map(|((restart, class), mut thresholds)| {
                thresholds.sort_unstable_by_key(|t| (t.count, t.id));
                let cap = if restart {
                    thresholds
                        .iter()
                        .map(|t| t.count.max(widths[t.id]))
                        .max()
                        .unwrap()
                } else {
                    // An anchored run is alive precisely while length == offset.
                    u64::MAX
                };
                Cluster {
                    restart,
                    escape: Escape::new(&class),
                    enter: Shufti::new(&class),
                    thresholds: thresholds.into_boxed_slice(),
                    cap,
                }
            })
            .collect();
        Some(Box::new(Self {
            clusters,
            widths: widths.into_boxed_slice(),
        }))
    }

    pub(super) fn heap_bytes(&self) -> usize {
        size_of_val(self)
            + size_of_val(&*self.clusters)
            + size_of_val(&*self.widths)
            + self
                .clusters
                .iter()
                .map(|c| size_of_val(&*c.thresholds))
                .sum::<usize>()
    }

    pub(super) fn start(&self) -> Box<State> {
        Box::new(State {
            counters: self
                .clusters
                .iter()
                .map(|c| Counter {
                    packed_bytes: (64 - c.cap.leading_zeros() as usize).div_ceil(8),
                    ..Counter::default()
                })
                .collect(),
            heap: Vec::with_capacity(self.clusters.len()),
            active: Vec::new(),
            slots: vec![usize::MAX; self.widths.len()].into_boxed_slice(),
        })
    }

    pub(super) fn unpack(
        &self,
        state: &mut State,
        reader: &mut Reader<'_>,
        offset: u64,
    ) -> Option<()> {
        for (counter, cluster) in state.counters.iter_mut().zip(self.clusters.iter()) {
            let n = counter.packed_bytes;
            let mut bytes = [0; 8];
            bytes[..n].copy_from_slice(reader.0.get(..n)?);
            reader.0 = &reader.0[n..];
            let length = u64::from_le_bytes(bytes);
            if length > offset
                || length > cluster.cap
                || (!cluster.restart && length != 0 && length != offset)
            {
                return None;
            }
            counter.length = length;
        }
        Some(())
    }

    pub(super) fn scan(
        &self,
        state: &mut State,
        offset: u64,
        data: &[u8],
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        if data.is_empty() {
            return false;
        }
        state.clear_events();
        // fillLimits: only enqueue clusters that can reach a threshold
        // in this write. A short trailing run still updates its counter.
        for (k, cluster) in self.clusters.iter().enumerate() {
            if let Some(end) = cluster.schedule(&mut state.counters[k], offset, data, 0) {
                state.heap.push(Reverse((end, k)));
                pqueue::insert(&mut state.heap);
            }
        }
        while let Some(&Reverse((start, _))) = state.heap.first() {
            // handle_events: a cluster has at most one queued change.
            while let Some(&Reverse((end, k))) = state.heap.first() {
                if end != start {
                    break;
                }
                if let Some(next) = self.change(state, k, offset, data, end) {
                    debug_assert!(next > end && next <= data.len());
                    pqueue::replace_top(&mut state.heap, Reverse((next, k)));
                } else {
                    pqueue::pop(&mut state.heap);
                    state.heap.pop();
                }
            }
            if state.active.is_empty() {
                continue;
            }
            // processReportsForRange: merge overlapping runs in end order,
            // without buffering an unbounded list of individual matches.
            let stop = state
                .heap
                .first()
                .map_or(data.len(), |Reverse((at, _))| at - 1);
            for i in start..=stop {
                let to = offset + i as u64;
                for r in &state.active {
                    let from = if r.width == 0 {
                        0
                    } else {
                        r.origin.max(to.saturating_sub(r.width))
                    };
                    if report(r.id, from, to) {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn change(
        &self,
        state: &mut State,
        k: usize,
        offset: u64,
        data: &[u8],
        end: usize,
    ) -> Option<usize> {
        let cluster = &self.clusters[k];
        let counter = &state.counters[k];
        if end > counter.limit {
            // killKilo/restartKilo: no start from a previous run survives.
            for t in &cluster.thresholds[..counter.next] {
                if t.enable {
                    state.remove(t.id);
                }
            }
            return if cluster.restart {
                cluster.schedule(&mut state.counters[k], offset, data, end)
            } else {
                None
            };
        }
        let origin = counter.origin;
        let limit = counter.limit;
        let length = offset + end as u64 - origin;
        let mut i = counter.next;
        while let Some(t) = cluster.thresholds.get(i) {
            if t.count > length {
                break;
            }
            if t.enable {
                state.slots[t.id] = state.active.len();
                state.active.push(Reporter {
                    id: t.id,
                    origin,
                    width: self.widths[t.id],
                });
            } else {
                state.remove(t.id);
            }
            i += 1;
        }
        state.counters[k].next = i;
        if let Some(t) = cluster.thresholds.get(i) {
            let delta = t.count - length;
            if delta <= (limit - end) as u64 {
                return Some(end + delta as usize);
            }
        }
        (limit < data.len()).then_some(limit + 1)
    }
}

impl Cluster {
    fn schedule(
        &self,
        counter: &mut Counter,
        offset: u64,
        data: &[u8],
        mut pos: usize,
    ) -> Option<usize> {
        let mut prior = std::mem::take(&mut counter.length);
        if !self.restart && prior != offset {
            return None;
        }
        let min = self.thresholds[0].count;
        loop {
            if self.restart && prior == 0 {
                // find_last_bad skips short runs. Save a partial last run
                // when the earliest full one would cross the write boundary.
                let tail = &data[pos..];
                let Some(first) = self.enter.first_run(tail, min as usize) else {
                    counter.length = tail
                        .iter()
                        .rev()
                        .take_while(|&&b| self.enter.contains(b))
                        .count() as u64;
                    return None;
                };
                pos += first;
            }
            let limit = self
                .escape
                .find(&data[pos..])
                .map_or(data.len(), |i| pos + i);
            let length = prior + (limit - pos) as u64;
            if limit == data.len() {
                counter.length = length.min(self.cap);
            }
            if limit > pos && length >= min {
                counter.origin = offset + pos as u64 - prior;
                counter.limit = limit;
                counter.next = 0;
                return Some(pos + min.saturating_sub(prior).max(1) as usize);
            }
            if !self.restart || limit == data.len() {
                return None;
            }
            pos = limit + 1;
            prior = 0;
        }
    }
}

impl State {
    fn remove(&mut self, id: usize) {
        let slot = std::mem::replace(&mut self.slots[id], usize::MAX);
        if slot != usize::MAX {
            self.active.swap_remove(slot);
            if let Some(r) = self.active.get(slot) {
                self.slots[r.id] = slot;
            }
        }
    }

    fn clear_events(&mut self) {
        self.heap.clear();
        for r in self.active.drain(..) {
            self.slots[r.id] = usize::MAX;
        }
    }

    pub(super) fn reset(&mut self) {
        self.clear_events();
        for counter in self.counters.iter_mut() {
            counter.length = 0;
        }
    }

    pub(super) fn heap_bytes(&self) -> usize {
        size_of_val(self)
            + size_of_val(&*self.slots)
            + size_of_val(&*self.counters)
            + self.heap.capacity() * size_of::<Event>()
            + self.active.capacity() * size_of::<Reporter>()
    }

    pub(super) fn pack(&self, out: &mut Vec<u8>) {
        for c in self.counters.iter() {
            out.extend_from_slice(&c.length.to_le_bytes()[..c.packed_bytes]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rust::{database, limex::Limex};
    use crate::{CompiledDatabase, Flag, Pattern, Scan, ScanMode};

    fn hir(expr: &str) -> Hir {
        regex_syntax::ParserBuilder::new()
            .utf8(false)
            .unicode(false)
            .build()
            .parse(expr)
            .unwrap()
    }

    fn hits(engine: &Limex, data: &[u8], chunk: usize) -> Vec<(u64, usize, u64)> {
        let mut state = engine.start();
        let mut result = vec![];
        let mut record = |id, from, to| {
            result.push((to, id, from));
            false
        };
        for bytes in data.chunks(chunk) {
            assert!(!engine.scan(&mut state, bytes, false, &mut record));
            assert!(!engine.scan(&mut state, &[], false, &mut record));
        }
        assert!(!engine.scan(&mut state, &[], true, &mut record));
        assert!(result.windows(2).all(|w| w[0].0 <= w[1].0));
        result.sort_unstable();
        result
    }

    #[test]
    fn clustered_runs_match_independent_position_graph() {
        let mut expressions = Vec::new();
        for class in ["a", "[ab]", "[^c]", "[a-z]", r"[\x80-\xff]", "(?s:.)"] {
            for suffix in ["+", "{2,7}", "{3,}", "{5}", "{17,19}"] {
                expressions.push(hir(&format!("{class}{suffix}")));
                expressions.push(hir(&format!(r"\A{class}{suffix}")));
            }
        }
        expressions.extend([hir("aaa"), hir("a+a{3,7}"), hir("(?i:aa+a?)")]);
        let patterns: Vec<_> = expressions
            .iter()
            .enumerate()
            .map(|(i, h)| (h, i % 5 != 0))
            .collect();
        let mpv = Mpv::compile(&patterns).unwrap();
        assert!(mpv.clusters.len() < patterns.len() / 3);
        let engine = Limex::compile(&patterns).unwrap();
        assert!(!engine.can_select());
        // Explicit zero distances suppress specialization and keep the
        // independently compiled position automaton as an oracle.
        let reference = Limex::compile_ext(&patterns, &vec![(0, 0); patterns.len()]).unwrap();
        let mut data = b"aaaaaaaaaaaaaaaaaaaaaabbbacc".to_vec();
        let mut rand = 1337u64;
        for _ in 0..160 {
            rand = rand.wrapping_mul(6364136223846793005).wrapping_add(1);
            let byte = b"abca\0\xff\n\x80"[(rand >> 32) as usize % 8];
            data.extend(std::iter::repeat_n(byte, 1 + (rand % 20) as usize));
        }
        let expected = hits(&reference, &data, data.len());
        for size in [1, 2, 4, 7, 16, 63, 257, data.len()] {
            assert_eq!(hits(&engine, &data, size), expected, "chunk size {size}");
        }
        let mut state = engine.start();
        for stop in [1, 17, 430] {
            let mut n = 0;
            state.reset();
            assert!(engine.scan(&mut state, &data, true, |_, _, _| {
                n += 1;
                n == stop
            }));
            assert_eq!(n, stop);
        }
    }

    #[test]
    fn checkpoint_preserves_runs_and_rejects_invalid_lengths() {
        let db = CompiledDatabase::compile(
            [r"\A[a-z]{4,5}", "[a-z]{2,4}", "a{3,}", "[0-9]{2,3}"]
                .iter()
                .enumerate()
                .map(|(i, expr)| {
                    Pattern::new(expr.as_bytes().to_vec(), Flag::SOM_LEFTMOST, Some(i as u32))
                })
                .collect(),
            vec![],
            ScanMode::STREAM | ScanMode::SOM_LARGE,
            false,
        )
        .unwrap();
        assert_eq!(db.positions(), 0);
        let mut scanner = db.scanner();
        let mut actual = Vec::new();
        let mut record = |id, from, to, _| {
            actual.push((to, id, from));
            Scan::Continue
        };
        for b in b"aaaaaa12345aaa" {
            scanner.scan(std::slice::from_ref(b), &mut record);
            let packed = scanner.compress().unwrap();
            scanner = db.expand(&packed).unwrap();
            // Deliberately pass the outer checksum check. The last field
            // is the last cluster's packed counter, above the stream offset.
            let mut corrupt = packed.clone();
            let (body, sum) = corrupt.split_at_mut(packed.len() - 4);
            *body.last_mut().unwrap() = 0xff;
            sum.copy_from_slice(&database::crc32c(body).to_le_bytes());
            assert!(db.expand(&corrupt).is_err());
        }
        scanner.finish(record);
        actual.sort_unstable();
        let mut expected = vec![(4, 0, 0), (5, 0, 0), (14, 2, 11), (13, 1, 11), (14, 1, 11)];
        expected.extend((2u64..=6).map(|to| (to, 1, to.saturating_sub(4))));
        expected.extend((3..=6).map(|to| (to, 2, 0)));
        expected.extend((8..=11).map(|to| (to, 3, 6.max(to - 3))));
        expected.sort_unstable();
        assert_eq!(actual, expected);
    }

    #[test]
    fn long_repeats_share_one_counter_and_no_position_expansion() {
        let expressions: Vec<_> = (0..128)
            .map(|i| hir(&format!("[a-z]{{{}}}", 32000 + i)))
            .collect();
        let patterns: Vec<_> = expressions.iter().map(|h| (h, true)).collect();
        let mpv = Mpv::compile(&patterns).unwrap();
        assert_eq!(mpv.clusters.len(), 1);
        let mut state = mpv.start();
        let mut packed = Vec::new();
        assert!(!mpv.scan(&mut state, 0, &vec![b'z'; 31_999], &mut |_, _, _| panic!()));
        state.pack(&mut packed);
        assert_eq!(packed.len(), 2);
        let mut resumed = mpv.start();
        mpv.unpack(&mut resumed, &mut Reader(&packed), 31_999)
            .unwrap();
        let mut events = vec![];
        assert!(
            !mpv.scan(&mut resumed, 31_999, b"abc!", &mut |i, from, to| {
                events.push((i, from, to));
                false
            })
        );
        assert_eq!(
            events,
            [
                (0, 0, 32000),
                (0, 1, 32001),
                (1, 0, 32001),
                (0, 2, 32002),
                (1, 1, 32002),
                (2, 0, 32002)
            ]
        );
    }

    #[test]
    fn unsupported_graphs_keep_full_nfa_semantics() {
        for expr in ["a*", "(ab){2}", "a+$", "(?m:^a+)", "a[ab]+", "a|bcd"] {
            assert!(
                Mpv::compile(&[(&hir(expr), false), (&hir("b+"), false)]).is_none(),
                "{expr}"
            );
        }
    }
}
