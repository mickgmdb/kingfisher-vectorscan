// Copyright (c) 2015-2021, Intel Corporation
// Copyright (c) 2021, Arm Limited
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Castle, the multi-tenant bounded repeat engine from nfa/castle.c and
//! castlecompile.cpp. A bank of literal tops feeds repeats with identical
//! character reachability. A single accelerated scan for an escape byte
//! kills all of them. Match loops merge the next ends of the live repeats.

use super::{
    checkpoint::Reader,
    hwlm::Matcher,
    repeat::{Control, Escape, Layout, Model, Pure},
    rose::floating,
};
use regex_syntax::hir::{Hir, HirKind};
use std::{
    collections::BTreeMap,
    mem::{size_of, size_of_val},
    sync::Arc,
};

#[derive(Clone, Debug)]
pub(super) struct Castle {
    escape: Escape,
    matcher: Matcher,
    groups: Box<[Box<[usize]>]>,
    subs: Box<[Sub]>,
    fold: bool,
    exclusive: bool,
    history: usize,
}

#[derive(Clone, Debug)]
struct Sub {
    width: u64,
    min: u64,
    max: u64,
    period: u64,
    som: bool,
    layout: Layout,
    table: Vec<u64>,
}

#[derive(Clone, Debug)]
pub(super) struct State {
    program: Arc<Castle>,
    history: Vec<u8>,
    window: Vec<u8>,
    runs: Runs,
}

#[derive(Clone, Debug)]
struct Runs {
    active: Vec<Active>,
    // Reverse index for potentially overlapping triggers. If every top
    // necessarily escapes the class then only the newest group survives.
    slots: Box<[usize]>,
    matching: Vec<(usize, u64)>,
}

#[derive(Clone, Debug)]
struct Active {
    id: usize,
    control: Control,
    history: Vec<u8>,
}

fn unwrap_capture(mut hir: &Hir) -> &Hir {
    while let HirKind::Capture(c) = hir.kind() {
        hir = &c.sub;
    }
    hir
}

impl Sub {
    fn build(word: &[u8], min: u32, max: Option<u32>, reset: bool, som: bool) -> Self {
        let width = word.len();
        let period = (1..=width)
            .find(|&d| word[..width - d] == word[d..])
            .unwrap() as u32;
        // Keep individual tops for leftmost starts and checkpointing.
        // SparseOptimal uses the minimum separation of two literals.
        let model = match max {
            None => Model::First,
            Some(max) if reset || max < period => Model::Last,
            Some(max) if max < 64 => Model::Bitmap,
            Some(_) if period > 6 => Model::SparseOptimal,
            _ => Model::Ring,
        };
        let (layout, table) = Layout::build(model, min, max.unwrap_or(u16::MAX as u32), period);
        Self {
            width: width as u64,
            min: min.into(),
            max: max.map_or(u64::MAX, u64::from),
            period: period.into(),
            som,
            layout,
            table,
        }
    }
}

impl Castle {
    pub(super) fn exact_block(
        words: &[&[u8]],
        class: &[bool; 256],
        min: u32,
        max: u32,
    ) -> Arc<Self> {
        // A set of equal-width, exclusive triggers can share one
        // Model::Last repeat. Its single top has no period history.
        let width = words[0].len();
        let mut exclusive = true;
        let shared = words
            .iter()
            .all(|word| word.len() == width && !class[word[width - 1] as usize]);
        let subs = if shared {
            Box::<[Sub]>::from([Sub::build(words[0], min, Some(max), true, false)])
        } else {
            words
                .iter()
                .map(|word| {
                    let reset = !class[word[word.len() - 1] as usize];
                    exclusive &= reset;
                    Sub::build(word, min, Some(max), reset, false)
                })
                .collect()
        };
        Arc::new(Self {
            escape: Escape::new(class),
            matcher: Matcher::new(words),
            // The direct compiler supplies unique sorted words in role
            // order. No per-word fanout or indirection is needed.
            groups: Box::new([]),
            subs,
            fold: false,
            exclusive,
            // This matcher receives a complete, independent block.
            history: 0,
        })
    }

    pub(super) fn compile(patterns: &[(&Hir, bool)]) -> Option<Arc<Self>> {
        if patterns.len() < 2 {
            return None;
        }
        let mut groups = BTreeMap::new();
        let mut class = None;
        let mut fold = None;
        let mut exclusive = true;
        let mut history = 0;
        let mut subs = Vec::with_capacity(patterns.len());
        for (id, &(hir, som)) in patterns.iter().enumerate() {
            let HirKind::Concat(parts) = unwrap_capture(hir).kind() else {
                return None;
            };
            let (last, prefix) = parts.split_last()?;
            if !matches!(unwrap_capture(last).kind(), HirKind::Repetition(_)) {
                return None;
            }
            let pure = Pure::from_hir(last)?;
            if pure.min == 0
                || pure.anchored
                || class.replace(pure.class).is_some_and(|c| c != pure.class)
            {
                return None;
            }
            // A mixed case-sensitive/caseless bank requires per-role
            // confirmation. Keep that case on the general prefix engine.
            let mut word = Vec::new();
            for part in prefix {
                floating::collect(part, &mut word, &mut fold)?;
            }
            if word.is_empty() || word.len() > 256 {
                return None;
            }
            let width = word.len();
            history = history.max(width - 1);
            let tail = word[width - 1];
            let reset = !pure.class[tail as usize]
                && (fold != Some(true) || !pure.class[tail.to_ascii_uppercase() as usize]);
            exclusive &= reset;
            subs.push(Sub::build(&word, pure.min, pure.max, reset, som));
            groups.entry(word).or_insert_with(Vec::new).push(id);
        }
        // A bank of simple class-plus tails needs a single NFA position
        // per suffix. Keep the existing literal group selector for those.
        if subs.iter().all(|s| s.min == 1 && s.max == u64::MAX) {
            return None;
        }
        let literals: Vec<_> = groups.keys().map(Vec::as_slice).collect();
        Some(Arc::new(Self {
            escape: Escape::new(&class?),
            matcher: Matcher::new(&literals),
            groups: groups.into_values().map(Vec::into_boxed_slice).collect(),
            subs: subs.into_boxed_slice(),
            fold: fold.unwrap_or(false),
            exclusive,
            history,
        }))
    }

    #[inline]
    fn sub(&self, id: usize) -> &Sub {
        &self.subs[if self.subs.len() == 1 { 0 } else { id }]
    }

    fn count(&self) -> usize {
        if self.subs.len() == 1 {
            self.matcher.len()
        } else {
            self.subs.len()
        }
    }

    pub(super) fn heap_bytes(&self) -> usize {
        super::ARC_HEADER
            + size_of_val(self)
            + self.matcher.heap_bytes()
            + size_of_val(&*self.groups)
            + self.groups.iter().map(|g| size_of_val(&**g)).sum::<usize>()
            + size_of_val(&*self.subs)
            + self
                .subs
                .iter()
                .map(|s| s.table.capacity() * size_of::<u64>())
                .sum::<usize>()
    }

    #[inline]
    pub(super) fn start(self: &Arc<Self>) -> Box<State> {
        Box::new(State {
            program: self.clone(),
            history: Vec::with_capacity(self.history),
            window: Vec::new(),
            runs: Runs {
                active: Vec::new(),
                slots: vec![usize::MAX; if self.exclusive { 0 } else { self.subs.len() }]
                    .into_boxed_slice(),
                matching: Vec::new(),
            },
        })
    }

    pub(super) fn scan(
        &self,
        state: &mut State,
        mut offset: u64,
        mut data: &[u8],
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        while !data.is_empty() {
            let prev = state.history.len();
            let n = if self.fold {
                data.len().min(1024)
            } else {
                data.len()
            };
            let bytes = &data[..n];
            let mut i = 0;
            let mut trigger = |group: usize, end: usize| {
                if self.advance(&mut state.runs, offset + i as u64, &bytes[i..end], report) {
                    return true;
                }
                i = end;
                let ids = if self.groups.is_empty() {
                    std::slice::from_ref(&group)
                } else {
                    &self.groups[group]
                };
                for &id in ids {
                    state.runs.top(self.sub(id), id, offset + end as u64);
                }
                false
            };
            // Only the first history bytes can complete a crossing
            // literal. In exact mode scan the rest in place, retaining
            // all earlier bytes for variable-width key confirmation.
            let bridge = if self.fold {
                n
            } else if prev == 0 {
                0
            } else {
                n.min(self.history)
            };
            if bridge != 0 {
                state.window.clear();
                state.window.reserve_exact(prev + bridge);
                state.window.extend_from_slice(&state.history);
                state.window.extend_from_slice(&bytes[..bridge]);
                if self.fold {
                    state.window.make_ascii_lowercase();
                }
                if self.matcher.scan(&state.window, |group, end| {
                    end > prev && trigger(group, end - prev)
                }) {
                    return true;
                }
            }
            if (bridge < n
                && self
                    .matcher
                    .scan(bytes, |group, end| end > bridge && trigger(group, end)))
                || self.advance(&mut state.runs, offset + i as u64, &bytes[i..], report)
            {
                return true;
            }
            if n >= self.history {
                state.history.clear();
                state.history.extend_from_slice(&bytes[n - self.history..]);
            } else {
                state
                    .history
                    .drain(..(prev + n).saturating_sub(self.history));
                state.history.extend_from_slice(bytes);
            }
            data = &data[n..];
            offset += n as u64;
        }
        false
    }

    fn advance(
        &self,
        runs: &mut Runs,
        mut begin: u64,
        data: &[u8],
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        if data.is_empty() || runs.active.is_empty() {
            return false;
        }
        let stop = self.escape.find(data).unwrap_or(data.len());
        let limit = begin + stop as u64;
        // A single non-overlapping interval can be emitted directly.
        if let [active] = runs.active.as_slice() {
            let s = self.sub(active.id);
            if matches!(s.layout.model, Model::First | Model::Last) {
                let top = s.next(active, 0).unwrap();
                let from = if s.som { top - s.width } else { 0 };
                let last = top.saturating_add(s.max);
                for end in (begin + 1).max(top.saturating_add(s.min))..=limit.min(last) {
                    if report(active.id, from, end) {
                        return true;
                    }
                }
                if stop < data.len() || limit >= last {
                    runs.clear();
                }
                return false;
            }
        }
        // castleMatchLoop: find the earliest upcoming end and collect
        // all its reporters. Remove stale repeats as we encounter them.
        while begin < limit && !runs.active.is_empty() {
            let mut next = limit;
            let mut i = 0;
            runs.matching.clear();
            while i < runs.active.len() {
                let active = &runs.active[i];
                let sub = self.sub(active.id);
                let Some(top) = sub.next(active, (begin + 1).saturating_sub(sub.max)) else {
                    runs.remove(i);
                    continue;
                };
                let end = (begin + 1).max(top.saturating_add(sub.min));
                if end < next {
                    runs.matching.clear();
                    next = end;
                }
                if end == next {
                    runs.matching
                        .push((active.id, if sub.som { top - sub.width } else { 0 }));
                }
                i += 1;
            }
            for &(id, from) in &runs.matching {
                if report(id, from, next) {
                    return true;
                }
            }
            begin = next;
        }
        if stop < data.len() {
            runs.clear();
        }
        false
    }
}

impl Sub {
    fn next(&self, active: &Active, lower: u64) -> Option<u64> {
        self.layout
            .next_top(&active.control, &active.history, &self.table, lower)
    }
}

impl Runs {
    fn top(&mut self, sub: &Sub, id: usize, top: u64) {
        let mut pos = self.slots.get(id).copied().unwrap_or(usize::MAX);
        let alive = pos != usize::MAX;
        if !alive {
            pos = self.active.len();
            self.active.push(Active {
                id,
                control: Control::default(),
                history: vec![0; sub.layout.state_size as usize],
            });
            if let Some(slot) = self.slots.get_mut(id) {
                *slot = pos;
            }
        }
        let a = &mut self.active[pos];
        sub.layout
            .store(&mut a.control, &mut a.history, &sub.table, top, alive);
    }

    fn remove(&mut self, i: usize) {
        let old = self.active.swap_remove(i);
        if !self.slots.is_empty() {
            self.slots[old.id] = usize::MAX;
            if let Some(a) = self.active.get(i) {
                self.slots[a.id] = i;
            }
        }
    }

    fn clear(&mut self) {
        if !self.slots.is_empty() {
            for a in &self.active {
                self.slots[a.id] = usize::MAX;
            }
        }
        self.active.clear();
    }
}

impl State {
    pub(super) fn reset(&mut self) {
        self.runs.clear();
        self.history.clear();
    }

    pub(super) fn heap_bytes(&self) -> usize {
        size_of_val(self)
            + self.history.capacity()
            + self.window.capacity()
            + size_of_val(&*self.runs.slots)
            + self.runs.active.capacity() * size_of::<Active>()
            + self
                .runs
                .active
                .iter()
                .map(|a| a.history.capacity())
                .sum::<usize>()
            + self.runs.matching.capacity() * size_of::<(usize, u64)>()
    }

    // Persist only live tops. Rebuilding via store on expansion keeps
    // offsets and internal ring/patch indices out of untrusted input.
    pub(super) fn pack(&self, out: &mut Vec<u8>, offset: u64) {
        out.push(self.history.len() as u8);
        out.extend_from_slice(&self.history);
        let at = out.len();
        out.extend_from_slice(&[0; 4]);
        let mut count = 0u32;
        for a in &self.runs.active {
            let s = self.program.sub(a.id);
            let Some(mut top) = s.next(a, offset.saturating_sub(s.max)) else {
                continue;
            };
            count += 1;
            out.extend_from_slice(&(a.id as u32).to_le_bytes());
            if s.max == u64::MAX {
                out.extend_from_slice(&top.to_le_bytes());
                continue;
            }
            let start = out.len();
            out.extend_from_slice(&[0; 2]);
            let mut n = 0u16;
            loop {
                out.extend_from_slice(&((offset - top) as u16).to_le_bytes());
                n += 1;
                let Some(next) = top.checked_add(1).and_then(|v| s.next(a, v)) else {
                    break;
                };
                top = next;
            }
            out[start..start + 2].copy_from_slice(&n.to_le_bytes());
        }
        out[at..at + 4].copy_from_slice(&count.to_le_bytes());
    }

    pub(super) fn unpack(
        &mut self,
        r: &mut Reader<'_>,
        offset: u64,
        terminated: bool,
    ) -> Option<()> {
        let prev = r.bytes::<1>()?[0] as usize;
        let expected = offset.min(self.program.history as u64) as usize;
        if prev > expected || (!terminated && prev != expected) {
            return None;
        }
        self.history.extend_from_slice(r.0.get(..prev)?);
        r.0 = &r.0[prev..];
        let count = r.u32()? as usize;
        if count == 0 {
            return Some(());
        }
        if count > self.program.count() {
            return None;
        }
        let mut seen = vec![false; self.program.count()];
        for _ in 0..count {
            let id = r.u32()? as usize;
            if std::mem::replace(seen.get_mut(id)?, true) {
                return None;
            }
            let s = self.program.sub(id);
            let n = if s.max == u64::MAX {
                1
            } else {
                u16::from_le_bytes(r.bytes()?)
            };
            if n == 0 || (n > 1 && s.layout.model == Model::Last) {
                return None;
            }
            let mut earliest = s.width;
            for i in 0..n {
                let top = if s.max == u64::MAX {
                    r.u64()?
                } else {
                    let lag = u16::from_le_bytes(r.bytes()?) as u64;
                    if lag > s.max {
                        return None;
                    }
                    offset.checked_sub(lag)?
                };
                if top < earliest || top > offset {
                    return None;
                }
                self.runs.top(s, id, top);
                if i + 1 < n {
                    earliest = top.checked_add(s.period)?;
                }
            }
        }
        Some(())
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

    type Event = (u64, usize, u64);

    fn reference(patterns: &[(&Hir, bool)], data: &[u8]) -> Vec<Event> {
        let engine = Limex::compile_ext(patterns, &vec![(0, 0); patterns.len()]).unwrap();
        let mut hits = vec![];
        engine.scan(&mut engine.start(), data, true, |id, from, to| {
            hits.push((to, id, from));
            false
        });
        hits.sort_unstable();
        hits
    }

    fn compare(expressions: &[&str], data: &[u8], exclusive: bool) {
        let hirs: Vec<_> = expressions.iter().map(|e| hir(e)).collect();
        let patterns: Vec<_> = hirs
            .iter()
            .enumerate()
            .map(|(i, h)| (h, i % 5 != 4))
            .collect();
        let engine = Castle::compile(&patterns).unwrap();
        assert_eq!(engine.exclusive, exclusive);
        let expected = reference(&patterns, data);
        assert!(!expected.is_empty());
        let mut state = engine.start();
        for width in [1, 2, 3, 7, 16, 29, 64, 129, 1024, 4096, data.len()] {
            state.reset();
            let mut actual = vec![];
            let mut offset = 0;
            for chunk in data.chunks(width) {
                assert!(
                    !engine.scan(&mut state, offset, chunk, &mut |id, from, to| {
                        actual.push((to, id, from));
                        false
                    })
                );
                offset += chunk.len() as u64;
                let mut packed = vec![];
                state.pack(&mut packed, offset);
                state = engine.start();
                let mut reader = Reader(&packed);
                state.unpack(&mut reader, offset, false).unwrap();
                assert!(reader.0.is_empty());
            }
            assert!(actual.windows(2).all(|w| w[0].0 <= w[1].0));
            actual.sort_unstable();
            assert_eq!(actual, expected, "width {width}");
        }
        for stop in [1, 4, expected.len()] {
            state.reset();
            let mut n = 0;
            assert!(engine.scan(&mut state, 0, data, &mut |_, _, _| {
                n += 1;
                n == stop
            }));
            assert_eq!(n, stop);
        }
    }

    #[test]
    fn shared_last_preserves_trigger_ids_and_checkpoint_bounds() {
        let mut class = [false; 256];
        class[b'a' as usize] = true;
        // Exercise ordinary and packed HWLM literal storage.
        for width in [8, 16, 24] {
            let digits = width - 1;
            let words: Vec<_> = (0..64).map(|i| format!("{i:0digits$}=")).collect();
            let keys: Vec<_> = words.iter().map(String::as_bytes).collect();
            let engine = Castle::exact_block(&keys, &class, 2, 4);
            assert_eq!(engine.subs.len(), 1);
            let mut state = engine.start();
            let offset = width as u64;
            assert!(!engine.scan(&mut state, 0, keys[63], &mut |_, _, _| unreachable!()));
            let mut packed = Vec::new();
            state.pack(&mut packed, offset);
            let mut restored = engine.start();
            let mut r = Reader(&packed);
            restored.unpack(&mut r, offset, false).unwrap();
            assert!(r.0.is_empty());
            let mut hits = Vec::new();
            assert!(
                !engine.scan(&mut restored, offset, b"aaaa!", &mut |id, _, end| {
                    hits.push((id, end - offset));
                    false
                })
            );
            assert_eq!(hits, [(63, 2), (63, 3), (63, 4)]);

            let id = 1 + engine.history + 4;
            packed[id..id + 4].copy_from_slice(&64u32.to_le_bytes());
            assert!(engine
                .start()
                .unpack(&mut Reader(&packed), offset, false)
                .is_none());
        }
    }

    #[test]
    fn checkpoint_rebuilds_shared_repeat_histories() {
        let expressions = [
            "a[a-z]{2,5}",
            "aa[a-z]{4,73}",
            "aa[a-z]{2,}",
            "abcdeft[a-z]{15,78}",
            "b[a-z]{3,7}",
            "aaa[a-z]{10,71}",
            "bcdeft[a-z]{11}",
            "cdeft[a-z]{21,30}",
        ];
        let data = b"aaaaaaaaaabcdeftabcdeftaaaaabcdeft".repeat(11);
        let mut both = data.clone();
        both.extend_from_slice(b"!!baaaxabcdeft!\0");
        both.extend_from_slice(&data);
        compare(&expressions, &both, false);
    }

    #[test]
    fn crossing_tops_keep_variable_width_reports_in_end_order() {
        let expressions = [
            "a[0-9]{2,6}",
            "key:a[0-9]{2,7}",
            "overlapping-key:a[0-9]{2,8}",
            "5a[0-9]{2,9}",
        ];
        let data = b"a12345a123key:a123456789overlapping-key:a12345a12".repeat(96);
        compare(&expressions, &data, true);
    }

    #[test]
    fn exclusive_tops_and_folded_history_cross_window_boundaries() {
        let expressions = [
            "(?i:service:)[0-9]{2,7}",
            "(?i:vice:)[0-9]{4,8}",
            "(?i:vice:)[0-9]{2,6}",
            "(?i:node:)[0-9]{2,}",
            "(?i:component:)[0-9]{4,7}",
        ];
        let mut data = vec![b'x'; 4092];
        data.extend_from_slice(b"SerVICE:1234567NODE:4321Component:4526 SerVice:12");
        compare(&expressions, &data, true);
    }

    #[test]
    fn checkpoint_rejects_invalid_repeat_ages_and_ids() {
        let patterns = ["user:[a-z]{1,5}", "secret:[a-z]{2,30}"]
            .iter()
            .enumerate()
            .map(|(i, expr)| {
                Pattern::new(expr.as_bytes().to_vec(), Flag::SOM_LEFTMOST, Some(i as u32))
            })
            .collect();
        let db = CompiledDatabase::compile(
            patterns,
            vec![],
            ScanMode::STREAM | ScanMode::SOM_LARGE,
            false,
        )
        .unwrap();
        assert_eq!(db.positions(), 0);
        let mut scanner = db.scanner();
        scanner.scan(b"secret:a", |_, _, _, _| panic!());
        let packed = scanner.compress().unwrap();
        for trailing in [1, 3, 5] {
            let mut corrupt = packed.clone();
            let (body, sum) = corrupt.split_at_mut(packed.len() - 4);
            body[body.len() - trailing] = 255;
            sum.copy_from_slice(&database::crc32c(body).to_le_bytes());
            assert!(db.expand(&corrupt).is_err());
        }
        let mut resumed = db.expand(&packed).unwrap();
        let mut actual = vec![];
        resumed.scan(b"b!user:c", |id, from, to, _| {
            actual.push((id, from, to));
            Scan::Continue
        });
        assert_eq!(actual, [(1, 0, 9), (0, 10, 16)]);
    }
}
