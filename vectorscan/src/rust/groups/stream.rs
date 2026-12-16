//! Streaming literal groups fire suffix automata on a confirmed trigger.
//! A mandatory fragment at the beginning of each expression bounds how
//! much input must be inspected to reconstruct its live positions. Other
//! expressions retain ordinary always-on starts in the same graph.
use super::*;
use crate::rust::limex::{
    selection::{Delayed, Pending},
    Limex, State,
};

pub(in crate::rust) const REWIND: usize = 512;

impl Required {
    // Only the start of a mandatory fragment must lie within reach of
    // the retained history. Inspect the entire expression so lookahead
    // remains useful even across long or unbounded repetitions.
    pub(super) fn stream(hir: &Hir) -> Self {
        for max_start in [1, 8, 32, 96, REWIND - WIDTH] {
            let mut req = Self {
                max_start,
                ..Self::new()
            };
            req.visit(hir, Context::ANY, Context::ANY);
            // Prefer the earliest useful fragment. Two-byte triggers are
            // a last resort because their candidate rate is often high.
            if req.width >= 3 || max_start == REWIND - WIDTH {
                return req;
            }
        }
        unreachable!()
    }
}

impl Groups {
    // A small streaming bank runs the full position graph without
    // literal groups. Keep its V1 program and checkpoint layout. Only
    // simultaneous accepts from equal bounded suffixes need a plan.
    pub(in crate::rust) fn plan_direct_ties(patterns: &[(&Hir, bool)], nfa: &mut Limex) {
        if !nfa.can_order_direct() {
            return;
        }
        fn byte_class(h: &Hir) -> bool {
            match h.kind() {
                HirKind::Class(Class::Bytes(_)) => true,
                HirKind::Class(Class::Unicode(c)) => c.iter().all(|r| r.end().is_ascii()),
                _ => false,
            }
        }
        fn chain(h: &Hir) -> Option<(&[u8], &[Hir], usize)> {
            let HirKind::Concat(parts) = h.kind() else {
                return None;
            };
            let [head, gap, separator, tail] = &parts[..] else {
                return None;
            };
            let HirKind::Literal(prefix) = head.kind() else {
                return None;
            };
            let HirKind::Repetition(span) = gap.kind() else {
                return None;
            };
            let max = span.max?;
            if prefix.0.len() < 3
                || max == span.min
                || !byte_class(&span.sub)
                || !matches!(separator.kind(), HirKind::Literal(l) if l.0.len() == 1)
            {
                return None;
            }
            let width = match tail.kind() {
                HirKind::Repetition(t)
                    if t.min > 0 && t.max == Some(t.min) && byte_class(&t.sub) =>
                {
                    t.min
                }
                _ if byte_class(tail) => 1,
                _ => return None,
            };
            Some((
                &prefix.0,
                &parts[1..],
                (max as usize)
                    .saturating_add(1)
                    .saturating_add(width as usize),
            ))
        }
        let mut chains = Vec::new();
        for (i, (h, _)) in patterns.iter().enumerate() {
            if let Some((prefix, tail, n)) = chain(h) {
                chains.push((i as u16, prefix, tail, n));
            }
        }
        // At most 127 roles. A shared trigger or three equal suffixes
        // needs a different queue schedule. Leave those untouched.
        let mut pairs = Vec::new();
        for &(a, prefix, tail, n) in &chains {
            let mut matching = chains.iter().filter(|&&(i, _, t, _)| i != a && t == tail);
            if let (Some(&(b, other, _, _)), None) = (matching.next(), matching.next()) {
                if a < b && !prefix.ends_with(other) && !other.ends_with(prefix) {
                    pairs.push((a, b, !Limex::outside_small_merge(n)));
                }
            }
        }
        nfa.set_direct_ties(pairs);
    }

    pub(in crate::rust) fn triggered(
        patterns: &[(&Hir, bool)],
        nfa: &mut Limex,
        streaming: bool,
    ) -> Option<Self> {
        if patterns.len() < 128
            || !nfa.can_rewind()
            || patterns
                .iter()
                .any(|(h, som)| *som || h.properties().minimum_len() == Some(0))
        {
            return None;
        }
        let plan = if streaming { Plan::Stream } else { Plan::Block };
        let mut g = Self::program(patterns, plan)?;
        let history = g.consumers.iter().map(|c| c.depth as usize).max()?;
        if history == 0 {
            return None;
        }
        g.roots = Some(Box::new(nfa.split_roots(&g.always, history)));
        if !streaming {
            nfa.filter_residuals();
        } else if g.always.contains(&true) && g.always.len() - g.inactive <= 64 {
            nfa.build_roots(&g.always);
        }
        let mut scratch = nfa.start();
        for t in g.triggers.iter() {
            for c in g.consumers[t.range()].iter_mut() {
                let width = t.width as usize;
                if (width..=width + 1).contains(&(c.depth as usize)) {
                    c.entry = nfa
                        .prepare(
                            &mut scratch,
                            c.index(),
                            g.roots.as_ref().unwrap(),
                            t.literal(),
                            c.depth as usize > width,
                        )
                        .map(Box::new);
                }
            }
        }
        // The case masks come from precomputed entry states.
        g.prepare_triggers();
        g.prepare_suffixes(nfa, streaming);
        Some(g)
    }

    pub(in crate::rust) fn history(&self) -> usize {
        self.roots.as_ref().unwrap().history
    }

    pub(in crate::rust) fn write(
        &self,
        engine: &Limex,
        state: &mut State,
        mut data: &[u8],
        history: &mut Vec<u8>,
        history_head: &mut usize,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        let roots = self.roots.as_ref().unwrap();
        // Only the first location of a caller write bypasses the heap.
        // Buffer windows and trigger replays do not start a new write.
        engine.begin_suffix_write(state);
        while !data.is_empty() {
            let n = data.len().min(4096);
            let mut head = *history_head;
            let prior = history.len() - head;
            let view = if prior == 0 {
                &data[..n]
            } else {
                if head != 0 && history.len() + n > history.capacity() {
                    history.copy_within(head.., 0);
                    history.truncate(prior);
                    head = 0;
                    *history_head = 0;
                }
                history.extend_from_slice(&data[..n]);
                &history[head..]
            };
            // Scan to just before the last literal byte, then install
            // the new positions. The regular transition handles that
            // byte (including possible final LF) and all reports.
            let mut core = engine.begin_core(state, &data[..n]);
            let mut consumed = prior;
            let mut pending = Pending::default();
            let mut delayed = Delayed::default();
            let skip = prior.saturating_sub(WIDTH - 1);
            if self.matcher.candidates(&view[skip..], |id, pos| {
                let end = pos + skip;
                let trigger = &self.triggers[id];
                let literal = trigger.literal();
                if end <= prior
                    || end < literal.len()
                    || !trigger.confirms(&view[end - literal.len()..])
                {
                    return false;
                }
                let start = end - literal.len();
                let mut members = trigger.shared_mask;
                let (mut rejected, shared) = if trigger.filters != 0 {
                    self.shared_filters::<true>(trigger, view, end)
                } else {
                    (0, (0, 0))
                };
                for c in self.consumers[trigger.range()].iter() {
                    let reuse = members & 1 != 0;
                    members >>= 1;
                    let reject = rejected & 1 != 0;
                    rejected >>= 1;
                    if reject {
                        continue;
                    }
                    // A short write may still supply the rest of the right context.
                    if c.probe.offset != i16::MAX
                        && c.probe.offset >= 0
                        && end + (c.probe.offset as usize) < view.len()
                        && !c.probe.permits(&self.classes, view, end)
                    {
                        continue;
                    }
                    if !c.probe.pair.permits(&view[end..]) {
                        continue;
                    }
                    // Reject impossible entries before splitting the write
                    // and materializing the active position set.
                    if c.entry.as_ref().is_some_and(|entry| {
                        !entry.permits(start.checked_sub(1).map(|i| view[i]), &view[start..end])
                    }) {
                        continue;
                    }
                    let first = c.start as usize;
                    let mid = first + c.before as usize;
                    if c.before != 0
                        && !permits::<true>(&self.checks[first..mid], &self.classes, view, start)
                    {
                        continue;
                    }
                    let (skip, mut interval) = if reuse {
                        (trigger.shared_len(), shared)
                    } else {
                        (0, (0, 0))
                    };
                    let right = &self.checks[mid + skip..mid + c.after as usize];
                    if !run_context::<false, true, false>(
                        right,
                        &self.classes,
                        view,
                        end,
                        &self.spans,
                        &mut interval,
                    ) {
                        continue;
                    }
                    let at = end - 1;
                    if at > consumed {
                        if delayed.active() {
                            let until = consumed + delayed.len;
                            if until <= at {
                                if engine.run_core(
                                    state,
                                    &mut core,
                                    &view[consumed..until],
                                    false,
                                    &mut *report,
                                ) {
                                    return true;
                                }
                                consumed = until;
                            }
                            delayed.apply(state, until <= at);
                        }
                        if at > consumed
                            && engine.run_core(
                                state,
                                &mut core,
                                &view[consumed..at],
                                false,
                                &mut *report,
                            )
                        {
                            return true;
                        }
                        consumed = at;
                        if pending.due(at) {
                            pending.retire(state, at);
                        }
                    }
                    assert_eq!(at, consumed);
                    if let Some(entry) = &c.entry {
                        if entry.has_gap()
                            && core.is_some()
                            && pending.skip(engine, state, entry, view, end)
                        {
                            continue;
                        }
                        if entry.has_repeat()
                            && core.is_some_and(|tag| {
                                delayed.defer(
                                    engine,
                                    state,
                                    Some(tag),
                                    entry,
                                    &self.spans[self.checks[mid + 1].bytes as usize],
                                    &view[at..],
                                )
                            })
                        {
                            continue;
                        }
                        if delayed.active() {
                            delayed.apply(state, false);
                        }
                        entry.inject(state);
                    } else {
                        if delayed.active() {
                            delayed.apply(state, false);
                        }
                        engine.inject(state, c.index(), roots, c.depth as usize, &view[..at]);
                    }
                }
                false
            }) {
                history.clear();
                *history_head = 0;
                return true;
            }
            if delayed.active() {
                if engine.run_core(
                    state,
                    &mut core,
                    &view[consumed..consumed + delayed.len],
                    false,
                    &mut *report,
                ) {
                    history.clear();
                    *history_head = 0;
                    return true;
                }
                consumed += delayed.len;
                delayed.apply(state, true);
            }
            if engine.run_core(state, &mut core, &view[consumed..], true, &mut *report) {
                history.clear();
                *history_head = 0;
                return true;
            }
            if prior == 0 {
                history.clear();
                *history_head = 0;
                if n >= roots.history {
                    history.extend_from_slice(&data[n - roots.history..n]);
                } else {
                    history.extend_from_slice(&data[..n]);
                }
            } else if prior + n > roots.history {
                *history_head = history.len() - roots.history;
            }
            data = &data[n..];
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use crate::rust::{CompiledDatabase, StreamingDatabase};
    use crate::{Flag, Pattern, Scan, ScanMode};

    type Event = (u32, u64, u64, u32);

    fn rules() -> Vec<Pattern> {
        let mut expressions = vec![
            r"\Astart\b",
            r"\bstart[A-Za-z]*",
            r"\Bstart",
            r"(?im)^start",
            r"start(?:\d+)?",
            r"(?i)start",
            r"(?i)(?:star|stork)t",
            r"[a-z]{2,6}begin.*END",
            r"(?:[a-d]{2,4}|!)begin(?:12|3)",
            r"(?:token|secret):[A-Z]{3}\b",
            r"(?:abc){2,4}def",
            r"(?:abc)+def",
            r"\b[A-Z]{506}finish",
            r"\b[A-Z]{507}finish",
            r"\b[A-Z]{508}finish",
            r"(?i)left[^0-9]*right",
            r"\x00abcde\xff",
            r"[0-9]{2,3}\b",
            r"[a-z]+-[a-z]+",
            r"(?m)end$",
            r"end$",
            r"end\z",
            r"(?i)(?:a?bb)?token:\w+",
            r"(?i)(?:abc|deF)+[xy]",
            r"\bfinish\b",
            r"aaaaa+",
            r"aa(?:aa|b)\d?",
            r"long[a-z]{0,96}:[A-Z]{8,32}$",
            r"long[a-z]{0,96}:[A-Z]{8,32}",
            r"long[a-z]{1,64}[:!][0-9]{8,24}end",
            r"(?i)^aBcd\b",
            r"tag[0-9]{3}(?:[;:]|\z)",
            r"(?m)^line[ab]{2}(?:#|$)",
            r"proto(?:s)?:[A-Za-z]{4}(?:\\?['\x22]|[;)]|\\[nr]|$)",
            r"key[A-Z]{3}(?:\b|$)",
            r"optional[A-Z]{2}(?:[;:]|$|)",
            r"literal[A-Z]{2}(?:[;:]|!$)",
            r"id[0-9]{2}(?:\r\n|$)",
            r"hostname:[a-z](?:[a-z]{1,6}-api|[a-z]{1,9}\.api)",
        ]
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>();
        expressions.extend((0..128).map(|i| format!("(?i)word{i:03}[a-z]+!")));
        expressions
            .into_iter()
            .enumerate()
            .map(|(i, s)| Pattern::new(s.into_bytes(), Flag::empty(), Some(i as u32)))
            .collect()
    }

    fn data() -> Vec<u8> {
        let mut data = b"start!start xstart start123\nSTART\naabegin12---END !begin3 token:ABC secret:ONE abcabcdef left id right\0abcde\xff".to_vec();
        for n in 505..=508 {
            data.push(b' ');
            data.resize(data.len() + n, b'X');
            data.extend_from_slice(b"finish");
        }
        data.resize(4093, b' ');
        data.extend_from_slice(
            b"WoRd117ok!word000end! start abcd-end\nabcabcx aaaaaaaa ab 33\nend\n",
        );
        for n in [7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 95, 96, 97] {
            data.extend_from_slice(b"long");
            data.resize(data.len() + n, b'x');
            data.extend_from_slice(b":0123456789end long");
            data.resize(data.len() + n, b'y');
            data.extend_from_slice(b":ABCDEFGH ");
        }
        data.extend_from_slice(b"hostname:ab-api hostname:abcdefghij.api hostname:abcdefghijkl ");
        data.extend_from_slice(
            b"tag123; tag1239\nlineab\nlineab# proto:xxxx; protos:yyyz\\r proto:nnnna ",
        );
        data.extend_from_slice(b"keyABC! optionalAB? literalAB;! id12\r\n");
        data.extend_from_slice(b"longxyz:ABCDEFGH");
        data
    }

    fn reference(patterns: &[Pattern], data: &[u8]) -> Vec<Event> {
        let mut events = Vec::new();
        // Disable grouping by splitting the bank below the size threshold.
        for bank in patterns.chunks(80) {
            let db =
                CompiledDatabase::compile(bank.to_vec(), vec![], ScanMode::STREAM, false).unwrap();
            assert!(db.0.groups.is_none());
            let mut s = db.scanner();
            let mut emit = |id, f, t, flags| {
                events.push((id, f, t, flags));
                Scan::Continue
            };
            s.scan(data, &mut emit);
            s.finish(emit);
        }
        events.sort_unstable();
        events
    }

    #[test]
    fn bounded_run_defers_only_without_a_core_spill() {
        let patterns = (0..160)
            .map(|id| {
                let expr = match id {
                    0 => r"start[a-z][a-z0-9-]{0,61}[a-z][.!]end".to_owned(),
                    1 => r"[!/?]".to_owned(),
                    _ => format!("word{id:03}[a-z]+!"),
                };
                Pattern::new(expr.into_bytes(), Flag::empty(), Some(id))
            })
            .collect();
        let db = CompiledDatabase::compile(patterns, vec![], ScanMode::STREAM, false).unwrap();
        let image = db.serialize();
        assert_eq!(&image[4..8], &3u32.to_le_bytes());
        let loaded = CompiledDatabase::deserialize(&image).unwrap();
        for program in [&db, &loaded] {
            let crate::rust::Engine::Limex(nfa) = &program.0.engine else {
                panic!("expected a stream graph");
            };
            let groups = program.0.groups.as_ref().unwrap();
            let c = groups
                .consumers
                .iter()
                .find(|c| c.entry.as_ref().is_some_and(|e| e.has_repeat()))
                .unwrap();
            let entry = c.entry.as_ref().unwrap();
            let middle = &groups.checks[c.start as usize + c.before as usize + 1];
            let span = &groups.spans[middle.bytes as usize];
            // The entry starts just before the last byte of "start".
            let defer = |input: &[u8]| {
                let mut state = nfa.start();
                let tag = nfa.begin_core(&mut state, input).unwrap();
                let mut pending = super::Delayed::default();
                pending.defer(nfa, &state, Some(tag), entry, span, input)
            };
            assert!(defer(b"ta-b.end"));
            assert!(!defer(b"ta-b!end")); // The always-on class spills on '!'.
            assert!(!defer(b"ta--b.")); // The delimiter ends this write.

            let mut hits = Vec::new();
            let mut emit = |id, _, to, _| {
                hits.push((id, to));
                Scan::Continue
            };
            let mut worker = program.scanner();
            worker.scan(b"starta-b.end starta-b!end", &mut emit);
            worker.finish(emit);
            assert_eq!(hits, [(0, 12), (1, 22), (0, 25)]);
        }
    }

    #[test]
    fn bounded_runs_preserve_callback_order_and_checkpoints() {
        let mut patterns = [
            r"start[a-z][a-z0-9-]{0,61}[a-z][.]end",
            r"start[a-z][a-z0-9-]{0,61}[a-z][.]end\b",
            r"inner[a-z][a-z0-9-]{0,61}[a-z][.]end",
            r"start[a-z][a-z0-9-]{0,61}[a-z][.]$",
            // Neither of these graphs has a unique cut.
            r"other[a-z][a-z]{0,61}[a-z.][.]end",
            r"prefix[a-z][a-z]{0,61}[a-z][a-z.]end",
            r"start[a-z][a-z0-9-]{0,64}[a-z0-9][.]",
            r"[.!?/]",
        ]
        .into_iter()
        .enumerate()
        .map(|(i, s)| Pattern::new(s.into(), Flag::empty(), Some(9100 + i as u32)))
        .collect::<Vec<_>>();
        patterns.extend(rules());
        let db = CompiledDatabase::compile(patterns, vec![], ScanMode::STREAM, false).unwrap();
        let image = db.serialize();
        let loaded = CompiledDatabase::deserialize(&image).unwrap();
        let mut control = CompiledDatabase::deserialize(&image).unwrap();
        let groups = std::sync::Arc::get_mut(&mut control.0)
            .unwrap()
            .groups
            .as_mut()
            .unwrap();
        for c in &mut groups.consumers {
            if let Some(e) = &mut c.entry {
                if e.has_repeat() {
                    e.disable_gap();
                }
            }
        }
        let mut input = b"startaa. startab.end startastartab.end startainnerab.end\n".to_vec();
        for n in [60, 61, 62] {
            input.extend_from_slice(b"starta");
            input.extend(std::iter::repeat_n(b'-', n));
            input.extend_from_slice(b"b.end ");
        }
        input.extend_from_slice(b"startax-.end otherab..end prefixabzend startab.\n");
        let run = |program: &CompiledDatabase, cut, limit| {
            let mut output = vec![];
            let mut emit = |id, from, to, flags| {
                output.push((id, from, to, flags));
                if output.len() == limit {
                    Scan::Terminate
                } else {
                    Scan::Continue
                }
            };
            let (left, right) = input.split_at(cut);
            let mut worker = program.scanner();
            if !matches!(worker.scan(left, &mut emit), Scan::Terminate) {
                let mut restored = program.expand(&worker.compress().unwrap()).unwrap();
                if !matches!(restored.scan(right, &mut emit), Scan::Terminate) {
                    restored.finish(emit);
                }
            }
            output
        };
        let expected = run(&control, 0, usize::MAX);
        assert!(expected.iter().any(|e| e.0 == 9102));
        for program in [&db, &loaded] {
            let groups = program.0.groups.as_ref().unwrap();
            let planned = |id| {
                groups
                    .consumers
                    .iter()
                    .any(|c| c.index() == id && c.entry.as_ref().is_some_and(|e| e.has_repeat()))
            };
            assert!(planned(0));
            assert!(!planned(4) && !planned(5));
            for cut in 0..=input.len() {
                assert_eq!(
                    run(program, cut, usize::MAX),
                    run(&control, cut, usize::MAX),
                    "at cut {cut}"
                );
            }
            for limit in 1..=expected.len() {
                assert_eq!(run(program, 0, limit), &expected[..limit]);
            }
        }
    }

    #[test]
    fn grouped_delimited_gaps_survive_splits_and_restores() {
        let mut patterns = vec![];
        for expr in [
            r"\bsend\b(?:[^\n]*|[^\n]*(?:[\r\n]{1,2}[^\n]*){1,3})[ \t\r\n](?:-x|--extra)[0-9]{0,70}\b",
            r"load[^;]*(?:;[^;]*){0,3}[: ]end[a-z]{0,72}",
            r"allow[^;]*(?:;[^;]*){0,3}[: ]a?",
            r"deny[^;]*(?:;[^;]*){0,3}[: ](?:a|b)",
        ] {
            patterns.push(Pattern::new(
                expr.as_bytes().to_vec(),
                Flag::empty(),
                Some(9100 + patterns.len() as u32),
            ));
        }
        patterns.extend(rules());
        let mut input =
            b"send -x load w\nword013abc!; :end\r\nextra --extra\nlast\n-x\nno -x\n".to_vec();
        // Include adjacent delimiters, a window with too many candidates,
        // overlapping triggers, and an exit on the last legal delimiter.
        input.extend_from_slice(b"send x\n\n\n\n -x\n\n\n\n\n SeNd -x\n");
        input.extend_from_slice(b"send -x -x -x -x -x -x -x -x -x -x -x -x -x\n1\n2\n3\n");
        input.extend_from_slice(b"send word005abc! send -x12 word009ok!\n1\n2\n3\n--extra\n");
        input.extend_from_slice(b"load a; b; c; d:end; e:end; send no word077ok!\n1\n2\n3\n4 -x ");
        input.extend([b'.'; 540]);
        input.extend_from_slice(b"load :end; send -x");
        let expected = reference(&patterns, &input);
        assert!(expected.iter().any(|e| e.0 == 9101));
        let db = CompiledDatabase::compile(patterns, vec![], ScanMode::STREAM, false).unwrap();
        let loaded = CompiledDatabase::deserialize(&db.serialize()).unwrap();
        for db in [&db, &loaded] {
            let groups = db.0.groups.as_ref().unwrap();
            for index in 0..4 {
                let hint = groups
                    .consumers
                    .iter()
                    .any(|c| c.index() == index && c.entry.as_ref().is_some_and(|e| e.has_gap()));
                assert_eq!(hint, index < 2, "gap eligibility at {index}");
            }
            for cut in 0..=input.len() {
                let mut output = vec![];
                let mut emit = |id, from, to, flags| {
                    output.push((id, from, to, flags));
                    Scan::Continue
                };
                let (left, right) = input.split_at(cut);
                let mut worker = db.scanner();
                worker.scan(left, &mut emit);
                let mut restored = db.expand(&worker.compress().unwrap()).unwrap();
                restored.scan(right, &mut emit);
                restored.finish(emit);
                output.sort_unstable();
                assert_eq!(output, expected, "at cut {cut}");
            }
        }
    }

    #[test]
    fn optional_prefix_requires_a_complete_pair_in_the_window() {
        let probe = super::PairProbe {
            bytes: *b"wQ",
            start: 1,
            end: 4,
        };
        for data in [b"_wq!".as_slice(), b"_!WQ", b"_!w", b"_", b""] {
            assert!(probe.permits(data));
        }
        for data in [b"_!!wq".as_slice(), b"wq!!", b"_w!q", b"_!!!"] {
            assert!(!probe.permits(data));
        }
    }

    #[test]
    fn variable_tail_pair_survives_splits_and_restores() {
        let mut patterns = rules();
        patterns.push(Pattern::new(
            br"keyxyz[0-9]{0,7}(?i:wq)".to_vec(),
            Flag::empty(),
            Some(9100),
        ));
        patterns.push(Pattern::new(
            br"keyxyz[0-9]*gh".to_vec(),
            Flag::empty(),
            Some(9101),
        ));
        let mut data =
            b"keyxyzWq keyxyz0123456wQ keyxyz1234567wq keyxyz12345678wq keyxyz1234w!".to_vec();
        data.extend(b" keyxyz");
        data.extend([b'0'; 150]);
        data.extend(b"gh");
        let expected = reference(&patterns, &data);
        assert_eq!(expected.iter().filter(|e| e.0 == 9100).count(), 3);
        assert_eq!(expected.iter().filter(|e| e.0 == 9101).count(), 1);
        for mode in [ScanMode::BLOCK, ScanMode::STREAM, ScanMode::VECTORED] {
            let db = CompiledDatabase::compile(patterns.clone(), vec![], mode, false).unwrap();
            let restored = CompiledDatabase::deserialize(&db.serialize()).unwrap();
            for db in [&db, &restored] {
                let groups = db.0.groups.as_ref().unwrap();
                let pair = |id| {
                    groups
                        .consumers
                        .iter()
                        .find(|c| c.index() == id)
                        .unwrap()
                        .probe
                        .pair
                };
                let finite = pair(patterns.len() - 2);
                assert_eq!((finite.start, finite.end), (0, 9));
                assert!(finite.permits(b"0123456w"));
                assert!(!finite.permits(b"0123456w!"));
                // Once the whole window is present, even a matching
                // leading byte at its last position is too late.
                assert!(!finite.permits(b"01234567wq"));
                assert_eq!(pair(patterns.len() - 1).end, 0);
                for cut in 0..=data.len() {
                    let mut out = vec![];
                    let mut emit = |id, from, to, flags| {
                        out.push((id, from, to, flags));
                        Scan::Continue
                    };
                    let mut scanner = db.scanner();
                    let (left, right) = data.split_at(cut);
                    if mode == ScanMode::BLOCK {
                        scanner.scan(&data, emit);
                    } else if mode == ScanMode::STREAM {
                        scanner.scan(left, &mut emit);
                        let mut resumed = db.expand(&scanner.compress().unwrap()).unwrap();
                        resumed.scan(right, &mut emit);
                        resumed.finish(emit);
                    } else {
                        scanner.scan_vectored([left, right], emit).unwrap();
                    }
                    out.sort_unstable();
                    assert_eq!(out, expected, "{mode:?} at {cut}");
                    if mode == ScanMode::BLOCK {
                        break;
                    }
                }
            }
        }
    }

    #[test]
    fn grouped_pair_windows_keep_each_subscriber_across_splits() {
        let mut patterns = rules();
        for (i, letter) in ('a'..='r').enumerate() {
            patterns.push(Pattern::new(
                format!(r"keyxyz[0-9]{{0,7}}(?i:x{letter})").into_bytes(),
                Flag::empty(),
                Some(9200 + i as u32),
            ));
        }
        // Check the first, last and two unbatched subscribers, plus a
        // pair straddling the edge and an entirely missing prefix.
        let data =
            b"keyxyzXa keyxyz0123456xP keyxyz1xq keyxyz1234567XR keyxyz12345678xa keyxyz1234x!"
                .to_vec();
        let expected = reference(&patterns, &data);
        assert_eq!(
            expected
                .iter()
                .filter(|e| (9200..9218).contains(&e.0))
                .count(),
            4
        );
        for mode in [ScanMode::BLOCK, ScanMode::STREAM, ScanMode::VECTORED] {
            let db = CompiledDatabase::compile(patterns.clone(), vec![], mode, false).unwrap();
            let restored = CompiledDatabase::deserialize(&db.serialize()).unwrap();
            for db in [&db, &restored] {
                let groups = db.0.groups.as_ref().unwrap();
                assert!(!groups.pair_batches.is_empty());
                for cut in 0..=data.len() {
                    let mut out = vec![];
                    let mut emit = |id, from, to, flags| {
                        out.push((id, from, to, flags));
                        Scan::Continue
                    };
                    let mut scanner = db.scanner();
                    let (left, right) = data.split_at(cut);
                    if mode == ScanMode::BLOCK {
                        scanner.scan(&data, emit);
                    } else if mode == ScanMode::STREAM {
                        scanner.scan(left, &mut emit);
                        let mut resumed = db.expand(&scanner.compress().unwrap()).unwrap();
                        resumed.scan(right, &mut emit);
                        resumed.finish(emit);
                    } else {
                        scanner.scan_vectored([left, right], emit).unwrap();
                    }
                    out.sort_unstable();
                    assert_eq!(out, expected, "{mode:?} at {cut}");
                    if mode == ScanMode::BLOCK {
                        break;
                    }
                }
            }
        }
    }

    #[test]
    fn pair_batch_limit_preserves_shared_prefix_and_scalar_fallback() {
        let mut patterns = rules();
        // Leave slots zero and six unpaired to verify that rejection
        // bits retain subscriber indices when there are holes.
        let suffixes = [
            "[!@]", "(?i:xa)", "(?i:xb)", "(?i:xc)", "(?i:xd)", "(?i:xe)", "[#$]", "(?i:xf)",
        ];
        for row in 0..16 {
            for (slot, suffix) in suffixes.iter().enumerate() {
                patterns.push(Pattern::new(
                    format!(r"cap{row:02}[0-9]{{0,7}}{suffix}").into_bytes(),
                    Flag::empty(),
                    Some(9500 + 8 * row + slot as u32),
                ));
            }
        }
        for mode in [ScanMode::BLOCK, ScanMode::STREAM] {
            let db = CompiledDatabase::compile(patterns.clone(), vec![], mode, false).unwrap();
            let restored = CompiledDatabase::deserialize(&db.serialize()).unwrap();
            for db in [&db, &restored] {
                let groups = db.0.groups.as_ref().unwrap();
                assert_eq!(groups.pair_batches.len(), 15);
                // The 15th batch uses the last high nibble. Its neighbor
                // must still share the prefix while keeping scalar probes.
                for (row, batch) in [(14, 15), (15, 0)] {
                    let key = format!("cap{row:02}");
                    let t = groups
                        .triggers
                        .iter()
                        .find(|t| t.literal() == key.as_bytes())
                        .unwrap();
                    assert_eq!(t.filters >> 4, batch);
                    assert_eq!(t.shared_len(), 2);
                    assert_eq!(t.shared_mask, 0b1011_1110);
                    let data =
                        format!("{key}xa------- {key}1234567xF {key}@-------- {key}1#-------");
                    let mut got = Vec::new();
                    let mut scanner = db.scanner();
                    let mut emit = |id, _, _, _| {
                        if id >= 9500 {
                            got.push(id);
                        }
                        Scan::Continue
                    };
                    scanner.scan(data.as_bytes(), &mut emit);
                    if mode == ScanMode::STREAM {
                        scanner.finish(emit);
                    }
                    let first = 9500 + 8 * row;
                    assert_eq!(got, [first + 1, first + 7, first, first + 6]);
                }
            }
        }
    }

    #[test]
    fn maximum_pair_window_preserves_tied_order_at_internal_chunk_boundary() {
        let mut patterns = rules();
        // Both leading subscribers accept the same final pair. Add
        // nonmatching subscribers only after compiling the scalar control.
        let rule = |id, suffix| {
            Pattern::new(
                format!(r"edgekey[0-9]{{0,127}}{suffix}").into_bytes(),
                Flag::empty(),
                Some(id),
            )
        };
        patterns.extend([rule(9800, "(?i:xa)"), rule(9801, "(?i:x)a")]);
        let scalar =
            CompiledDatabase::compile(patterns.clone(), vec![], ScanMode::STREAM, false).unwrap();
        patterns.extend([
            rule(9802, "(?i:xb)"),
            rule(9803, "(?i:xc)"),
            rule(9804, "(?i:xd)"),
        ]);
        let db = CompiledDatabase::compile(patterns, vec![], ScanMode::STREAM, false).unwrap();
        let restored = CompiledDatabase::deserialize(&db.serialize()).unwrap();
        let batch = |db: &CompiledDatabase| {
            db.0.groups
                .as_ref()
                .unwrap()
                .triggers
                .iter()
                .find(|t| t.literal() == b"edgekey")
                .unwrap()
                .filters
                >> 4
        };
        assert_eq!(batch(&scalar), 0);
        let mut input = vec![b' '; 4096 - 1 - 127 - b"edgekey".len()];
        input.extend_from_slice(b"edgekey");
        input.resize(4095, b'7');
        input.extend_from_slice(b"xa");
        let events = |db: &CompiledDatabase, cut: Option<usize>| {
            let mut scanner = db.scanner();
            let mut got = Vec::new();
            let mut emit = |id, from, to, flags| {
                got.push((id, from, to, flags));
                Scan::Continue
            };
            if let Some(cut) = cut {
                scanner.scan(&input[..cut], &mut emit);
                scanner = db.expand(&scanner.compress().unwrap()).unwrap();
                scanner.scan(&input[cut..], &mut emit);
            } else {
                // A single write crosses the writer's 4096-byte boundary.
                scanner.scan(&input, &mut emit);
            }
            scanner.finish(emit);
            got
        };
        let expected = events(&scalar, None);
        assert_eq!(expected.len(), 2);
        assert!(expected.iter().all(|e| e.2 == 4097));
        for db in [&db, &restored] {
            let index = batch(db);
            assert_ne!(index, 0);
            let groups = db.0.groups.as_ref().unwrap();
            assert_eq!(groups.pair_batches[usize::from(index) - 1].end, 129);
            for cut in [None, Some(4095), Some(4096), Some(4097)] {
                assert_eq!(events(db, cut), expected, "checkpoint at {cut:?}");
            }
        }
    }

    #[test]
    fn grouped_boundaries_and_checkpoints() {
        let patterns = rules();
        let input = data();
        let expected = reference(&patterns, &input);
        for mode in [ScanMode::STREAM, ScanMode::VECTORED] {
            let db = CompiledDatabase::compile(patterns.clone(), vec![], mode, false).unwrap();
            let groups = db.0.groups.as_ref().unwrap();
            assert!(groups.always.contains(&true));
            assert!(groups.inactive > 128);
            for n in [1, 7, 29, 64, 511, 512, 513, 4095, 4096, 4097, input.len()] {
                let mut actual = vec![];
                let mut emit = |id, f, t, flags| {
                    actual.push((id, f, t, flags));
                    Scan::Continue
                };
                let mut scanner = db.scanner();
                if mode == ScanMode::VECTORED {
                    scanner.scan_vectored(input.chunks(n), emit).unwrap();
                } else {
                    for (i, bytes) in input.chunks(n).enumerate() {
                        scanner.scan(bytes, &mut emit);
                        if i % 251 == 0 || n >= 29 {
                            scanner = db.expand(&scanner.compress().unwrap()).unwrap();
                        }
                    }
                    scanner.finish(emit);
                }
                actual.sort_unstable();
                assert_eq!(expected, actual, "{mode:?}, width {n}");
            }
            if mode == ScanMode::STREAM {
                let mut s = db.scanner();
                s.scan(&input[..4], |_, _, _, _| panic!("premature match"));
                assert!(matches!(
                    s.scan(&input[4..], |_, _, _, _| Scan::Terminate),
                    Scan::Terminate
                ));
                assert!(db.expand(&s.compress().unwrap()).unwrap().terminated());
            }
        }
    }

    #[test]
    fn trigger_history_is_per_stream() {
        let patterns = rules();
        let input = data();
        let expected = reference(&patterns, &input);
        let db = StreamingDatabase::new(patterns).unwrap();
        let worker = db.create_scanner().unwrap();
        let mut a = worker.open_stream().unwrap();
        let mut b = worker.open_stream().unwrap();
        let mut actual = vec![];
        let mut emit = |id, f, t, flags| {
            actual.push((id, f, t, flags));
            Scan::Continue
        };
        for bytes in input.chunks(17) {
            a.scan(bytes, &mut emit).unwrap();
            b.scan(b"?", |_, _, _, _| panic!("crossed streams"))
                .unwrap();
        }
        b.close(|_, _, _, _| panic!("crossed streams")).unwrap();
        a.close(emit).unwrap();
        actual.sort_unstable();
        assert_eq!(expected, actual);
    }
    #[test]
    fn recurring_chunks_with_different_interiors() {
        // Reuse the same sampled bytes to collide in the predictor.
        // The eager and lazy paths must both give the complete match set,
        // even when one stream switches paths in the middle of a match.
        let mut patterns = rules();
        for pattern in [
            r"\b[a-z0-9]{4,20}\b",
            r"[A-Z]{2,5}[0-9]+\b",
            r"[^a]+[a-c]$",
            r"(?m)^\d+$",
            r"\w{2,5}(?:-\w{1,8})+\b",
        ] {
            patterns.push(Pattern::new(
                pattern.as_bytes().to_vec(),
                Flag::empty(),
                Some(patterns.len() as u32),
            ));
        }
        let db = CompiledDatabase::compile(patterns.clone(), Vec::new(), ScanMode::STREAM, false)
            .unwrap();
        let mut input = vec![];
        let mut seed = 0x55a7u32;
        for i in 0..240 {
            let mut block = [b'x'; 64];
            let (prefix, suffix) = block.split_at_mut(36);
            for b in prefix[16..28].iter_mut().chain(&mut suffix[..20]) {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                let alphabet = b"abcdef020134XYZ-?!_\n\x00\xff";
                *b = alphabet[seed as usize % alphabet.len()];
            }
            if i % 3 == 0 {
                block[36..47].copy_from_slice(b"word105abc!");
            }
            if i % 5 == 0 {
                block[2] = i as u8;
            }
            if i % 7 == 0 {
                block[62..].copy_from_slice(b"4\n");
            }
            input.extend_from_slice(&block);
        }
        input.extend_from_slice(b"start--end\n");
        let expected = reference(&patterns, &input);
        let mut scanner = db.scanner();
        for width in [64, 64, 4096, 7, 63, 65, 512, 64] {
            scanner.reset();
            let mut actual = vec![];
            let mut emit = |id, from, to, flags| {
                actual.push((id, from, to, flags));
                Scan::Continue
            };
            for part in input.chunks(width) {
                scanner.scan(part, &mut emit);
            }
            scanner.finish(emit);
            actual.sort_unstable();
            assert!(
                actual == expected,
                "width {width}, {} events, expected {}",
                actual.len(),
                expected.len()
            );
        }
    }
}
