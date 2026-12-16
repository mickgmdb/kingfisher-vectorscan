//! Recognize single-position reports from the compiled graph, including
//! restored V2 tables. Independent one-byte word guards use the start
//! masks directly. General graphs still check assertions in LimEx.
pub(super) mod mixed;
mod queues;
mod small;
use super::{Limex, Look, ACCEPT, FINAL_LF, UTF8_BOUNDARY};
use crate::rust::report::{ClassRole, Index};
use crate::{Flag, Pattern};

#[derive(Clone, Debug)]
pub(super) struct Tables {
    ordinary: u64,
    boundary: u64,
    same: u64,
    utf8: u64,
    once: u64,
    pub(super) split: Box<[u8]>,
    pub(super) ascii: Option<Box<[u64; 128]>>,
}

// Count the distinct ASCII spellings of a Unicode class using
// the same weak-literal limit as the single-position case.
fn wide_unicode(pattern: &Pattern) -> bool {
    use regex_syntax::hir::{Class, HirKind};
    let Ok(hir) = crate::rust::parser::parse_info(&pattern.expression, pattern.flags) else {
        return false;
    };
    let HirKind::Class(Class::Unicode(class)) = hir.kind() else {
        return false;
    };
    let mut ascii = 0u128;
    for r in class.ranges().iter().take_while(|r| r.start().is_ascii()) {
        for byte in r.start() as u8..=r.end().min('\x7f') as u8 {
            ascii |= 1 << byte.to_ascii_uppercase();
        }
        if ascii.count_ones() > 20 {
            return true;
        }
    }
    false
}

impl Limex {
    pub(in crate::rust) fn order_classes(
        &mut self,
        patterns: &[Pattern],
        slots: &[usize],
        indices: &mut [Index],
        roots: Option<&super::selection::Roots>,
    ) -> bool {
        use ClassRole::*;
        const WORD: u32 = Look::WordAscii as u32;
        const NONWORD: u32 = Look::WordAsciiNegate as u32;
        const LINE: u32 = Look::EndLF as u32;
        if self.looks & (WORD | NONWORD | LINE | FINAL_LF) == 0
            || self.words.is_empty()
            || self.som
            || self.prefixes.is_some()
            || self.ends.len() != indices.len()
            || indices.len() != patterns.len()
            || self.guarded.iter().any(|e| e.dest & ACCEPT != 0)
            || patterns
                .iter()
                .zip(slots)
                .enumerate()
                .any(|(i, (p, &slot))| {
                    i != slot
                        || p.flags.intersects(
                            Flag::COMBINATION | Flag::SOM_LEFTMOST | Flag::PREFILTER | Flag::UCP,
                        )
                })
        {
            return false;
        }

        let (mut wide, mut word, mut line, mut dollar) = (false, false, false, false);
        let mut literal = 0;
        let mut initial = Vec::new();
        let mut sep = false;
        let mut start = 0;
        for (i, (&stop, index)) in self.ends.iter().zip(&mut *indices).enumerate() {
            let pos = start;
            start = stop;
            if stop != pos + 1 {
                // A folded Unicode class may also match a multibyte
                // scalar, e.g. the Kelvin sign in a caseless ASCII range.
                // Only project an ASCII root with an unconditional accept.
                if stop > pos
                    && patterns[i].flags.contains(Flag::UTF8)
                    && self.accept_guard(i) == Some(0)
                    && wide_unicode(&patterns[i])
                {
                    index.mark_class(Wide);
                    wide = true;
                }
                continue;
            }
            let w = pos / 64;
            let bit = 1 << (pos % 64);
            let mask = &self.words[w];
            if mask.exception & bit == 0 || mask.shift & bit != 0 {
                continue;
            }
            let [edge] = self.outgoing(pos) else { continue };
            if edge.dest != ACCEPT | i as u32 {
                continue;
            }
            let role = match edge.guard {
                0 => {
                    // ng_small_literal_set.cpp can enumerate at most
                    // twenty weak spellings, counting both cases once.
                    // Narrow classes may fire in the literal table.
                    let member = |b| self.reach(w, b) & bit != 0;
                    let many = (0..=u8::MAX)
                        .filter(|&b| {
                            member(b)
                                && (!b.is_ascii_lowercase() || !member(b.to_ascii_uppercase()))
                        })
                        .nth(20)
                        .is_some();
                    if !many {
                        if patterns[i].flags.contains(Flag::SINGLEMATCH) {
                            sep = true;
                            Narrow
                        } else if mask.stay & bit == 0 && {
                            if initial.is_empty() {
                                initial.resize(self.words.len(), 0u64);
                                self.collect_starts(None, &mut initial);
                            }
                            initial[w] & bit != 0
                        } {
                            literal += 1;
                            Literal
                        } else {
                            continue;
                        }
                    } else if mask.stay & bit != 0 {
                        // A one-position loop with an independent start
                        // accepts exactly the same ends as its class.
                        Run
                    } else {
                        wide = true;
                        Wide
                    }
                }
                WORD | NONWORD if mask.stay & bit == 0 => {
                    word = true;
                    Word
                }
                guard if guard == NONWORD | UTF8_BOUNDARY && mask.stay & bit == 0 => {
                    word = true;
                    Word
                }
                LINE => {
                    line = true;
                    Line
                }
                FINAL_LF => {
                    dollar = true;
                    Final
                }
                _ => continue,
            };
            index.mark_class(role);
        }
        if word && (literal != 0 || sep || wide) {
            self.plan_mixed(patterns, indices, roots);
        }
        // Only the mixed graph runs QUIET through ordinary delivery.
        // The direct class tables have no silent-report bit.
        if self.run_class.is_none() && patterns.iter().any(|p| p.flags.contains(Flag::QUIET)) {
            for index in indices {
                index.mark_class(Other);
            }
            return false;
        }
        if matches!(self.run_class.as_deref(), Some(super::fixed::Run::Mixed(_)))
            || wide && (word || line || dollar)
            || line && dollar
            || sep && word
        {
            if self.run_class.is_none() {
                if let Some(tables) = self.prepare_class_rows(patterns, indices) {
                    if tables.ascii.is_none() {
                        // Every start is in word zero. Reuse the reach map
                        // instead of retaining 256 separately filtered rows.
                        // The union preserves inactive roots on V2 reload.
                        self.first = self
                            .starts
                            .iter()
                            .flatten()
                            .fold(0, |bits, &(_, mask)| bits | mask);
                        self.starts = Vec::new();
                    }
                    self.run_class = Some(Box::new(super::fixed::Run::Classes(Box::new(tables))));
                }
            }
            return true;
        }
        for index in indices {
            index.mark_class(Other);
        }
        false
    }

    // In a one-word graph with one unconditional start per rule and
    // only trailing word guards, one transition can report two ends.
    // The current byte accepts plain classes. The previous byte's word
    // guards accept on the boundary with the current byte or at EOD.
    // Merge them before visiting the external IDs in declaration order.
    fn prepare_class_rows(&self, patterns: &[Pattern], indices: &[Index]) -> Option<Tables> {
        if self.starts.len() != 256 || !self.guarded.is_empty() || self.ends.len() > 64 {
            return None;
        }
        if self.words.len() != 1 || !self.ends.iter().copied().eq(1..=self.ends.len()) {
            return self.ascii_block(patterns, indices);
        }
        self.class_rows(patterns, indices, None)
    }

    // Unicode classes with multibyte alternatives can still have a
    // single ASCII position. Check every reachable ASCII start against
    // the graph before committing to the one-transition execution.
    #[inline(never)]
    fn ascii_block(&self, patterns: &[Pattern], indices: &[Index]) -> Option<Tables> {
        if !patterns.iter().all(|p| p.flags.contains(Flag::UTF8)) {
            return None;
        }
        let mut rows = [0u64; 128];
        let mut pos = [usize::MAX; 64];
        for (slot, row) in rows.iter_mut().zip(&self.starts) {
            for &(w, mut bits) in row {
                let word = &self.words[w];
                if bits & (!word.exception | word.shift | word.stay) != 0 {
                    return None;
                }
                while bits != 0 {
                    let p = w * 64 + bits.trailing_zeros() as usize;
                    bits &= bits - 1;
                    let [edge] = self.outgoing(p) else {
                        return None;
                    };
                    if edge.dest & ACCEPT == 0 {
                        return None;
                    }
                    let i = (edge.dest & !ACCEPT) as usize;
                    if pos[i] != usize::MAX && pos[i] != p {
                        return None;
                    }
                    pos[i] = p;
                    *slot |= 1 << i;
                }
            }
        }
        self.class_rows(patterns, indices, Some((&rows, &pos)))
    }

    fn class_rows(
        &self,
        patterns: &[Pattern],
        indices: &[Index],
        ascii: Option<(&[u64; 128], &[usize; 64])>,
    ) -> Option<Tables> {
        let mut ordinary = 0u64;
        let mut boundary = 0u64;
        let mut same = 0u64;
        let mut utf8 = 0u64;
        let mut once = 0u64;
        for (i, index) in indices.iter().enumerate() {
            let bit = 1u64 << i;
            if patterns[i].flags.contains(Flag::SINGLEMATCH) {
                once |= bit;
            }
            let pos = ascii.map_or(i, |(_, positions)| positions[i]);
            if pos == usize::MAX {
                return None;
            }
            if index.wide_class() {
                ordinary |= bit;
            } else if index.guarded_class() || ascii.is_some() {
                let [edge] = self.outgoing(pos) else {
                    return None;
                };
                if edge.guard == 0 {
                    let (rows, _) = ascii?;
                    (0..128usize)
                        .filter(|&b| {
                            rows[b] & bit != 0
                                && (!(b as u8).is_ascii_lowercase() || rows[b - 32] & bit == 0)
                        })
                        .nth(20)?;
                    ordinary |= bit;
                } else if edge.guard == Look::WordAscii as u32 {
                    boundary |= bit;
                } else if edge.guard == Look::WordAsciiNegate as u32 {
                    same |= bit;
                } else if edge.guard == Look::WordAsciiNegate as u32 | UTF8_BOUNDARY {
                    same |= bit;
                    utf8 |= bit;
                } else {
                    return None;
                }
            } else {
                return None;
            }
        }
        Some(Tables {
            ordinary,
            boundary,
            same,
            utf8,
            once,
            split: Box::default(),
            ascii: ascii.map(|(rows, _)| Box::new(*rows)),
        })
    }

    // Only advance over a scalar when each matching lead has a single
    // shift chain ending in the same class decision as its ASCII arm.
    // A branch, a longer match or an independent continuation start
    // requires the ordinary graph, starting back at the lead byte.
    #[inline(never)]
    fn scalar_classes(&self, input: &[u8], table: &Tables) -> Option<(usize, u64)> {
        let width = match input[0] {
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => return None,
        };
        let bytes = input.get(..width)?;
        std::str::from_utf8(bytes).ok()?;
        if bytes[1..]
            .iter()
            .any(|&b| !self.starts[b as usize].is_empty())
        {
            return None;
        }
        let mut hits = 0;
        for &(w, mut bits) in &self.starts[bytes[0] as usize] {
            'path: while bits != 0 {
                let mut pos = w * 64 + bits.trailing_zeros() as usize;
                bits &= bits - 1;
                for &byte in &bytes[1..] {
                    let word = &self.words[pos / 64];
                    let bit = 1 << (pos % 64);
                    if (word.shift & !(word.stay | word.exception)) & bit == 0 {
                        return None;
                    }
                    pos += 1;
                    if self.reach(pos / 64, byte) & (1 << (pos % 64)) == 0 {
                        continue 'path;
                    }
                }
                let word = &self.words[pos / 64];
                let bit = 1 << (pos % 64);
                if (word.exception & !(word.shift | word.stay)) & bit == 0 {
                    return None;
                }
                let [edge] = self.outgoing(pos) else {
                    return None;
                };
                if edge.dest & ACCEPT == 0 {
                    return None;
                }
                let group = 1u64 << (edge.dest & !ACCEPT);
                let guard = if group & table.ordinary != 0 {
                    0
                } else if group & table.boundary != 0 {
                    Look::WordAscii as u32
                } else if group & table.utf8 != 0 {
                    Look::WordAsciiNegate as u32 | UTF8_BOUNDARY
                } else {
                    Look::WordAsciiNegate as u32
                };
                if edge.guard != guard {
                    return None;
                }
                hits |= group;
            }
        }
        Some((width, hits))
    }

    pub(in crate::rust) fn class_block(
        &self,
        db: &crate::rust::Program,
        scratch: &mut crate::rust::Scratch,
        data: &[u8],
        report: &mut dyn FnMut(u32, u64, u64, u32) -> crate::Scan,
    ) -> Option<crate::Scan> {
        use crate::Scan;
        if let Some(state) = scratch.state.as_mut() {
            self.start_mixed(state, data.len());
        }
        let super::fixed::Run::Classes(table) = self.run_class.as_deref()? else {
            return None;
        };
        let Tables {
            ordinary,
            boundary,
            same,
            utf8,
            once,
            ref ascii,
            ..
        } = **table;
        let mut enabled = ordinary | boundary | same;
        let mut prior = 0;
        let mut left = false;
        let mut order = queues::Order::new(table, data);
        let mut emit = |candidates: u64, end: u64, enabled: u64| {
            let mut hits = candidates & enabled;
            if let Some(shared) = &db.shared {
                if let Some(order) = &mut order {
                    return order.emit(candidates, enabled, end, shared.sources(), report);
                }
                if hits == 0 {
                    return false;
                }
                if hits.is_power_of_two() {
                    let group = hits.trailing_zeros();
                    let to = end + ((ordinary >> group) & 1);
                    return matches!(
                        shared.deliver(group, |id| report(id, 0, to, 0)),
                        Scan::Terminate
                    );
                }
                for &(index, id) in shared.sources() {
                    if hits & (1 << index) != 0
                        && matches!(
                            report(id, 0, end + ((ordinary >> index) & 1), 0),
                            Scan::Terminate
                        )
                    {
                        return true;
                    }
                }
            } else {
                while hits != 0 {
                    let i = hits.trailing_zeros() as usize;
                    hits &= hits - 1;
                    let id = db.patterns[i].id.unwrap_or_default();
                    if matches!(
                        report(id, 0, end + ((ordinary >> i) & 1), 0),
                        Scan::Terminate
                    ) {
                        return true;
                    }
                }
            }
            false
        };
        let mut at = 0;
        while at < data.len() {
            let byte = data[at];
            let right = regex_syntax::is_word_byte(byte);
            let guard = if left != right {
                boundary
            } else if matches!(byte, 0x80..=0xbf) {
                same & !utf8
            } else {
                same
            };
            let current = match ascii {
                Some(rows) if byte.is_ascii() => rows[byte as usize],
                Some(_) => {
                    // No ASCII start has a consuming successor. Confirm
                    // the preceding guard against this byte, then pass
                    // the suffix to the graph if the scalar needs it.
                    let hits = prior & guard;
                    if hits != 0 && emit(hits, at as u64, enabled) {
                        return Some(Scan::Terminate);
                    }
                    enabled &= !(hits & once);
                    if let Some((width, current)) = self.scalar_classes(&data[at..], table) {
                        // The prior guard fired at the lead. A plain
                        // class can only accept at the final byte.
                        at += width;
                        let hits = current & ordinary;
                        if hits != 0 && emit(hits, at as u64 - 1, enabled) {
                            return Some(Scan::Terminate);
                        }
                        enabled &= !(hits & once);
                        if enabled == 0 {
                            return Some(Scan::Continue);
                        }
                        prior = current;
                        left = false;
                        continue;
                    }
                    let mut claimed = once & !enabled;
                    while claimed != 0 {
                        let i = claimed.trailing_zeros() as usize;
                        claimed &= claimed - 1;
                        scratch.last.claim(i, 0, Flag::SINGLEMATCH);
                    }
                    let mut resume = |id, _, to, _| {
                        if let Some(shared) = &db.shared {
                            shared.deliver(id, |external| report(external, 0, at as u64 + to, 0))
                        } else {
                            report(id, 0, at as u64 + to, 0)
                        }
                    };
                    return Some(db.execute(scratch, &data[at..], true, &mut resume));
                }
                None => self.first & self.reach(0, byte),
            };
            let hits = (current & ordinary) | (prior & guard);
            if hits != 0 {
                if emit(hits, at as u64, enabled) {
                    return Some(Scan::Terminate);
                }
                enabled &= !(hits & once);
                if enabled == 0 {
                    return Some(Scan::Continue);
                }
            }
            prior = current;
            left = right;
            at += 1;
        }
        let final_hits = prior & enabled & if left { boundary } else { same };
        Some(
            if final_hits != 0 && emit(final_hits, data.len() as u64, enabled) {
                Scan::Terminate
            } else {
                Scan::Continue
            },
        )
    }

    fn accept_guard(&self, i: usize) -> Option<u32> {
        let lo = if i == 0 { 0 } else { self.ends[i - 1] };
        let hi = self.ends[i];
        if hi - lo < 2 || hi - lo > 512 {
            return None;
        }
        let mut guard = None;
        for pos in lo..hi {
            if self.words[pos / 64].exception & (1 << (pos % 64)) == 0 {
                continue;
            }
            for edge in self.outgoing(pos) {
                if edge.dest & ACCEPT != 0 {
                    if guard.is_some_and(|g| g != edge.guard) {
                        return None;
                    }
                    guard = Some(edge.guard);
                }
            }
        }
        guard
    }
    // Unconditional one-byte starts are already filtered by byte and
    // ordered by position. Probe just this row when a trailing assertion
    // and ordinary class can report on the same native transition.
    pub(in crate::rust) fn visit_classes(
        &self,
        byte: u8,
        first: bool,
        indices: &[Index],
        range: std::ops::Range<usize>,
        len: usize,
        mut report: impl FnMut(usize) -> bool,
    ) -> bool {
        if range.is_empty() {
            return false;
        }
        let limit = range.end;
        let row = self
            .starts
            .get(byte as usize)
            .map_or(&[][..], Vec::as_slice);
        if first && !self.guarded.is_empty() {
            // A start-of-data class may share the first transition.
            // Walk both ordered sets only at this position. A guarded
            // root with any further condition must run in the graph.
            let mut anchors = self
                .guarded
                .iter()
                .filter(|e| e.guard == Look::Start as u32)
                .map(|e| e.dest as usize)
                .peekable();
            debug_assert_eq!(range, 0..indices.len());
            for (i, idx) in indices.iter().enumerate() {
                if !idx.project(true) {
                    continue;
                }
                let pos = self.ends[i] - 1;
                let w = pos / 64;
                let bit = 1 << (pos % 64);
                if self.reach(w, byte) & bit == 0 {
                    continue;
                }
                while anchors.next_if(|&p| p < pos).is_some() {}
                let root = row
                    .binary_search_by_key(&w, |&(word, _)| word)
                    .is_ok_and(|j| row[j].1 & bit != 0);
                if (root || anchors.peek() == Some(&pos)) && report(i) {
                    return true;
                }
            }
            return false;
        }
        let stop = self.ends[limit - 1];
        // A later guard on the same transition only adds the
        // positions between it and the preceding guard.
        let start = range.start.checked_sub(1).map_or(0, |i| self.ends[i]);
        let first_word = start / 64;
        let skip = if first_word == 0 {
            0
        } else {
            row.partition_point(|&(w, _)| w < first_word)
        };
        for &(word, mask) in &row[skip..] {
            if word * 64 >= stop {
                return false;
            }
            let mut bits = mask & self.words[word].exception & !self.words[word].shift;
            if word == first_word {
                bits &= u64::MAX << (start % 64);
            }
            while bits != 0 {
                let pos = word * 64 + bits.trailing_zeros() as usize;
                if pos >= stop {
                    return false;
                }
                bits &= bits - 1;
                let [edge] = self.outgoing(pos) else { continue };
                if edge.dest & ACCEPT == 0 {
                    continue;
                }
                let i = (edge.dest & !ACCEPT) as usize;
                if (indices[i].project(limit == indices.len())
                    || (indices[i].role() == ClassRole::Narrow
                        || indices[i].literal_class() && self.combined(len))
                        && indices
                            .get(limit)
                            .is_some_and(|next| next.role() == ClassRole::Word))
                    && report(i)
                {
                    return true;
                }
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use crate::rust::{report::Plan, BlockDatabase};
    use crate::{Flag, Pattern, Scan};

    #[test]
    fn mixed_first_stop_does_not_scan_a_quiet_tail() {
        let rules = [
            r"[a-z]",
            r"[A-Z]",
            r"[0-9]",
            r"x\B",
            r"^(?:[^0-9]*[0-9]){2}",
            r"word[a-z]{3,17}",
        ]
        .into_iter()
        .enumerate()
        .map(|(i, expr)| Pattern::new(expr.as_bytes().to_vec(), Flag::UTF8, Some(i as u32)))
        .collect();
        let db = BlockDatabase::new(rules).unwrap();
        let restored = BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
        for program in [&db, &restored] {
            let crate::rust::Engine::Limex(nfa) = &program.0.engine else {
                panic!("expected a position graph")
            };
            assert!(matches!(
                nfa.run_class.as_deref(),
                Some(super::super::fixed::Run::Mixed(_))
            ));
            let mut scanner = program.create_scanner().unwrap();
            let mut data = vec![b'.'; 1 << 18];
            for (first, expected) in [(b'8', 2), (b'z', 0), (b'F', 1)] {
                data[0] = first;
                let status = scanner
                    .scan(&data, |id, _, to, _| {
                        assert_eq!((id, to), (expected, 1));
                        Scan::Terminate
                    })
                    .unwrap();
                assert!(matches!(status, Scan::Terminate));
                assert!(scanner.scratch.state.as_ref().unwrap().offset <= 2);
            }
        }
    }

    #[test]
    fn stopping_at_a_guard_does_not_consume_the_quiet_tail() {
        let db = BlockDatabase::new(vec![
            Pattern::new(br"[A-Z]".to_vec(), Flag::empty(), Some(31)),
            Pattern::new(br"v\B".to_vec(), Flag::empty(), Some(12)),
            // Force the general graph instead of the one-word class block.
            Pattern::new(br"token[0-9]".to_vec(), Flag::empty(), Some(91)),
        ])
        .unwrap();
        assert!(matches!(db.0.reports, Plan::Classes));
        let restored = BlockDatabase::deserialize(&db.serialize().unwrap()).unwrap();
        let mut data = vec![b'.'; 65536];
        data[0] = b'v';
        for db in [&db, &restored] {
            let mut scanner = db.create_scanner().unwrap();
            for &next in b"aKaK" {
                data[1] = next;
                let mut seen = Vec::new();
                let status = scanner
                    .scan(&data, |id, _, to, _| {
                        seen.push((id, to));
                        if id == 12 {
                            Scan::Terminate
                        } else {
                            Scan::Continue
                        }
                    })
                    .unwrap();
                assert!(matches!(status, Scan::Terminate));
                if next == b'K' {
                    assert_eq!(seen, [(31, 2), (12, 1)]);
                } else {
                    assert_eq!(seen, [(12, 1)]);
                }
                assert!((1..=2).contains(&scanner.scratch.state.as_ref().unwrap().offset));
            }
        }
    }

    #[test]
    fn exhausted_guard_does_not_move_a_later_run_ahead_of_the_current_byte() {
        for flags in [Flag::SINGLEMATCH, Flag::SINGLEMATCH | Flag::UTF8] {
            let bank = [r"[\x01-\x7f]", r"[A-Z]+", r"[a-z]\B", r"\bv"]
                .iter()
                .enumerate()
                .map(|(i, e)| Pattern::new(e.as_bytes().to_vec(), flags, Some(i as u32)))
                .collect();
            let db = BlockDatabase::new(bank).unwrap();
            let mut scanner = db.create_scanner().unwrap();
            let mut seen = Vec::new();
            let status = scanner
                .scan(b"ra vQ", |id, _, to, _| {
                    seen.push((id, to));
                    Scan::Continue
                })
                .unwrap();
            assert!(matches!(status, Scan::Continue));
            assert_eq!(seen, [(0, 1), (2, 1), (3, 4), (1, 5)]);
        }
    }

    #[test]
    fn interleaved_duplicate_classes_preserve_ids_stops_and_offsets() {
        use crate::rust::CompiledDatabase;
        use crate::ScanMode;
        for flags in [Flag::empty(), Flag::SINGLEMATCH, Flag::UTF8] {
            // Repeated expressions share an inner group at 16 rules.
            let rules = (0..32)
                .map(|i| {
                    let expression = if i % 2 == 0 { r"[A-Z]" } else { r"A\B" };
                    Pattern::new(expression.as_bytes().to_vec(), flags, Some(90 - i))
                })
                .collect();
            let db = CompiledDatabase::compile(rules, vec![], ScanMode::BLOCK, false).unwrap();
            assert!(db.0.shared.is_some());
            let restored = CompiledDatabase::deserialize(&db.serialize()).unwrap();
            let mut wanted = (0..32).step_by(2).map(|i| (90 - i, 1)).collect::<Vec<_>>();
            wanted.extend(
                (0..32)
                    .filter(|i| i % 2 != 0 || !flags.contains(Flag::SINGLEMATCH))
                    .map(|i| (90 - i, 2 - i as u64 % 2)),
            );
            for program in [&db, &restored] {
                let mut scanner = program.scanner();
                for k in 1..=wanted.len() + 1 {
                    let mut events = Vec::new();
                    let status = scanner.scan(b"AA", |id, from, to, flags| {
                        assert_eq!((from, flags), (0, 0));
                        events.push((id, to));
                        if events.len() == k {
                            Scan::Terminate
                        } else {
                            Scan::Continue
                        }
                    });
                    assert_eq!(events, wanted[..k.min(wanted.len())]);
                    assert_eq!(scanner.offset(), 2);
                    let stopped = k <= wanted.len();
                    assert_eq!(matches!(status, Scan::Terminate), stopped);
                    assert_eq!(scanner.terminated(), stopped);
                    let finish = scanner.finish(|_, _, _, _| panic!("duplicate block callback"));
                    assert_eq!(matches!(finish, Scan::Terminate), stopped);
                    assert_eq!(scanner.offset(), 2);
                }
            }
        }
    }

    #[test]
    fn class_reports_across_unicode_scalars_preserve_stops_and_byte_offsets() {
        use crate::rust::CompiledDatabase;
        use crate::ScanMode;
        for count in [4, 20] {
            for flags in [Flag::UTF8, Flag::UTF8 | Flag::SINGLEMATCH] {
                let rules = (0..count)
                    .map(|i| {
                        let expr = [r"[A-Z]", r"A\B", r"\S\B", r"\S"][i % 4];
                        Pattern::new(expr.as_bytes().to_vec(), flags, Some(90 - i as u32))
                    })
                    .collect();
                let db = CompiledDatabase::compile(rules, vec![], ScanMode::BLOCK, false).unwrap();
                assert_eq!(db.0.shared.is_some(), count == 20);
                let bytes = db.serialize();
                // A shared bank stores source. The small bank reloads
                // the compiled program and derives its class masks anew.
                let version = if count == 4 { 2u32 } else { 1u32 };
                assert_eq!(&bytes[4..8], &version.to_le_bytes());
                let restored = CompiledDatabase::deserialize(&bytes).unwrap();
                for (input, transitions) in [
                    ("éAA", &[[0, 0, 0, 2], [3, 0, 0, 3], [4, 3, 3, 4]][..]),
                    (
                        "AAéAZ",
                        &[
                            [1, 0, 0, 1],
                            [2, 1, 1, 2],
                            [0, 0, 0, 4],
                            [5, 0, 0, 5],
                            [6, 5, 5, 6],
                        ],
                    ),
                    (
                        "A💧₿!",
                        &[
                            [1, 0, 0, 1],
                            [0, 0, 0, 5],
                            [0, 0, 5, 0],
                            [0, 0, 0, 8],
                            [0, 0, 8, 9],
                            [0, 0, 9, 0],
                        ],
                    ),
                ] {
                    let mut wanted = Vec::new();
                    let mut spent = [false; 20];
                    for ends in transitions {
                        for i in 0..count {
                            let to = ends[i % 4];
                            if to != 0 && !spent[i] {
                                wanted.push((90 - i as u32, to));
                                spent[i] = flags.contains(Flag::SINGLEMATCH);
                            }
                        }
                    }
                    for program in [&db, &restored] {
                        let mut scanner = program.scanner();
                        for k in 1..=wanted.len() + 1 {
                            let mut seen = Vec::new();
                            let status = scanner.scan(input.as_bytes(), |id, from, to, f| {
                                assert_eq!((from, f), (0, 0));
                                seen.push((id, to));
                                if seen.len() == k {
                                    Scan::Terminate
                                } else {
                                    Scan::Continue
                                }
                            });
                            assert_eq!(
                                seen,
                                wanted[..k.min(wanted.len())],
                                "{input} {flags:?} {count}"
                            );
                            assert_eq!(matches!(status, Scan::Terminate), k <= wanted.len());
                            assert_eq!(scanner.offset(), input.len() as u64);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn one_word_classes_keep_their_initial_mask_across_reload() {
        use crate::rust::Engine;
        for count in [2, 15, 64] {
            let rules = (0..count)
                .map(|i| {
                    // Distinct classes avoid folding the bank into a shared V1 program.
                    let expr = if i == 0 {
                        r"A\B".to_string()
                    } else {
                        format!(r"[A-Z\x{:02x}]", 127 + i)
                    };
                    Pattern::new(expr.into_bytes(), Flag::empty(), Some(i))
                })
                .collect();
            let db = BlockDatabase::new(rules).unwrap();
            let image = db.serialize().unwrap();
            assert_eq!(&image[4..8], &2u32.to_le_bytes());
            let restored = BlockDatabase::deserialize(&image).unwrap();
            assert_eq!(image, restored.serialize().unwrap());
            for program in [&db, &restored] {
                let Engine::Limex(nfa) = &program.0.engine else {
                    panic!("expected a class graph")
                };
                assert_eq!(nfa.starts.capacity(), 0);
                assert_eq!(nfa.first, u64::MAX >> (64 - count));
                let mut worker = program.create_scanner().unwrap();
                for byte in [b'A', 0x80, 0x81, 0xbe, 0xbf] {
                    let mut hits = Vec::new();
                    worker
                        .scan(&[byte, b'z'], |id, _, to, _| {
                            assert_eq!(to, 1);
                            hits.push(id);
                            Scan::Continue
                        })
                        .unwrap();
                    let mut expected: Vec<_> = (1..count)
                        .filter(|&i| byte == b'A' || byte as u32 == 127 + i)
                        .collect();
                    if byte == b'A' {
                        expected.push(0);
                    }
                    assert_eq!(hits, expected);
                }
            }
        }
    }
}
