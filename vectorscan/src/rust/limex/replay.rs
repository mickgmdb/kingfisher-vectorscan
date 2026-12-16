//! Rose suffix merging for terminal multiline assertions. In native
//! nfa/limex_compile.cpp::buildAccepts an accept wins over acceptEod on
//! the same position. Direct Rose reports and unmerged DFA suffixes can
//! instead produce the same final-newline endpoint again at stream close.
//!
//! Project the triggered suffixes from the compiled position graph so
//! compilation and snapshot loading agree. The merge tests follow
//! rose/rose_build_merge.cpp, nfagraph/ng_small_literal_set.cpp and
//! nfagraph/ng_literal_decorated.cpp and nfagraph/ng_utf8.cpp.
//! Copyright (c) 2015-2020 Intel Corporation.
//! See LICENSE-VECTORSCAN (BSD-3-Clause).
use super::{prefix::LiteralWord, selection::Roots, Edge, Limex, Look, ACCEPT, SOM};

mod cuts;

// Each merged suffix graph shares the four distinguished NFA vertices.
// Separate the acyclic and cyclic groups as in mergeAcyclicSuffixes and
// mergeSmallSuffixes. Only accelerable cycles consume accelerator slots.
const GROUP_SIZE: usize = 200;
// rose/rose_internal.h, grey.cpp and nfagraph/ng_repeat.cpp.
const MAX_DELAY: usize = 31;
const MIN_HEAD: usize = 3;
// Raw LimEx positions in the disjoint UTF-8 paths for one scalar.
const UNIT: usize = 1 + 2 + 4 * 3 + 3 * 4;
const MIN_SUFFIX_LEN: usize = 6; // nfagraph/ng_violet.cpp
const MAX_MASK_WIDTH: usize = 32;
const DFA_STATE_LIMIT: usize = 1024;
const MIN_BOUNDED_REPEAT: usize = 32;
const MAX_VERTICES: usize = 128;
const MAX_ACCEL: usize = 8;
const MAX_CYCLIC_VERTICES: usize = 32;
const MAX_DECORATED_PATHS: usize = 10;
const MAX_LITERAL_SET_SIZE: usize = 30;

enum PriorPivot {
    None,
    Ambiguous,
    Literal { start: usize, gap: usize },
}

struct Suffix {
    report: usize,
    alias: Option<usize>,
    // The last bytes and their case masks distinguish different
    // literal triggers. Treat equal short keys conservatively.
    key: [u16; 8],
    trigger: usize,
    direct_role: bool,
    leading: bool,
    // An alternative or earlier literal can change the final split.
    competing_head: bool,
    width: usize,
    accelerated: bool,
}

#[derive(Default)]
struct ChainBudget {
    through: usize,
    accelerators: usize,
    interior: bool,
}

impl ChainBudget {
    // rose_build_merge.cpp::mergeSuffixes can skip a candidate that
    // would exceed the accelerator limit, then continue merging the
    // remaining suffixes. Bound all possible preceding accelerators
    // once in report order, plus those in this candidate's suffix.
    fn fits(&mut self, graph: &Limex, suffix: &Suffix) -> bool {
        self.interior |= !suffix.leading;
        let count = |from, to| {
            (from..to)
                .filter(|&p| graph.lf_accelerable(p))
                .take(MAX_ACCEL + 1)
                .count()
        };
        let i = suffix.report;
        let base = if i == 0 { 0 } else { graph.ends[i - 1] };
        if self.accelerators < MAX_ACCEL {
            self.accelerators += count(self.through, base);
        }
        // The next candidate must pay for this suffix and for any
        // unresolved roles between the two cuts. Positions before
        // this trigger belong to its leftfix.
        self.through = suffix.trigger + 1;
        self.accelerators < MAX_ACCEL
            && self.accelerators + count(suffix.trigger + 1, graph.ends[i]) <= MAX_ACCEL
    }
}

fn merge(paths: &mut [u8], group: &[Suffix], deferred: u8, preserve_last: bool) -> usize {
    let mut uncertain = usize::MAX;
    for chunk in group.chunks(GROUP_SIZE) {
        let mut remaining = chunk;
        while let Some(first) = remaining.first() {
            let mut vertices = 4;
            let mut accel = 0;
            let mut count = 0;
            let mut distinct = false;
            for s in remaining {
                // Each branch contributes its byte positions and a trailing LF.
                vertices += s.width + 1;
                accel += usize::from(s.accelerated);
                count += 1;
                distinct |= first.key != s.key && (first.alias.is_none() || first.alias != s.alias);
                if vertices >= MAX_VERTICES || accel >= MAX_ACCEL {
                    break;
                }
            }
            let (merged, rest) = remaining.split_at(count);
            if preserve_last && rest.is_empty() {
                uncertain = if merged.len() < chunk.len() {
                    first.report
                } else {
                    group.last().map_or(usize::MAX, |last| last.report)
                };
            }
            if distinct {
                for s in merged {
                    if preserve_last && group.last().is_some_and(|last| last.report == s.report) {
                        continue;
                    }
                    // Keep per-write assertion rechecks for aliased IDs.
                    paths[s.report] = deferred;
                }
            }
            remaining = rest;
        }
    }
    uncertain
}

#[derive(Default)]
struct Tail {
    cyclic: bool,
    accelerated: bool,
    direct: bool,
    paths: usize,
    spellings: usize,
    pruned: bool,
}

impl Limex {
    fn lf_edges(&self, pos: usize) -> &[Edge] {
        if self.words[pos / 64].exception & (1 << (pos % 64)) == 0 {
            &[]
        } else {
            self.outgoing(pos)
        }
    }

    // UTF-8 case folding can add multibyte alternatives to a
    // repeated ASCII class. All complete spellings must share the
    // same exit and loop back to exactly the same initial positions.
    // At the end of the expression the exit is a guarded accept. In
    // a literal chain it is the first position of the next run.
    fn lf_class_loop(
        &self,
        report: Option<usize>,
        trigger: usize,
        first: usize,
        end: usize,
    ) -> bool {
        if first >= end
            || end - first + 5 > MAX_CYCLIC_VERTICES
            || self.words[first / 64].stay & (1 << (first % 64)) == 0
        {
            return false;
        }
        let bit = |p: usize| {
            if (first..end).contains(&p) {
                1u32 << (p - first)
            } else {
                0
            }
        };
        let starts = |p: usize| {
            let w = &self.words[p / 64];
            let mut mask = 0;
            if w.shift & (1 << (p % 64)) != 0 {
                mask |= bit(p + 1);
            }
            if w.stay & (1 << (p % 64)) != 0 {
                mask |= bit(p);
            }
            mask
        };
        let exit = match report {
            Some(i) => Edge {
                dest: ACCEPT | i as u32,
                guard: Look::EndLF as u32,
            },
            None => Edge {
                dest: end as u32,
                guard: 0,
            },
        };
        let mut heads = starts(trigger);
        if self.lf_edges(trigger).len() > MAX_CYCLIC_VERTICES {
            return false;
        }
        for edge in self.lf_edges(trigger) {
            if edge.guard == 0 && bit(edge.dest as usize) != 0 {
                heads |= bit(edge.dest as usize);
            } else if report.is_none() && *edge != exit {
                // A leading trigger can also bypass the entire
                // gap, but cannot jump into a later literal.
                return false;
            }
        }
        if heads & 1 == 0 {
            return false;
        }
        for p in first..end {
            let mut accepts = p + 1 == end && self.words[p / 64].shift & (1 << (p % 64)) != 0;
            if accepts && report.is_some() {
                return false;
            }
            let mut next = starts(p);
            let edges = self.lf_edges(p);
            if edges.len() > MAX_CYCLIC_VERTICES {
                return false;
            }
            if !accepts && edges.is_empty() && next != 0 && next & heads == 0 {
                continue;
            }
            for edge in edges {
                if *edge == exit {
                    accepts = true;
                } else if edge.guard == 0 && bit(edge.dest as usize) != 0 {
                    next |= bit(edge.dest as usize);
                } else {
                    return false;
                }
            }
            if !accepts || next != heads {
                return false;
            }
        }
        true
    }

    // Restrict the position graph to a single triggered role. Count
    // accepting paths through diamonds without expanding their strings.
    fn lf_tail(
        &self,
        report: usize,
        trigger: usize,
        end: usize,
        allow_cycles: bool,
        contracted: usize,
    ) -> Option<Tail> {
        if end - trigger + 4 >= MAX_VERTICES {
            return None;
        }
        let dot = contracted != 0;
        let mut counts = [0u8; MAX_VERTICES];
        counts[0] = 1;
        let mut strings = [0u8; MAX_VERTICES];
        strings[0] = 1;
        let mut out = Tail::default();
        for pos in trigger..end {
            let paths = counts[pos - trigger];
            if paths == 0 {
                return None;
            }
            let word = &self.words[pos / 64];
            let bit = 1 << (pos % 64);
            let has = |b| self.reach(pos / 64, b) & bit != 0;
            if word.stay & bit != 0 {
                if pos == trigger {
                    return None;
                }
                out.cyclic = true;
                out.accelerated |= (0..=255).filter(|&b| !has(b)).take(2).count() <= 1;
            }
            // Count spellings as well as paths. A pair of ASCII case
            // variants at a position contributes one folded spelling.
            // Cyclic suffixes cannot become small literal sets.
            let multiplicity = if pos == trigger
                || out.cyclic
                || usize::from(strings[pos - trigger]) > MAX_LITERAL_SET_SIZE
            {
                1
            } else {
                (0..=255u8)
                    .filter(|&b| {
                        has(b) && (!b.is_ascii_lowercase() || !has(b.to_ascii_uppercase()))
                    })
                    .take(MAX_LITERAL_SET_SIZE + 1)
                    .count() as u8
            };
            let spellings = strings[pos - trigger].saturating_mul(multiplicity);
            let mut add = |dest: usize| {
                if !(pos + 1..end).contains(&dest) {
                    return None;
                }
                strings[dest - trigger] = strings[dest - trigger].saturating_add(spellings);
                counts[dest - trigger] = counts[dest - trigger].saturating_add(paths);
                Some(())
            };
            if word.shift & bit != 0 {
                add(pos + 1)?;
            }
            let edges = self.lf_edges(pos);
            // Reject repeated arcs before interning a candidate from a
            // snapshot. A simple suffix has no more arcs per position
            // than there are possible destinations.
            if edges.len() > MAX_VERTICES {
                return None;
            }
            for edge in edges {
                if edge.dest & ACCEPT == 0 {
                    if edge.guard != 0 {
                        return None;
                    }
                    let dest = edge.dest as usize;
                    // Complete scalar loops have already been
                    // verified and charged once. Other backedges must
                    // stay strictly inside the triggered suffix. Its
                    // forward edges still have to reach every position.
                    if dot && pos <= trigger + UNIT && dest > trigger && dest <= pos {
                        continue;
                    }
                    if allow_cycles && trigger < dest && dest <= pos {
                        out.cyclic = true;
                        continue;
                    }
                    add(dest)?;
                } else {
                    if edge.dest != (ACCEPT | report as u32)
                        || edge.guard & !(Look::WordAscii as u32) != Look::EndLF as u32
                    {
                        return None;
                    }
                    if edge.guard & Look::WordAscii as u32 != 0
                        && !(0..=127u8).any(|b| (b.is_ascii_alphanumeric() || b == b'_') && has(b))
                    {
                        // The assertion before LF needs a word byte.
                        // A nullable final class containing no word bytes
                        // leaves only the direct path to the assertion.
                        if out.direct && pos == trigger + 1 && pos + 1 == end && edges.len() == 1 {
                            out.cyclic = false;
                            out.accelerated = false;
                            out.pruned = true;
                            return Some(out);
                        }
                        return None;
                    }
                    out.spellings += usize::from(spellings);
                    if pos == trigger {
                        out.direct = true;
                    } else {
                        out.paths += usize::from(paths);
                    }
                }
            }
        }
        if out.cyclic && end - trigger + 4 > MAX_CYCLIC_VERTICES + contracted * (UNIT - 1) {
            return None;
        }
        Some(out)
    }

    // ng_utf8.cpp::utf8DotRestoration contracts the cycle for a Unicode
    // dot into a byte self-loop. A bounded scalar instead retains the
    // seven positions of its equivalence-reduced UTF-8 graph.
    fn lf_scalars(
        &self,
        report: Option<usize>,
        trigger: usize,
        end: usize,
        allow_multiple: bool,
    ) -> Option<(usize, Tail)> {
        // For an internal loop, each complete scalar must
        // have the same exits into the next literal set.
        const NATIVE_WIDTH: usize = 7; // ASCII, three leading and three continuation positions.
        let bytes = end - trigger - 1;
        if bytes < UNIT {
            return None;
        }
        // An alternative repeat can precede or follow the scalar.
        // Keep its vertices separate from the contracted dot.
        let extra = bytes % UNIT;
        // A short head can expose the one-scalar branch as a
        // separate literal mask and keep its direct report.
        if extra > 1 && !allow_multiple {
            return None;
        }
        let sibling = if extra == 0 {
            end..end
        } else if self.lf_class_loop(Some(report?), trigger, end - extra, end) {
            end - extra..end
        } else if self.lf_class_loop(Some(report?), trigger, trigger + 1, trigger + 1 + extra) {
            trigger + 1..trigger + 1 + extra
        } else {
            return None;
        };
        let units = bytes / UNIT;
        let first = if sibling.start == trigger + 1 {
            sibling.end
        } else {
            trigger + 1
        };
        let end = if sibling.end == end {
            sibling.start
        } else {
            end
        };
        let start_byte = |p: usize, b: u8| self.reach(p / 64, b) & (1 << (p % 64)) != 0;
        let cyclic = self.words[first / 64].stay & (1 << (first % 64)) != 0;
        if cyclic && units != 1 {
            return None;
        }
        let width = (if cyclic { 1 } else { units * NATIVE_WIDTH }) + extra;
        if !sibling.is_empty() && width + 5 > MAX_CYCLIC_VERTICES {
            return None;
        }
        if width + 5 >= MAX_VERTICES {
            return None;
        }
        if (!cyclic && !start_byte(first, b' ')) || start_byte(first, 128) {
            return None;
        }
        // Paths are built backwards and then numbered in input order.
        let sequences =
            regex_syntax::utf8::Utf8Sequences::new('\u{80}', char::MAX).collect::<Vec<_>>();
        let mut heads = 1u32;
        let mut tails = 1u32;
        let mut ranges = Vec::with_capacity(UNIT - 1);
        for seq in sequences.iter().rev() {
            if ranges.len() + seq.as_slice().len() >= UNIT {
                return None;
            }
            heads |= 1 << (ranges.len() + 1);
            ranges.extend_from_slice(seq.as_slice());
            tails |= 1 << ranges.len();
        }
        if ranges.len() + 1 != UNIT {
            return None;
        }
        // expandCyclic in ng_utf8.cpp permits an ASCII self-loop
        // with one excluded byte other than LF. The restriction
        // survives contraction and still constrains interior cuts.
        let excluded = (0..=127).find(|&b| !start_byte(first, b));
        if !cyclic && excluded.is_some_and(|b| b != b'\n') {
            return None;
        }
        let mut direct = false;
        let mut outside = None;
        for p in std::iter::once(trigger).chain(first..end) {
            let lane = (p + UNIT - first) % UNIT;
            let word = &self.words[p / 64];
            let bit = 1 << (p % 64);
            let edges = self.lf_edges(p);
            if p > trigger {
                if lane == 0 {
                    if (0..=255).any(|b| start_byte(p, b) != (b < 128 && Some(b) != excluded)) {
                        return None;
                    }
                } else {
                    let r = &ranges[lane - 1];
                    if (0..=255).any(|b| start_byte(p, b) != (r.start..=r.end).contains(&b)) {
                        return None;
                    }
                }
                if tails & (1 << lane) == 0 {
                    if word.shift & bit == 0 || word.stay & bit != 0 || !edges.is_empty() {
                        return None;
                    }
                    continue;
                }
            }
            // A complete scalar may only enter the next scalar, loop
            // over this one or accept at the terminal LF. Require all
            // alternative heads so that a partial class cannot qualify.
            let next = if cyclic || p == trigger {
                first
            } else {
                p + UNIT - lane
            };
            let mut dests = 0;
            let mut exit = 0u32;
            let mut add = |dest: usize| {
                if report.is_none() && dest >= end {
                    if dest - end >= MAX_MASK_WIDTH || dest != end && !allow_multiple {
                        return None;
                    }
                    exit |= 1 << (dest - end);
                    return Some(());
                }
                if p == trigger && sibling.contains(&dest) {
                    return Some(());
                }
                if !(next..next + UNIT).contains(&dest) || dest >= end {
                    return None;
                }
                dests |= 1 << (dest - next);
                Some(())
            };
            if word.shift & bit != 0 {
                add(p + 1)?;
            }
            if word.stay & bit != 0 {
                add(p)?;
            }
            let mut accepts = false;
            if edges.len()
                > sequences.len() + 2 + extra + usize::from(report.is_none()) * MAX_MASK_WIDTH
            {
                return None;
            }
            for edge in edges {
                if edge.guard == 0 {
                    add(edge.dest as usize)?;
                } else if edge.guard == Look::EndLF as u32 && edge.dest == (ACCEPT | report? as u32)
                {
                    accepts = true;
                } else {
                    return None;
                }
            }
            if exit != 0 {
                if exit & 1 == 0 || outside.replace(exit).is_some_and(|old| old != exit) {
                    return None;
                }
                accepts = true;
            }
            let expected = if next == end { 0 } else { heads };
            if dests != expected || (next == end || (cyclic && p != trigger)) && !accepts {
                return None;
            }
            direct |= p == trigger && accepts;
        }
        // Every scalar already exceeds both decorated mask limits.
        Some((
            width,
            Tail {
                cyclic: cyclic || !sibling.is_empty(),
                accelerated: cyclic
                    || (!sibling.is_empty() && {
                        let p = sibling.start;
                        (0..=255).filter(|&b| !start_byte(p, b)).take(2).count() <= 1
                    }),
                direct,
                paths: MAX_DECORATED_PATHS + 1,
                spellings: MAX_LITERAL_SET_SIZE + 1,
                pruned: false,
            },
        ))
    }

    fn suffix_key(
        &self,
        first: usize,
        last: usize,
        literals: &mut LiteralWord,
        ascii_only: bool,
    ) -> Option<[u16; 8]> {
        let mut key = [0u16; 8];
        let mut offset = 0;
        for p in (first..=last).rev() {
            let (b, fold) = literals.get(self, p)?;
            if ascii_only && !b.is_ascii() {
                continue;
            }
            key[offset] = u16::from(b) | ((1 + u16::from(fold)) << 8);
            offset += 1;
            if offset == key.len() {
                break;
            }
        }
        Some(key)
    }

    // ng_literal_analysis.cpp::scoreLiteral. The length contribution
    // is 3/4, and distinct bytes provide the remaining 1/4. Scale by
    // 32 so each folded byte contributes 21 instead of 24 points.
    fn split_score(&self, first: usize, end: usize, literals: &mut LiteralWord) -> Option<usize> {
        if end - first > MAX_MASK_WIDTH {
            return None;
        }
        let mut seen = [false; 256];
        let mut score = 0;
        let mut distinct = 0;
        for p in first..end {
            let (b, fold) = literals.get(self, p)?;
            score += if fold { 21 } else { 24 };
            if !seen[b as usize] {
                distinct += 1;
                seen[b as usize] = true;
            }
        }
        (distinct > 1).then_some(score + 8 * distinct)
    }

    // A nonterminal scalar loop returns to all its heads and has
    // common exits into the next literal. Only an unrestricted
    // nullable loop can be bypassed by a clean split.
    fn dot_gap(&self, trigger: usize, end: usize) -> Option<bool> {
        let (direct, excluded) = self.loop_gap(trigger, end, false)?;
        Some(direct && excluded.is_none())
    }

    // Alternative literal starts can follow the same complete scalar.
    fn loop_gap(&self, trigger: usize, end: usize, multiple: bool) -> Option<(bool, Option<u8>)> {
        if trigger + UNIT + 1 >= end
            || self.words[(trigger + 1) / 64].stay & (1 << ((trigger + 1) % 64)) == 0
        {
            return None;
        }
        let (width, tail) = self.lf_scalars(None, trigger, trigger + UNIT + 1, multiple)?;
        let p = trigger + 1;
        let excluded = (0..=127).find(|&b| self.reach(p / 64, b) & (1 << (p % 64)) == 0);
        (width == 1 && tail.cyclic).then_some((tail.direct, excluded))
    }

    fn leading_suffix(
        &self,
        report: usize,
        base: usize,
        gap: usize,
        literals: &mut LiteralWord,
    ) -> Option<(bool, Suffix)> {
        let trigger = gap - 1;
        let end = self.ends[report];
        let dot = self.loop_gap(trigger, end, true).is_some();
        let tail = self.lf_tail(report, trigger, end, false, usize::from(dot))?;
        if !tail.cyclic {
            return None;
        }
        Some((
            true,
            Suffix {
                report,
                alias: None,
                key: self.suffix_key(base, trigger, literals, false)?,
                trigger,
                direct_role: false,
                leading: true,
                competing_head: false,
                width: end - gap - usize::from(dot) * (UNIT - 1),
                accelerated: tail.accelerated || dot,
            },
        ))
    }

    // ng_literal_decorated.cpp::findPaths counts fixed-width paths.
    // ng_small_literal_set.cpp::findLiterals expands each class into
    // spellings, folding ASCII case pairs. Propagate both counts up to
    // the trigger. We only need the two small thresholds, so saturate
    // instead of materializing a potentially exponential literal set.
    fn prefix_budget(
        &self,
        base: usize,
        trigger: usize,
        starts: &[u64],
        asserted: &[u64],
        guard: u32,
        cache: &mut LiteralWord,
    ) -> Option<(usize, usize)> {
        if trigger - base >= MAX_VERTICES || guard.count_ones() > 1 {
            return None;
        }
        let mut paths = [0u8; MAX_VERTICES];
        let mut literals = [0u8; MAX_VERTICES];
        for p in base..=trigger {
            let bit = 1 << (p % 64);
            let word = &self.words[p / 64];
            let has = |b| self.reach(p / 64, b) & bit != 0;
            if word.stay & bit != 0 {
                return None;
            }
            let i = p - base;
            // A floating start subsumes an anchored one. Otherwise a
            // multiline start has both a preceding LF and an absolute
            // start path. A word boundary needs a preceding class and
            // can start at offset zero only before a word character.
            let (incoming, spellings) = if starts[p / 64] & bit != 0 {
                (1, 1)
            } else if asserted[p / 64] & bit == 0 {
                (0, 0)
            } else if guard == Look::Start as u32 {
                (1, 1)
            } else if guard == Look::StartLF as u32 {
                (2, 2)
            } else if guard == Look::WordAscii as u32 {
                let word = (0..=127u8).any(|b| (b.is_ascii_alphanumeric() || b == b'_') && has(b));
                (1 + u8::from(word), u8::MAX)
            } else {
                return None;
            };
            let ways = paths[i].saturating_add(incoming);
            if ways == 0 {
                return None;
            }
            let variants = if cache.get(self, p).is_some() {
                1
            } else {
                (0..=255u8)
                    .filter(|&b| {
                        has(b) && (!b.is_ascii_lowercase() || !has(b.to_ascii_uppercase()))
                    })
                    .take(MAX_LITERAL_SET_SIZE + 1)
                    .count() as u8
            };
            let strings = literals[i]
                .saturating_add(spellings)
                .saturating_mul(variants);
            if p == trigger {
                return Some((usize::from(ways), usize::from(strings)));
            }
            let mut advance = |dest: usize| {
                if !(p + 1..=trigger).contains(&dest) {
                    return None;
                }
                paths[dest - base] = paths[dest - base].saturating_add(ways);
                literals[dest - base] = literals[dest - base].saturating_add(strings);
                Some(())
            };
            if word.shift & bit != 0 {
                advance(p + 1)?;
            }
            let edges = self.lf_edges(p);
            if edges.len() > MAX_VERTICES {
                return None;
            }
            for edge in edges {
                if edge.guard != 0 {
                    return None;
                }
                advance(edge.dest as usize)?;
            }
        }
        None
    }

    // ng_equivalence.cpp and ng_redundancy.cpp::doDiamondMergePass
    // fold two literal arms differing in just one byte into a single
    // class. Check identical predecessors and exits, including both
    // kinds of starts and the implicit forward shifts.
    fn folded_arms(
        &self,
        prefix: std::ops::Range<usize>,
        b: usize,
        trigger: usize,
        roots: [&[u64]; 2],
        literals: &mut LiteralWord,
    ) -> bool {
        let a = prefix.end;
        let len = trigger + 1 - b;
        if b - a != len || len > MAX_MASK_WIDTH || prefix.len() > MAX_VERTICES {
            return false;
        }
        for set in roots {
            let has = |p: usize| set[p / 64] & (1 << (p % 64)) != 0;
            if has(a) != has(b) || (a + 1..=trigger).any(|p| p != b && has(p)) {
                return false;
            }
        }
        for p in prefix {
            let mut enters_a = p + 1 == a && self.words[p / 64].shift & (1 << (p % 64)) != 0;
            let mut enters_b = false;
            for edge in self.lf_edges(p) {
                let dest = edge.dest as usize;
                if dest < a {
                    continue;
                }
                if edge.guard != 0 {
                    return false;
                }
                if dest == a {
                    enters_a = true;
                } else if dest == b {
                    enters_b = true;
                } else {
                    return false;
                }
            }
            if enters_a != enters_b {
                return false;
            }
        }
        if (a..=trigger).any(|p| self.words[p / 64].stay & (1 << (p % 64)) != 0) {
            return false;
        }
        if !self.same_exit(b - 1, trigger) {
            return false;
        }
        let mut different = false;

        for i in 0..len {
            let (Some(x), Some(y)) = (literals.get(self, a + i), literals.get(self, b + i)) else {
                return false;
            };
            if x != y {
                if different {
                    return false;
                }
                different = true;
            }
        }
        true
    }

    // The second endpoint can have an implicit shift to the
    // common suffix where the first endpoint has an explicit edge.
    fn same_exit(&self, first: usize, trigger: usize) -> bool {
        let left = self.lf_edges(first);
        let right = self.lf_edges(trigger);
        let shift = self.words[trigger / 64].shift & (1 << (trigger % 64)) != 0;
        let next = Edge {
            guard: 0,
            dest: (trigger + 1) as u32,
        };
        left.len() <= MAX_VERTICES
            && left.len() == right.len() + usize::from(shift)
            && left.iter().filter(|&&e| !shift || e != next).eq(right)
    }

    fn prior_pivot(
        &self,
        base: usize,
        end: usize,
        leading: bool,
        at: &mut impl FnMut(usize) -> Option<u8>,
    ) -> PriorPivot {
        let mut start = base;
        let mut run = 0;
        let mut candidate = false;
        for p in base..end {
            match at(p) {
                Some(b) if b.is_ascii() => {
                    run += 1;
                    candidate |= run >= MIN_HEAD;
                    if candidate
                        && self
                            .lf_edges(p)
                            .iter()
                            .any(|e| (start..p).contains(&(e.dest as usize)))
                    {
                        return PriorPivot::Ambiguous;
                    }
                }
                // Multiple UTF-8 spellings may still belong to the same literal.
                Some(_) => run = 0,
                None => {
                    // Score a leading cut separately below. An interior cut
                    // separated by an ASCII class needs its own leftfix.
                    if !leading
                        && candidate
                        && (0..=127).any(|b| self.reach(p / 64, b) & (1 << (p % 64)) != 0)
                    {
                        // A nullable all-byte gap permits a free split.
                        // The later literal has an independent Rose role.
                        let bit = 1 << (p % 64);
                        if p + 1 == end
                            && self.words[p / 64].stay & bit != 0
                            && self
                                .lf_edges(p - 1)
                                .iter()
                                .any(|e| e.guard == 0 && e.dest as usize == end)
                            && (0..=255).all(|b| self.reach(p / 64, b) & bit != 0)
                        {
                            return PriorPivot::None;
                        }
                        return if run == p - start {
                            PriorPivot::Literal { start, gap: p }
                        } else {
                            PriorPivot::Ambiguous
                        };
                    }
                    start = p + 1;
                    run = 0;
                    candidate = false;
                }
            }
        }
        PriorPivot::None
    }

    // Do not let either two-literal classifier skip a competing
    // intermediate pivot. A self-loop in a terminal class alone
    // does not qualify, it must be followed by another literal.
    fn literal_chain(&self, report: usize, literals: &mut LiteralWord) -> bool {
        let base = if report == 0 {
            0
        } else {
            self.ends[report - 1]
        };
        let end = self.ends[report];
        let stay = |p: usize| self.words[p / 64].stay & (1 << (p % 64)) != 0;
        let Some(first) = (base..end).find(|&p| literals.get(self, p).is_none()) else {
            return false;
        };
        // A narrow loop can extend the preceding literal. Treat
        // it as a competing cut too. chain_suffix rejects ambiguous
        // spellings before choosing the last literal.
        if first == base || !stay(first) {
            return false;
        }
        let mut middle = false;
        let mut run = 0;
        let mut earliest = None;
        let mut last = false;
        for p in first + 1..end {
            if stay(p) {
                // A narrow class can extend the preceding literal.
                // If that run already outweighs every mandatory
                // spelling between the next loop and the first
                // accept (at most 32 points per byte), the final
                // literal cannot be assumed to own its own suffix.
                if middle
                    && (self.wide_class(p)
                        || run >= MIN_HEAD
                            && self.split_score(p - run, p, literals).is_some_and(|score| {
                                let limit = *earliest.get_or_insert_with(|| {
                                    (p + 1..end)
                                        .find(|&v| {
                                            self.lf_edges(v).iter().any(|e| e.dest & ACCEPT != 0)
                                        })
                                        .unwrap_or(end - 1)
                                });
                                score > 32 * limit.saturating_sub(p)
                            }))
                {
                    last = true;
                }
                run = 0;
            } else if literals.get(self, p).is_some_and(|(b, _)| b.is_ascii()) {
                if last {
                    return true;
                }
                middle = true;
                run += 1;
            } else {
                run = 0;
            }
        }
        false
    }

    // The candidates for findBestSplit must dominate every accept.
    // Require one spelling of each literal and simple byte or restored
    // scalar loops between them. Keep the winning original cut separate
    // from the last cut that can own a suffix after decomposition.
    fn chain_suffix(
        &self,
        report: usize,
        starts: &[u64],
        literals: &mut LiteralWord,
        infix: &mut bool,
    ) -> Option<(bool, Suffix)> {
        let base = if report == 0 {
            0
        } else {
            self.ends[report - 1]
        };
        let end = self.ends[report];
        if end - base > MAX_VERTICES
            || starts[base / 64] & (1 << (base % 64)) == 0
            || (base + 1..end).any(|p| starts[p / 64] & (1 << (p % 64)) != 0)
        {
            return None;
        }
        let stay = |p: usize| self.words[p / 64].stay & (1 << (p % 64)) != 0;
        let shift = |p: usize| self.words[p / 64].shift & (1 << (p % 64)) != 0;
        let terminal =
            (base..end).rfind(|&p| literals.get(self, p).is_some_and(|(b, _)| b.is_ascii()))?;
        let mut cursor = base;
        let mut winner = None;
        let mut best = 0;
        let mut owner = base..base;
        let mut double_cut = false;
        let mut restricted = false;
        let mut narrow = false;
        let mut narrow_head = false;
        let mut folded = false;
        let mut scalar_gap = false;
        let mut short = false;
        let mut clean_depth = 0;
        let mut runs = 0;
        loop {
            let start = cursor;
            while cursor < end
                && !stay(cursor)
                && literals
                    .get(self, cursor)
                    .is_some_and(|(b, _)| b.is_ascii())
            {
                cursor += 1;
            }
            let len = cursor - start;
            if len == 0
                || len > MAX_MASK_WIDTH
                || (start..cursor - 1).any(|p| !shift(p) || !self.lf_edges(p).is_empty())
            {
                return None;
            }
            short |= len < MIN_HEAD;
            runs += 1;
            // LitComparator prefers the earlier candidate for equal
            // scores. A period-one run fails the quality test for a
            // primary cut but can still follow an unrestricted .*.
            let score = self.split_score(start, cursor, literals);
            if len >= MIN_HEAD {
                if let Some(weight) = score.filter(|&w| w > best) {
                    best = weight;
                    winner = Some(cursor);
                    owner = start..cursor;
                    clean_depth = 0;
                } else if double_cut {
                    owner = start..cursor;
                }
            }
            if cursor > terminal {
                // nfagraph/ng_violet.cpp::lookForCleanEarlySplits.
                // Decline longer chains if reaching the last strong
                // pivot could require more than the native pass limit.
                const MAX_CLEAN_DEPTH: usize = 4;
                if runs < 2 || clean_depth > MAX_CLEAN_DEPTH {
                    return None;
                }
                // A narrow class can extend a period-one run into
                // several valid longer literals before the accept.
                // Their cost is not that of the underlying run.
                if len >= MIN_HEAD && score.is_none() && cursor < end && !self.wide_class(cursor) {
                    return None;
                }
                // Extending a terminal run by one class can change
                // the primary pivot. scoreLiteral gives the extra
                // byte at most 32 points, with one inverse-cube cost
                // for each spelling in the resulting literal set.
                if end == cursor + 1
                    && len >= MIN_HEAD
                    && winner != Some(cursor)
                    && !self.wide_class(cursor)
                    && !stay(cursor)
                {
                    let tail = self.lf_tail(report, cursor - 1, end, false, 0)?;
                    if !tail.direct
                        && (tail.spellings as u64) * (best as u64).pow(3)
                            <= (score? as u64 + 32).pow(3)
                    {
                        return None;
                    }
                }
                // avoidSuffixes runs before the extra cuts. Only a
                // literal still in the original suffix can be moved
                // into an infix. A cycle or a set of over ten literal
                // endings cannot expose the whole terminal run.
                // The final LF contributes a byte on the accept
                // edge only. replaceSuffixWithInfix also validates
                // the shorter literal set on acceptEod.
                if winner? != cursor
                    && len + (end - cursor) >= MIN_SUFFIX_LEN
                    && (cursor == end || !self.wide_class(cursor))
                {
                    let tail = self.lf_tail(report, cursor - 1, end, true, 0)?;
                    if !tail.cyclic && tail.spellings <= cuts::MAX_LITERALS {
                        // The direct EOD path can bypass an optional
                        // final class. A mandatory class contributes one
                        // byte if it can seed getLiteralSet itself.
                        let single = cursor + 1 == end;
                        let expandable = single && self.literal_root_fits(cursor);
                        let shortest = len + usize::from(expandable && !tail.direct);
                        // Keep the ordinary chain decision for nonnullable
                        // tails. In a single-report database an oversized
                        // class cannot merge with a second suffix.
                        // With an uncertain cut rely solely on the
                        // direct infix test, including the raw class
                        // limit in getLiteralSet for the EOD branch.
                        let ordinary = !narrow
                            && runs >= 3
                            && !(folded && scalar_gap)
                            && !tail.direct
                            && (!single || self.reports > 1);
                        *infix = shortest >= MIN_SUFFIX_LEN
                            && score.is_some()
                            && (cursor == end || expandable || ordinary);
                        // A short EOD spelling cannot replace the
                        // suffix. A narrow loop still has to pass the
                        // independent leading-cut test below.
                        if !narrow || shortest >= MIN_SUFFIX_LEN {
                            return None;
                        }
                    }
                }
                break;
            }
            let gap = cursor;
            if !stay(gap) {
                return None;
            }
            // A narrow loop can extend an earlier literal into a
            // set of spellings. That makes the owning cut uncertain,
            // but cannot shorten a later mandatory terminal literal.
            narrow |= !self.wide_class(gap);
            narrow_head |= runs == 1 && narrow;
            let (unrestricted, skippable) =
                if let Some((direct, excluded)) = self.loop_gap(gap - 1, end, false) {
                    scalar_gap = true;
                    cursor += UNIT;
                    restricted |= excluded.is_some_and(|b| b != b'\n');
                    (excluded.is_none(), direct)
                } else if !self.lf_edges(gap).is_empty() {
                    // A case-folded class may have a non-ASCII arm
                    // (e.g. the Kelvin sign). Keep all its vertices in
                    // the suffix budget, unlike a restored scalar dot.
                    let next = (gap + 1..end.min(gap + UNIT + 1))
                        .find(|&p| literals.get(self, p).is_none_or(|(b, _)| b.is_ascii()))?;
                    if next <= gap + 2 || !self.lf_class_loop(None, gap - 1, gap, next) {
                        return None;
                    }
                    folded = true;
                    cursor = next;
                    (false, false)
                } else {
                    if !shift(gap) || !shift(gap - 1) {
                        return None;
                    }
                    let edges = self.lf_edges(gap - 1);
                    if !edges.is_empty()
                        && edges
                            != [Edge {
                                dest: (gap + 1) as u32,
                                guard: 0,
                            }]
                    {
                        return None;
                    }
                    cursor += 1;
                    (
                        (0..=255).all(|b| self.reach(gap / 64, b) & (1 << (gap % 64)) != 0),
                        !edges.is_empty(),
                    )
                };
            // findBestCleanSplit allows a strong pivot immediately
            // before either .* or .+ over all bytes. The double
            // cut also requires a bypass edge to the
            // next run and cannot skip a short intervening literal.
            if unrestricted && len >= MIN_SUFFIX_LEN && score.is_some() && owner.end != gap {
                owner = start..gap;
                clean_depth += 1;
            }
            double_cut = unrestricted && skippable && owner.end == gap;
        }
        // avoidSuffixes runs before clean splits. A pair of runs
        // or a folded gap with a restored scalar can expose a direct
        // infix above without identifying a mergeable suffix.
        if runs < 3 || folded && scalar_gap {
            return None;
        }
        if narrow {
            // A later narrow loop can extend an interior literal,
            // but a wide first loop leaves the leading cut intact.
            // Require a strong head that still owns the entire tail
            // after the clean cuts, with no short intervening runs.
            if narrow_head || short || owner.start != base || owner.len() < MIN_SUFFIX_LEN {
                return None;
            }
            // A competing prefix could share that trigger and change
            // the queue of an unrelated branch. Only admit disjoint
            // literal prefixes, including interior cuts. Bound
            // this search by the merge budget, charging one LF
            // per branch and four distinguished vertices.
            if self.positions() + self.reports + 4 > MAX_VERTICES {
                return None;
            }
            let mut prefix = [0; MIN_HEAD];
            for (offset, b) in prefix.iter_mut().enumerate() {
                *b = literals.get(self, base + offset)?.0;
            }
            if (0..=self.positions() - MIN_HEAD).any(|p| {
                p != base
                    && prefix.iter().enumerate().all(|(offset, b)| {
                        literals
                            .get(self, p + offset)
                            .is_some_and(|(c, _)| c.eq_ignore_ascii_case(b))
                    })
            }) {
                return None;
            }
        }
        // A scalar delimiter can participate in a cut across a
        // short literal that cannot serve as its own pivot. Decline
        // that chain unless the gaps are ordinary dots.
        if restricted && short {
            return None;
        }
        let trigger = owner.end - 1;
        let dots = self.inner_dots(trigger, end);
        let tail = self.lf_tail(report, trigger, end, true, dots)?;
        Some((
            tail.cyclic,
            Suffix {
                report,
                alias: None,
                key: self.suffix_key(owner.start, trigger, literals, false)?,
                trigger,
                direct_role: false,
                leading: owner.start == base,
                competing_head: true,
                width: end - trigger - 1 - dots * (UNIT - 1),
                accelerated: tail.accelerated || dots != 0,
            },
        ))
    }

    fn lf_suffix(
        &self,
        report: usize,
        guard: u32,
        starts: &[u64],
        asserted: &[u64],
        literals: &mut LiteralWord,
    ) -> Option<(bool, Suffix)> {
        let base = if report > 0 { self.ends[report - 1] } else { 0 };
        let end = self.ends[report];
        let shifts = |p: usize| self.words[p / 64].shift & (1 << (p % 64)) != 0;
        let mut at = |pos: usize| literals.get(self, pos).map(|(b, _)| b.to_ascii_lowercase());
        let accepts = |p| self.lf_edges(p).iter().any(|e| e.dest & ACCEPT != 0);
        let earliest = (base..end).find(|&p| accepts(p))?;
        // Alternative literal heads can each have a direct accept as
        // well as the same nullable suffix. Find the common tail first.
        let first = (earliest..end)
            .find(|&p| accepts(p) && at(p).is_none())
            .unwrap_or_else(|| {
                if !shifts(earliest) && self.lf_edges(earliest).iter().all(|e| e.dest & ACCEPT != 0)
                {
                    end - 1
                } else {
                    earliest
                }
            });
        let mut cursor = first + 1;
        let mut mandatory_tail = 0usize;
        let mut unicode_tail = false;
        let (literal, trigger) = loop {
            while cursor > base && at(cursor - 1).is_none() {
                cursor -= 1;
            }
            // A UTF-8 scalar can take up to 27 raw positions for
            // seven merged vertices. Check the true limit below.
            if cursor < base + 2 || end - cursor + 5 >= MAX_VERTICES * 4 {
                return None;
            }
            let trigger = cursor - 1;
            cursor = trigger;
            while cursor > base
                && shifts(cursor - 1)
                && self.lf_edges(cursor - 1).is_empty()
                && at(cursor - 1).is_some()
            {
                cursor -= 1;
            }
            // If the head can bypass the start of an optional run
            // and join the same literal tail, that tail is not a
            // separate mandatory trigger. Walk back to the common head.
            if cursor >= base + 3
                && shifts(cursor - 1)
                && at(cursor - 1).is_some()
                && (cursor - 3..cursor - 1)
                    .all(|p| shifts(p) && self.lf_edges(p).is_empty() && at(p).is_some())
            {
                if let Some(dest) = self
                    .lf_edges(cursor - 1)
                    .iter()
                    .map(|e| e.dest as usize)
                    .find(|&p| (cursor + 1..=trigger).contains(&p))
                {
                    mandatory_tail = trigger + 1 - dest;
                    continue;
                }
            }
            let n = trigger + 1 - cursor;
            if (n >= 3 || n == 2 && trigger + 2 == end)
                && [at(trigger - 1)?, at(trigger)?].is_ascii()
            {
                // ng_violet.cpp::getCandidatePivots requires a literal
                // pivot to dominate all accepts. A repeated arm with a
                // bypass from the same predecessor cannot own the cut.
                // Keep that loop inside the suffix of the earlier head.
                if cursor > base
                    && shifts(cursor - 1)
                    && self
                        .lf_edges(trigger)
                        .iter()
                        .any(|e| e.guard == 0 && (cursor..trigger).contains(&(e.dest as usize)))
                    && self.lf_edges(cursor - 1).iter().any(|e| {
                        let alt = e.dest as usize;
                        e.guard == 0 && (trigger + 1..end).contains(&alt) && accepts(alt)
                    })
                {
                    continue;
                }
                break (cursor, trigger);
            }
            unicode_tail |= n >= 3;
        };

        let head = trigger - literal + 1;
        // Two literal arms can enter the same suffix. Walk back across
        // the other arm before looking for a leftfix, while retaining
        // one arm for the case-sensitive trigger comparison.
        let key_start = literal;
        let mut initial = literal;
        if literal > base
            && !shifts(literal - 1)
            && at(literal - 1).is_some()
            && self
                .lf_edges(literal - 1)
                .iter()
                .any(|e| e.dest as usize == trigger + 1 || e.dest & ACCEPT != 0)
        {
            let mut alt = literal - 1;
            while alt > base
                && shifts(alt - 1)
                && self.lf_edges(alt - 1).is_empty()
                && at(alt - 1).is_some()
            {
                alt -= 1;
            }
            if literal - alt >= 3 {
                initial = alt;
            }
        }
        // A UTF-8 case-folded scalar can have an ASCII position and
        // a multi-byte spelling that rejoin inside the same literal.
        if initial == literal
            && literal > base
            && at(literal - 1).is_some_and(|b| b.is_ascii())
            && !shifts(literal - 1)
        {
            if let [e] = self.lf_edges(literal - 1) {
                let join = e.dest as usize;
                if e.guard == 0
                    && (literal + 2..=literal + 4).contains(&join)
                    && join < trigger
                    && matches!(at(literal), Some(0xc2..=0xf4))
                    && (literal + 1..join).all(|p| matches!(at(p), Some(0x80..=0xbf)))
                {
                    initial = literal - 1;
                }
            }
        }
        let alternative = key_start != initial;
        let literal = initial;
        // A stronger earlier trigger can own this whole tail. Require a
        // longer independent literal past the intervening byte classes.
        let earlier = literal > base + 2
            // A folded first scalar splits into the ASCII spelling
            // and a two- or three-byte UTF-8 alternative. The ASCII
            // position then jumps across the alternate spelling.
            && (shifts(base)
                || matches!(at(base + 1), Some(0xc2..=0xf4))
                    && self.lf_edges(base).iter().any(|e| {
                        let join = e.dest as usize;
                        e.guard == 0
                            && (base + 3..=base + 4).contains(&join)
                            && join < literal
                            && (base + 2..join).all(|p| matches!(at(p), Some(0x80..=0xbf)))
                    }))
            && at(base).is_some()
            && at(base + 1).is_some()
            && (base + 2..literal).any(|p| at(p).is_none());
        // An earlier trigger need not start at the first position. A
        // leftfix before that trigger, or a returning edge inside a
        // literal arm, can put the whole loop in its suffix. In either
        // case the final literal is not a proven independent pivot.
        if literal - base > MIN_HEAD {
            match self.prior_pivot(base, literal, earlier, &mut at) {
                PriorPivot::None => {}
                PriorPivot::Ambiguous => return None,
                // A longer right literal can form an independent suffix
                // even if a shorter left literal has its own leftfix.
                // Allow an initial class loop, but a second intervening
                // loop could move the suffix to a different queue.
                PriorPivot::Literal { start, gap }
                    if gap + 1 == literal
                        && !alternative
                        && !unicode_tail
                        && ((base + 1..start)
                            .all(|p| self.words[p / 64].stay & (1 << (p % 64)) == 0))
                        && gap - start + 1 < head
                        && self.wide_class(gap)
                        && trigger + 1 < end
                        && self.wide_class(trigger + 1)
                        && self.words[gap / 64].stay & (1 << (gap % 64)) != 0 => {}
                PriorPivot::Literal { start, gap } => {
                    // For a single class loop the earlier trigger can
                    // still own the whole suffix. Require one mandatory
                    // spelling and a strict score win. An unrestricted
                    // gap can be implemented by two independent roles.
                    let bit = 1 << (gap % 64);
                    if gap + 1 != literal
                        || gap - start < head
                        || alternative
                        || unicode_tail
                        || trigger + 1 == end
                        || self.words[gap / 64].stay & bit == 0
                        || !self.wide_class(gap)
                        || !self.wide_class(trigger + 1)
                        || (0..=255).all(|b| self.reach(gap / 64, b) & bit != 0)
                        || (start..gap - 1).any(|p| !shifts(p) || !self.lf_edges(p).is_empty())
                        || (start + 1..gap)
                            .any(|p| (starts[p / 64] | asserted[p / 64]) & (1 << (p % 64)) != 0)
                        || self.split_score(start, gap, literals)?
                            <= self.split_score(literal, trigger + 1, literals)?
                                + 32 * mandatory_tail
                    {
                        return None;
                    }
                    return self.leading_suffix(report, start, gap, literals);
                }
            }
        }
        // A non-ASCII tail can be another spelling of a class.
        // Keep competing cuts separate.
        if earlier && unicode_tail {
            return None;
        }
        // The unrestricted gap must be skippable. A required byte
        // before a self-loop can leave ownership with the first literal.
        let scalar = if earlier && literal > base + UNIT {
            self.dot_gap(literal - UNIT - 1, end)
        } else {
            None
        };
        let unrestricted = scalar == Some(true)
            || earlier
                && !alternative
                && self
                    .lf_edges(literal - 2)
                    .iter()
                    .any(|edge| edge.guard == 0 && edge.dest as usize == literal)
                && shifts(literal - 1)
                && self.lf_edges(literal - 1).is_empty()
                && {
                    let p = literal - 1;
                    let bit = 1 << (p % 64);
                    self.words[p / 64].stay & bit != 0
                        && (0..=255).all(|b| self.reach(p / 64, b) & bit != 0)
                };
        // ng_violet.cpp::replaceSuffixWithInfix can split a trailing
        // literal at the end of a stronger earlier literal's suffix.
        // A direct report from that split is not a merge partner.
        if unrestricted && head >= MIN_SUFFIX_LEN && trigger + 1 == end && literal - base > head + 1
        {
            return None;
        }
        if earlier && !unrestricted {
            let prior = (base..literal).take_while(|&p| at(p).is_some()).count();
            let later = head + mandatory_tail;
            let gap = base + prior;
            let prior_score = self.split_score(base, gap, literals)?;
            let later_score =
                self.split_score(key_start, trigger + 1, literals)? + 32 * mandatory_tail;
            if prior >= later || prior_score >= later_score {
                // Require a definite winner before projecting a common
                // suffix. A long trailing literal can still become an
                // infix in ng_violet.cpp::replaceSuffixWithInfix.
                let extra = earliest.saturating_sub(trigger);
                let boundary = self
                    .lf_edges(earliest)
                    .iter()
                    .any(|e| e.guard & Look::WordAscii as u32 != 0);
                // The literal score assumes a single spelling. Folded
                // UTF-8 alternatives can change the winning cut.
                if guard != 0
                    || (base + 1..gap).any(|p| starts[p / 64] & (1 << (p % 64)) != 0)
                    || (base..gap - 1).any(|p| !self.lf_edges(p).is_empty())
                    || prior_score <= 32 * later
                    || later + extra + usize::from(boundary) >= MIN_SUFFIX_LEN
                    || !(gap + 1 == literal || scalar.is_some() && gap + UNIT == literal)
                    || self.words[gap / 64].stay & (1 << (gap % 64)) == 0
                    || !shifts(gap)
                {
                    return None;
                }
                // The literal scorer sums inverse cubes. Extending the
                // right literal through a class gives at least two
                // spellings. Decline if this might beat the first cut.
                if extra > 0 && 2 * prior_score.pow(3) <= (32 * (later + extra)).pow(3) {
                    return None;
                }
                return self.leading_suffix(report, base, gap, literals);
            }
            if (prior >= MIN_HEAD && alternative)
                || !shifts(literal - 1)
                || literals.get(self, literal - 1).is_some()
            {
                return None;
            }
        }
        // A loop before a mandatory second head can leave ownership
        // with a common prefix. Resolve the competing cuts separately.
        if guard == 0 && !earlier && trigger + 2 < earliest {
            let gap = (trigger + 1..earliest)
                .take(MAX_MASK_WIDTH)
                .find(|&p| literals.get(self, p).is_none());
            if let Some(gap) =
                gap.filter(|&g| g + 1 < earliest && self.words[g / 64].stay & (1 << (g % 64)) != 0)
            {
                // Fewer than three literal bytes between wide classes
                // cannot become a second mandatory floating pivot.
                if literal == base
                    && head >= MIN_HEAD
                    && gap == trigger + 1
                    && earliest - gap < MIN_HEAD
                    && earliest + 1 < end
                    && self.wide_class(gap)
                    && self.wide_class(earliest + 1)
                    && (gap + 1..=earliest).all(|p| literals.get(self, p).is_some())
                {
                    return self.leading_suffix(report, base, gap, literals);
                }
                return None;
            }
        }
        if unrestricted {
            let prefix = self.prefix_length(base..literal, starts, literals)?;
            let boundary = self
                .lf_edges(trigger)
                .iter()
                .any(|e| e.guard & Look::WordAscii as u32 != 0);
            // ng_violet.cpp can leave a short literal in the suffix
            // of a stronger earlier cut. A UTF-8 fork immediately
            // before the gap can also keep the first literal in
            // charge if the following run is too short for an infix.
            if scalar == Some(true)
                && prefix >= MIN_SUFFIX_LEN
                && (head < MIN_HEAD
                    || head + earliest.saturating_sub(trigger) < MIN_SUFFIX_LEN
                        && trigger + 1 < end
                        && literal
                            .checked_sub(UNIT + 1)
                            .and_then(|p| literals.get(self, p))
                            .is_some_and(|(b, _)| !b.is_ascii()))
            {
                return None;
            }
            // A literal-only alternative or a short final class may
            // extend the exposed end past the minimum infix length.
            if prefix >= MIN_SUFFIX_LEN
                && head + usize::from(boundary) >= MIN_SUFFIX_LEN
                && earliest == trigger
                && ((trigger + 1..end).all(|p| literals.get(self, p).is_some())
                    || trigger + 2 == end
                        && !self.wide_class(trigger + 1)
                        && self
                            .lf_tail(report, trigger, end, false, 0)
                            .is_some_and(|t| {
                                t.direct && !t.cyclic && t.spellings <= cuts::MAX_LITERALS
                            }))
            {
                return None;
            }
            if earliest > trigger
                && head + (earliest - trigger) >= MIN_SUFFIX_LEN
                && !self.wide_class(trigger + 1)
            {
                return None;
            }
        }
        let key = self.suffix_key(key_start, trigger, literals, false)?;
        // Optional literal bytes can make the selected head longer
        // than the shortest spelling available to the mask pass.
        let long_head = head > MIN_HEAD
            && (trigger + 1 - MIN_HEAD..=trigger).all(|p| starts[p / 64] & (1 << (p % 64)) == 0);
        // A floating start in the last one or two bytes means the
        // optional bytes cannot support the normal three-byte pivot.
        if head >= MIN_HEAD
            && (trigger + 2 - MIN_HEAD..=trigger).any(|p| starts[p / 64] & (1 << (p % 64)) != 0)
        {
            return None;
        }
        let (width, tail) =
            if let Some(run) = self.lf_scalars(Some(report), trigger, end, !earlier && long_head) {
                run
            } else {
                let dot = self.dot_gap(trigger, end).is_some();
                let tail = self.lf_tail(report, trigger, end, !earlier, usize::from(dot))?;
                (
                    end - trigger - 1 - usize::from(tail.pruned) - usize::from(dot) * (UNIT - 1),
                    tail,
                )
            };
        // ng_calc_components.cpp extracts at most three head and three
        // tail bytes. When the middle is a folded scalar all of its
        // spellings form distinct decorated components. The tail shell
        // here includes the newline. Each arm gets its own path budget.
        const SHELL: usize = 3;
        if !tail.cyclic
            && trigger + 1 == base + SHELL
            && literal == base
            && guard == 0
            && starts[base / 64] & (1 << (base % 64)) != 0
            && (base..trigger).all(|p| shifts(p) && self.lf_edges(p).is_empty())
            && end >= trigger + 5
            && shifts(trigger)
            && matches!(self.lf_edges(trigger), [e] if e.guard == 0 && e.dest as usize == trigger + 2)
            && literals
                .get(self, trigger + 1)
                .is_some_and(|(b, f)| b.is_ascii() && f)
        {
            let alt = trigger + 2;
            let len = match literals.get(self, alt) {
                Some((0xc2..=0xdf, _)) => 2,
                Some((0xe0..=0xef, _)) => 3,
                Some((0xf0..=0xf4, _)) => 4,
                _ => 0,
            };
            if len > 0
                && alt + len < end
                && end - (alt + len) < SHELL
                && (alt + 1..alt + len)
                    .all(|p| matches!(literals.get(self, p), Some((0x80..=0xbf, _))))
                && self
                    .lf_edges(trigger + 1)
                    .iter()
                    .any(|e| e.guard == 0 && e.dest as usize == alt + len)
            {
                return None;
            }
        }
        if earliest < trigger
            && (!tail.direct
                || (earliest..trigger).any(|p| {
                    let edges = self.lf_edges(p);
                    if trigger + 1 == end && alternative && p + 1 == key_start {
                        return edges.iter().any(|e| e.dest & ACCEPT == 0);
                    }
                    accepts(p)
                        && !edges
                            .iter()
                            .any(|e| e.guard == 0 && e.dest as usize == trigger + 1)
                }))
        {
            return None;
        }
        // A repeat before the literal can require a separate leftfix,
        // even if the only following byte is the terminal LF.
        let anchored =
            guard & (Look::Start as u32 | Look::StartLF as u32 | Look::WordAscii as u32) != 0;
        let mut exits = 0;
        let mut looped = false;
        if literal > base && shifts(literal - 1) {
            let p = literal - 1;
            // A repeated scalar can also leave its ASCII self-loop
            // via an exception edge, bypassing the multi-byte paths.
            looped = self.words[p / 64].stay & (1 << (p % 64)) != 0
                || (base..p).any(|q| {
                    self.words[q / 64].stay & (1 << (q % 64)) != 0
                        && self.lf_edges(q).iter().any(|e| e.dest as usize == literal)
                });
            exits = (base..p)
                .rev()
                .take(3)
                .take_while(|&q| {
                    // A predecessor may branch to both spellings of
                    // the trigger, in either order.
                    let edge = |p: usize| Edge {
                        dest: p as u32,
                        guard: 0,
                    };
                    let out = self.lf_edges(q);
                    shifts(q)
                        && (out == [edge(literal)]
                            || alternative
                                && out.len() == 2
                                && out.contains(&edge(literal))
                                && out.contains(&edge(key_start)))
                })
                .count();
        }
        // Only purely anchored acyclic roles can stay in the anchored
        // table. An alternative floating start or an intervening cycle
        // can require a separate stream suffix.
        if guard & Look::Start as u32 != 0
            && !looped
            && !tail.cyclic
            && !(base..literal).any(|p| starts[p / 64] & (1 << (p % 64)) != 0)
        {
            return None;
        }
        // A floating start at the literal can skip the whole prefix.
        // Also exclude bounded repeats subsumed by their first byte.
        let floating = starts[literal / 64] & (1 << (literal % 64)) != 0;
        let distinct_start = !floating
            && exits >= 3
            && (0..=255).any(|b| {
                self.reach(base / 64, b) & (1 << (base % 64)) == 0
                    && self.reach((literal - 1) / 64, b) & (1 << ((literal - 1) % 64)) != 0
            });
        let mut leftfix = (anchored && (looped || exits != 0))
            || distinct_start
            || (earlier && (looped || exits >= 3));
        if width > 0 && tail.paths == 0 {
            return None;
        }
        // Decorated literal masks can cover short fixed-width paths.
        // Each effective multiline path has three accepts, including
        // both the newline and end-of-data versions.
        // An anchored head has a start-of-data and a preceding-byte
        // version. A word boundary has too many possible preceding
        // characters for the small literal set pass.
        let paths = tail.paths + usize::from(tail.direct);
        let reports = 3 * (1 + usize::from(anchored));
        let literal_set =
            guard & Look::WordAscii as u32 == 0 && tail.spellings * reports <= MAX_LITERAL_SET_SIZE;
        let mask = paths * reports <= MAX_DECORATED_PATHS
            || (mandatory_tail == 0 && tail.spellings == paths && paths * 3 <= MAX_DECORATED_PATHS);
        let short = !anchored && tail.direct && head < 4;
        // With a short unanchored trigger, Rose can extract the
        // literal-only branch before attempting to merge the rest.
        // Require an ordinary multiline accept at every intervening
        // position. A word assertion or alternative can change the split.
        let direct_role = short
            && !tail.cyclic
            && !leftfix
            && literal == base
            && head == 3
            && earliest == trigger
            && tail.paths * 3 > MAX_DECORATED_PATHS
            && (trigger..end).all(|p|matches!(self.lf_edges(p), [e] if e.dest&ACCEPT!=0 && e.guard==Look::EndLF as u32));
        // ng_calc_components.cpp::splitIntoComponents splits a path
        // contained in the three-position start shell off a recurring
        // multibyte class. The literal-only match on a nullable class
        // therefore has a direct report even if its loop later merges.
        let direct_role = direct_role
            || short
                && tail.cyclic
                && !leftfix
                && literal == base
                && head == MIN_HEAD
                && earliest == trigger
                && trigger + 2 < end
                && self.lf_class_loop(Some(report), trigger, trigger + 1, end);
        // A nonword byte following a word boundary cannot use the
        // start-of-data arm. With a mixed anchored/floating start, a
        // bypass of the first class can leave a direct role if their
        // reaches overlap. Neither case forces a shared suffix.
        if !tail.cyclic && (paths * 3 <= MAX_DECORATED_PATHS || literal_set || short) {
            let mixed = anchored
                && starts[base / 64] & (1 << (base % 64)) != 0
                && (base + 1..literal).any(|p| asserted[p / 64] & (1 << (p % 64)) != 0);
            let disjoint = || {
                literal > base
                    && (0..=255u8).all(|b| {
                        self.reach(base / 64, b) & (1 << (base % 64)) == 0
                            || self.reach((literal - 1) / 64, b) & (1 << ((literal - 1) % 64)) == 0
                    })
            };
            let nonword = guard == Look::WordAscii as u32
                && !(0..=127u8).any(|b| {
                    (b.is_ascii_alphanumeric() || b == b'_')
                        && self.reach(base / 64, b) & (1 << (base % 64)) != 0
                });
            // Optional bytes in an anchored literal can also be
            // expanded into standalone literal reports.
            if nonword
                || mixed && (!looped || !disjoint())
                || guard == Look::StartLF as u32
                    && !looped
                    && exits != 0
                    && (base..literal).all(|p| literals.get(self, p).is_some())
            {
                return None;
            }

            // A bounded repeat or the alternate UTF-8 spellings of a
            // class can exceed both limits before the tail. Require a
            // mandatory prefix. A second floating start can subsume
            // it, and an unanchored repeated class can shrink to its
            // shortest member unless a disjoint byte fixes its start.
            if !leftfix
                && !earlier
                && head >= MIN_HEAD
                && (mask || literal_set)
                && literal > base
                // Separate literal arms may be split before mask
                // construction. Only accept an ordinary head or a
                // UTF-8 fold at its first byte, never inside a word.
                && (key_start == literal
                    || key_start == literal + 1 && !literals
                        .get(self, literal - 1)
                        .is_some_and(|(b, _)| b.is_ascii()))
                && (anchored
                    || disjoint()
                        && self
                            .lf_edges(base)
                            .iter()
                            .any(|e| e.guard == 0 && e.dest as usize == literal))
                && (base..literal)
                    .any(|p| literals.get(self, p).is_none() || !self.lf_edges(p).is_empty())
                && !(base + 1..=trigger).any(|p| starts[p / 64] & (1 << (p % 64)) != 0)
            {
                leftfix = self
                    .prefix_budget(base, trigger, starts, asserted, guard, literals)
                    .is_some_and(|(p, s)| {
                        p * paths * 3 > MAX_DECORATED_PATHS
                            && s * tail.spellings * 3 > MAX_LITERAL_SET_SIZE
                    });
            }
        }
        if !tail.cyclic
            && (head < 3 || (!leftfix && (mask || literal_set || short && !direct_role)))
        {
            return None;
        }
        Some((
            tail.cyclic,
            Suffix {
                report,
                alias: None,
                key,
                trigger,
                direct_role,
                leading: false,
                competing_head: earlier
                    || alternative
                        && (guard.count_ones() > 1
                            || !self.folded_arms(
                                base..literal,
                                key_start,
                                trigger,
                                [starts, asserted],
                                literals,
                            )),
                width,
                accelerated: tail.accelerated,
            },
        ))
    }

    // Like Rose's dedupeSuffixes, intern only equivalent suffixes
    // reporting the same ID. Position numbers are relative to the top.
    fn lf_shape(&self, s: &Suffix) -> Vec<u64> {
        // With no intervening byte positions, the only active edge
        // is the terminal multiline assertion.
        if s.width == 0 {
            return Vec::new();
        }
        let end = self.ends[s.report];
        let top = s.trigger;
        let mut shape = Vec::with_capacity(1 + s.width * 6);
        for p in top..end {
            let edges = self.lf_edges(p);
            let word = &self.words[p / 64];
            let bit = 1 << (p % 64);
            shape.push(
                (edges.len() as u64) << 2
                    | u64::from(word.stay & bit != 0) << 1
                    | u64::from(word.shift & bit != 0),
            );
            if p != top {
                for chunk in 0..4 {
                    let mut mask = 0;
                    for b in 0..64 {
                        if self.reach(p / 64, chunk * 64 + b) & bit != 0 {
                            mask |= 1 << b;
                        }
                    }
                    shape.push(mask);
                }
            }
            for e in edges {
                let dest = if e.dest & ACCEPT != 0 {
                    ACCEPT
                } else {
                    e.dest - top as u32
                };
                shape.push(u64::from(e.guard) << 32 | u64::from(dest));
            }
        }
        shape
    }

    // rose/rose_build_add_mask.cpp::scoreFmlCandidates favours the
    // later end on a tie. If a byte of the class extends the trigger,
    // the newline is still within MAX_DELAY. Use an upper bound on
    // the extended candidates: a four-way class can extend at most
    // twice before exceeding the thirty-literal expansion budget.
    // Return None for a possible transient mask. Otherwise return
    // whether the unmerged suffix exceeds the DFA state budget.
    fn late_mask(
        &self,
        base: usize,
        first: usize,
        spellings: usize,
        literals: &mut LiteralWord,
    ) -> Option<bool> {
        let len = first - base;
        if len + 2 > MAX_MASK_WIDTH {
            return None;
        }
        let has = |b| self.reach(first / 64, b) & (1 << (first % 64)) != 0;
        let mut head = [0u8; MAX_MASK_WIDTH];
        let mut fold = false;
        let mut overlap = true;
        for (i, b) in head[..len].iter_mut().enumerate() {
            let (byte, caseless) = literals.get(self, base + i)?;
            *b = byte;
            fold |= caseless;
            overlap &= has(byte) || caseless && has(byte.to_ascii_lowercase());
        }
        let word = &head[..len];
        let period = (1..=len).find(|&i| {
            if fold {
                word[i..].eq_ignore_ascii_case(&word[..len - i])
            } else {
                word[i..] == word[..len - i]
            }
        })?;
        let score = |length: usize, p: usize, n: usize, nocase: bool| {
            let benefit = (5 * p + length) * if nocase { 90 } else { 100 };
            let penalty = if length > 4 { 9 * length * n } else { 5 * n };
            benefit.saturating_sub(penalty).max(1)
        };
        let lit = score(len, period, 1, fold);
        // The native scorer uses the case mask of the last expanded
        // literal, in byte order, for the entire candidate set.
        let folded = fold
            || (0..=255u8)
                .rev()
                .find(|&b| has(b) && (!b.is_ascii_lowercase() || !has(b.to_ascii_uppercase())))
                .is_some_and(|b| b.is_ascii_uppercase() && has(b.to_ascii_lowercase()));
        let follows =
            |b: u8| has(b) || fold && (has(b.to_ascii_uppercase()) || has(b.to_ascii_lowercase()));
        let mut same = true;
        let mut size = 1;
        for extra in 1..=2 {
            size *= spellings;
            if size > MAX_LITERAL_SET_SIZE {
                break;
            }
            same &= follows(word[(len + extra - 1) % period]);
            let p = if same { period } else { len + extra };
            // Also bound any later candidate confined to the run and LF.
            if score(len + extra, p, size, folded) >= lit
                || score(extra + 1, extra + 1, size, false) >= lit
            {
                return None;
            }
        }
        // nfagraph/ng_mcclellan.cpp::markToppableStarts. If the trigger
        // can arrive anywhere within the run, the DFA must distinguish
        // at least all subsets of starts spaced one trigger length apart.
        // Count by excluding or including the latest start. At the DFA
        // state limit a single unmerged role already uses LimEx.
        if !overlap {
            return Some(false);
        }
        let mut subsets = [1usize; MAX_DELAY + 1];
        for i in 1..=MAX_DELAY {
            subsets[i] = subsets[i - 1] + subsets[i.saturating_sub(len)];
            if subsets[i] >= DFA_STATE_LIMIT {
                return Some(true);
            }
        }
        Some(false)
    }

    // A fixed class run followed by an EOD or newline branch can
    // exceed Rose's literal delay. Accept only a plain chain with an
    // optional, independently accepting delimiter position. Return
    // the suffix, terminal position and whether it needs an NFA alone.
    fn late_terminal(
        &self,
        report: usize,
        starts: &[u64],
        literals: &mut LiteralWord,
    ) -> Option<(Suffix, usize, bool)> {
        let base = if report == 0 {
            0
        } else {
            self.ends[report - 1]
        };
        let end = self.ends[report];
        if end - base < MIN_HEAD + MAX_DELAY || starts[base / 64] & (1 << (base % 64)) == 0 {
            return None;
        }
        let linear = |p: usize| {
            let w = &self.words[p / 64];
            let bit = 1 << (p % 64);
            w.shift & bit != 0 && w.stay & bit == 0 && w.exception & bit == 0
        };
        let mut first = base;
        while first < end && literals.get(self, first).is_some() {
            if !linear(first) {
                return None;
            }
            first += 1;
        }
        if first - base < MIN_HEAD {
            return None;
        }
        let last = (first..end).find(|&p| !linear(p))?;
        let count = last + 1 - first;
        if count < MAX_DELAY || end - last > 2 {
            return None;
        }
        let bit = 1 << (last % 64);
        let w = &self.words[last / 64];
        if w.stay & bit != 0 || (w.shift & bit != 0) != (last + 1 < end) {
            return None;
        }
        let id = ACCEPT | report as u32;
        let mut terminal = None;
        let mut direct = false;
        for e in self.lf_edges(last) {
            if e.dest != id {
                return None;
            }
            if e.guard == 0 {
                direct = true;
            } else if (e.guard != super::FINAL_LF && e.guard != Look::EndLF as u32)
                || terminal.replace(e.guard).is_some()
            {
                return None;
            }
        }
        terminal?;
        if end - last == 2 {
            let p = end - 1;
            let w = &self.words[p / 64];
            if (w.stay | w.shift) & (1 << (p % 64)) != 0
                || self.lf_edges(p) != [Edge { dest: id, guard: 0 }]
            {
                return None;
            }
        }
        // A narrow class may extend the trigger. Only compare runs
        // that remain classes after case folding.
        let has = |b| self.reach(first / 64, b) & (1 << (first % 64)) != 0;
        let spellings = (0..=255u8)
            .filter(|&b| has(b) && (!b.is_ascii_lowercase() || !has(b.to_ascii_uppercase())))
            .take(MAX_LITERAL_SET_SIZE + 1)
            .count();
        if spellings < 4 {
            return None;
        }
        if (base + 1..end).any(|p| starts[p / 64] & (1 << (p % 64)) != 0) {
            return None;
        }
        let nfa =
            count >= MIN_BOUNDED_REPEAT || self.late_mask(base, first, spellings, literals)?;
        for word in first / 64..=last / 64 {
            let begin = first.saturating_sub(word * 64);
            let stop = (last + 1 - word * 64).min(64);
            let mask = (u64::MAX << begin) & (u64::MAX >> (64 - stop));
            for byte in 0..=255 {
                let expected = if has(byte) { mask } else { 0 };
                if self.reach(word, byte) & mask != expected {
                    return None;
                }
            }
        }
        let key = self.suffix_key(base, first - 1, literals, false)?;
        Some((
            Suffix {
                report,
                alias: None,
                key,
                trigger: first - 1,
                direct_role: direct,
                leading: false,
                competing_head: false,
                width: end - first,
                accelerated: false,
            },
            last,
            nfa,
        ))
    }

    // ng_limex_accel.cpp::nfaCheckAccel requires a self-loop
    // with at most 192 stop bytes even for a floating start.
    fn lf_accelerable(&self, pos: usize) -> bool {
        const MIN_REACH: usize = 256 - 192;
        let bit = 1 << (pos % 64);
        self.words[pos / 64].stay & bit != 0
            && (0..=255)
                .filter(|&b| self.reach(pos / 64, b) & bit != 0)
                .take(MIN_REACH)
                .count()
                == MIN_REACH
    }

    // Shared interior triggers can have siblings with no classifiable
    // cut. Charge all matching runs before testing the cyclic size limit.
    fn charge_interiors(
        &self,
        start: usize,
        end: usize,
        literals: &mut LiteralWord,
        prior: &mut std::collections::HashMap<[u16; 8], usize>,
    ) {
        let mut p = start;
        while p < end {
            let first = p;
            while p < end
                && self.words[p / 64].stay & (1 << (p % 64)) == 0
                && literals.get(self, p).is_some_and(|(b, _)| b.is_ascii())
            {
                p += 1;
            }
            if p - first >= MIN_HEAD {
                if let Some(width) = self
                    .suffix_key(first, p - 1, literals, false)
                    .and_then(|key| prior.get_mut(&key))
                {
                    // A repeated trigger can charge overlapping tails.
                    // Only threshold comparisons consume this sum.
                    *width = width.saturating_add(self.branch_width(p - 1, end));
                }
            }
            p += 1;
        }
    }

    // Charge every disjoint scalar loop, not just the first one
    // after the pivot. Like lf_tail, bound the raw prefix examined.
    fn inner_dots(&self, trigger: usize, end: usize) -> usize {
        let mut p = trigger;
        let mut n = 0;
        while p + UNIT < end && p - trigger < MAX_VERTICES {
            if self.loop_gap(p, end, true).is_some()
                || p + UNIT + 1 == end
                    && self.words[(p + 1) / 64].stay & (1 << ((p + 1) % 64)) != 0
                    && self
                        .lf_scalars(Some(self.ends.partition_point(|&e| e < end)), p, end, false)
                        .is_some_and(|(width, tail)| width == 1 && tail.cyclic)
            {
                n += 1;
                p += UNIT;
            }
            p += 1;
        }
        n
    }

    fn branch_width(&self, last: usize, end: usize) -> usize {
        end - last - self.inner_dots(last, end) * (UNIT - 1)
    }

    // rose_build_merge.cpp::mergeSuffixes tests the size *after*
    // merging each additional graph. Only the preceding suffixes can
    // leave the last candidate without a partner. Count the four special
    // vertices once per group, and one LF per branch.
    fn lf_merge_limits(&self, groups: &[Vec<Suffix>; 2]) -> [bool; 2] {
        let last = [0, 1].map(|i| groups[i].last().map_or(0, |s| s.report));
        let mut acyclic = groups[0].iter().peekable();
        let mut cyclic = groups[1].iter().peekable();
        let mut vertices = [4, 4];
        let mut accel = 0;
        let mut base = 0;
        for (i, &end) in self.ends.iter().take(last[0].max(last[1])).enumerate() {
            let cut = (base + MIN_HEAD).min(end);
            let straight = acyclic.next_if(|s| s.report == i);
            let looped = cyclic.next_if(|s| s.report == i);
            // Charge unclassified suffixes from the earliest possible
            // trigger cut. A competing literal can move a looped
            // chain to the acyclic queue if it owns the last cut.
            // An acyclic graph cannot participate
            // in the small cyclic merge pass.
            if i < last[0] && looped.is_none_or(|s| s.leading && s.competing_head) {
                vertices[0] += straight.map_or(end - cut, |s| s.width) + 1;
            }
            if i < last[1] && straight.is_none() && vertices[1] < MAX_VERTICES && accel < MAX_ACCEL
            {
                let mut cycle = false;
                let start = looped.map_or(cut, |s| s.trigger + 1);
                for pos in start..end {
                    let bit = 1 << (pos % 64);
                    if self.words[pos / 64].stay & bit != 0 {
                        cycle = true;
                        accel += usize::from(self.lf_accelerable(pos));
                    } else if !cycle {
                        cycle = self.lf_edges(pos).iter().any(|e| e.dest as usize <= pos);
                    }
                }
                if cycle {
                    let width = looped.map_or(end - cut, |s| s.width) + 1;
                    vertices[1] += width.min(MAX_CYCLIC_VERTICES - 4);
                }
            }
            base = end;
        }
        // A competing cut can change the last owner. In that case
        // keep the whole graph as an upper bound on the budget.
        let possible = [0, 1].map(|i| groups[i].last().is_some_and(|s| s.competing_head));
        [
            vertices[0] >= MAX_VERTICES || (possible[0] && self.positions() >= MAX_VERTICES),
            vertices[1] >= MAX_VERTICES
                || accel >= MAX_ACCEL
                || (possible[1] && self.full_lf_accel_budget()),
        ]
    }

    // A narrow class loop does not occupy an accelerator slot. Check
    // the reach only when the raw count could exhaust the budget.
    // Keep the conservative bound for large numbers of candidates.
    fn full_lf_accel_budget(&self) -> bool {
        let loops = self
            .words
            .iter()
            .map(|w| w.stay.count_ones() as usize)
            .sum::<usize>();
        if loops < MAX_ACCEL {
            return false;
        }
        if loops >= MAX_VERTICES {
            return true;
        }
        (0..self.positions())
            .filter(|&p| self.lf_accelerable(p))
            .take(MAX_ACCEL)
            .count()
            == MAX_ACCEL
    }

    // rose_build_role_aliasing.cpp::uncalcLeaves runs before
    // mergeAcyclicSuffixes and mergeSmallSuffixes. Siblings that could
    // not be classified independently can still contribute a loop or
    // push a shared graph over either pass's size limit. Index only
    // the candidate triggers, then charge the unresolved arms as well.
    //
    // Both the leading literal and the candidate cut must agree. Keep
    // the ASCII spelling of a Unicode fold so that a cut on either side
    // of its final fork finds the same family. A truncated key is only
    // evidence against suppressing a close report. Sharing that decision
    // with another report still requires the exact check below.
    fn charge_lf_siblings(&self, groups: &mut [Vec<Suffix>; 2], literals: &mut LiteralWord) {
        #[derive(Default)]
        struct Family {
            last: Option<usize>,
            shared: bool,
            width: usize,
            cyclic: Option<[u16; 8]>,
            unclassified_loop: bool,
        }
        let start = |i: usize| if i == 0 { 0 } else { self.ends[i - 1] };
        let stays = |p: usize| self.words[p / 64].stay & (1 << (p % 64)) != 0;
        let letter = |p: usize, cache: &mut LiteralWord| !stays(p) && cache.get(self, p).is_some();
        let first = |i: usize, cache: &mut LiteralWord| {
            let base = start(i);
            (base..self.ends[i])
                .take_while(|&p| letter(p, cache))
                .last()
                .and_then(|p| self.suffix_key(base, p, cache, true))
                .unwrap_or_default()
        };
        let key = |s: &Suffix, cache: &mut LiteralWord| {
            let mut from = s.trigger;
            let mut through = s.trigger;
            while from > start(s.report) && letter(from - 1, cache) {
                from -= 1;
            }
            while through + 1 < self.ends[s.report] && letter(through + 1, cache) {
                through += 1;
            }
            (
                first(s.report, cache),
                self.suffix_key(from, through, cache, true).unwrap_or(s.key),
            )
        };

        // One bounded map per compile or snapshot load. The four
        // distinguished vertices are shared across all the branches.
        let mut families = std::collections::HashMap::new();
        let mut selected = [false; GROUP_SIZE];
        for (kind, group) in groups.iter().enumerate() {
            for s in group {
                let f = families
                    .entry(key(s, literals))
                    .or_insert_with(Family::default);
                if kind == 1 {
                    f.cyclic = Some(s.key);
                    selected[s.report] = true;
                }
            }
        }
        for (i, &end) in self.ends.iter().enumerate() {
            let head = first(i, literals);
            let mut pos = start(i);
            let last_loop = (pos..end).rfind(|&p| stays(p));
            while pos < end {
                let from = pos;
                while pos < end && letter(pos, literals) {
                    pos += 1;
                }
                if pos >= from + 2 {
                    if let Some(f) = self
                        .suffix_key(from, pos - 1, literals, true)
                        .and_then(|k| families.get_mut(&(head, k)))
                    {
                        f.shared |= f.last.is_some_and(|last| last != i);
                        f.last = Some(i);
                        // Stop charging repeated occurrences once
                        // neither pass can accept this family.
                        if f.width < MAX_VERTICES {
                            f.width += self.branch_width(pos - 1, end);
                        }
                        f.unclassified_loop |= !selected[i] && last_loop.is_some_and(|p| pos <= p);
                    }
                }
                pos += 1;
            }
        }
        for (kind, group) in groups.iter_mut().enumerate() {
            group.retain(|s| {
                let Some(f) = families.get(&key(s, literals)) else {
                    return true;
                };
                if !f.shared || s.alias.is_some() {
                    return true;
                }
                let cyclic = f.cyclic.is_some() || f.unclassified_loop;
                let vertices = f.width + 4;
                if vertices >= MAX_VERTICES || cyclic && vertices > MAX_CYCLIC_VERTICES {
                    return false;
                }
                // Leave exact key pairs for the mandatory-head check.
                // A possible loop without a verified owner excludes a
                // bounded branch from the independent acyclic pass.
                kind == 1 || !cyclic || f.cyclic == Some(s.key)
            });
        }
    }

    fn uncalc_lf_leaves(
        &self,
        groups: &mut [Vec<Suffix>; 2],
        shared: &mut Vec<(usize, usize, usize)>,
        starts: &[u64],
        root_guards: &[u32],
        literals: &mut LiteralWord,
    ) {
        // rose_build_role_aliasing.cpp::uncalcLeaves combines compatible
        // leaf graphs behind identical triggers before the separate
        // acyclic and small cyclic passes. A bounded branch of such
        // a graph is not an independent acyclic merge partner.
        if self.reports > GROUP_SIZE || groups[0].len() + groups[1].len() < 2 {
            return;
        }
        self.charge_lf_siblings(groups, literals);
        if groups[0].is_empty() || groups[1].is_empty() {
            return;
        }
        let [straight, loops] = groups;
        let mut leaves = std::collections::HashMap::new();
        let eligible = |s: &Suffix| s.alias.is_none() && root_guards[s.report] == 0;
        for (i, s) in loops.iter().enumerate() {
            if eligible(s) {
                let (_, width) = leaves.entry(s.key).or_insert((i, 4usize));
                *width += s.width + 1;
            }
        }
        for s in straight.iter() {
            if let Some((_, width)) = leaves.get_mut(&s.key) {
                *width += s.width + 1;
            }
        }
        // Equal short keys warn of a possible common owner. Require
        // the full, mandatory, floating trigger before inheriting a
        // cyclic role. Small classes can extend a literal cut.
        let mut identical = |a: &Suffix, b: &Suffix| {
            let base = |s: &Suffix| {
                if s.report == 0 {
                    0
                } else {
                    self.ends[s.report - 1]
                }
            };
            let x = base(a);
            let y = base(b);
            let width = a.trigger + 1 - x;
            let at = |p: usize| starts[p / 64] & (1 << (p % 64)) != 0;
            let single = |p: usize| {
                self.words[p / 64].shift & (1 << (p % 64)) != 0
                    && self.words[p / 64].stay & (1 << (p % 64)) == 0
                    && self.lf_edges(p).is_empty()
                    && !at(p + 1)
            };
            (MIN_HEAD..=MAX_MASK_WIDTH).contains(&width)
                && width == b.trigger + 1 - y
                && !a.direct_role
                && !b.direct_role
                && at(x)
                && at(y)
                && (0..width).all(|d| {
                    (d + 1 == width || single(x + d) && single(y + d))
                        && literals
                            .get(self, x + d)
                            .is_some_and(|c| Some(c) == literals.get(self, y + d))
                })
        };
        straight.retain(|s| {
            let Some(&(i, width)) = leaves.get(&s.key) else {
                return true;
            };
            if !eligible(s) {
                return true;
            }
            let owner = &mut loops[i];
            if width <= MAX_CYCLIC_VERTICES
                && identical(s, owner)
                && (s.trigger + 1 == self.ends[s.report] || self.wide_class(s.trigger + 1))
            {
                owner.width += s.width + 1;
                shared.push((s.report, owner.report, 1));
            }
            // Even if the raw heads differ, UTF-8 normalization can
            // leave them with the same role. Do not use this branch
            // as an independent acyclic merge partner. Only verified
            // heads inherit the cyclic policy via shared. Otherwise
            // this report keeps its original close-time replay.
            false
        });
        loops.retain(|s| {
            !eligible(s)
                || leaves
                    .get(&s.key)
                    .is_none_or(|&(_, width)| width <= MAX_CYCLIC_VERTICES)
        });
    }
    pub(super) fn merge_lf_suffixes(
        &self,
        paths: &mut [u8],
        lf: u8,
        roots: Option<&Roots>,
        deferred: u8,
        alias: &impl Fn(usize) -> Option<usize>,
    ) -> Vec<usize> {
        // A single short expression needs no merge or delay pass.
        // It can still have an infix between two literal runs.
        const MIN_INFIX: usize = MIN_HEAD + 1 + MIN_SUFFIX_LEN;
        if self.words.is_empty() {
            return Vec::new();
        }
        if self.positions() < MIN_HEAD + MAX_DELAY
            && paths.iter().filter(|&&p| p == lf).take(2).count() < 2
            && !(self.reports == 1
                && paths[0] == lf
                && self.positions() >= MIN_INFIX
                && self.words.iter().any(|w| w.stay != 0))
        {
            return Vec::new();
        }
        let mut groups = [Vec::new(), Vec::new()];
        let mut root_guards = vec![0u32; self.reports];
        // Rebuild the bitset of unconditional starts, including starts
        // held in a separate trigger table in V3 stream snapshots.
        let mut starts = vec![0u64; self.words.len()];
        let mut asserted = vec![0u64; self.words.len()];
        starts[0] = self.first;
        for &(word, bits) in self.starts.iter().flatten() {
            starts[word] |= bits;
        }
        let mut literals = LiteralWord::new();
        let triggered = roots
            .into_iter()
            .flat_map(|r| r.start.iter())
            .flat_map(|edges| edges.iter());
        for edge in self.guarded.iter().chain(triggered) {
            if edge.dest & ACCEPT == 0 {
                let pos = (edge.dest & !SOM) as usize;
                if edge.guard == 0 {
                    starts[pos / 64] |= 1 << (pos % 64);
                    continue;
                }
                asserted[pos / 64] |= 1 << (pos % 64);
                root_guards[self.ends.partition_point(|&end| end <= pos)] |= edge.guard;
            }
        }
        let mut delayed = Vec::new();
        let mut direct = Vec::new();
        for (index, flags) in paths.iter_mut().enumerate() {
            if *flags & deferred == 0 || root_guards[index] != 0 || alias(index).is_some() {
                continue;
            }
            if let Some((s, last, nfa)) = self.late_terminal(index, &starts, &mut literals) {
                if s.direct_role {
                    direct.push((index, *flags, last));
                }
                if nfa {
                    *flags = deferred;
                }
                // Even a suffix that cannot independently use a DFA
                // counts towards the Rose merge limit. Include the LF
                // and the four distinguished graph vertices.
                if s.width + 5 < MAX_VERTICES {
                    delayed.push(s);
                }
            }
        }
        merge(paths, &delayed, deferred, false);
        let mut chains = None;
        let mut prior = std::collections::HashMap::new();
        let mut representatives = std::collections::HashMap::new();
        let mut shared = Vec::new();
        for (index, flags) in paths.iter_mut().enumerate() {
            if *flags == lf {
                let base = if index == 0 { 0 } else { self.ends[index - 1] };
                let chain = self.literal_chain(index, &mut literals);
                // A bounded branch behind the same first literal as a
                // chain may belong to a single large cyclic graph, even
                // when the chain's own cut could not be classified.
                if prior.len() < GROUP_SIZE {
                    let head = (base..self.ends[index])
                        .take_while(|&p| literals.get(self, p).is_some())
                        .count();
                    let gap = base + head;
                    if head >= MIN_HEAD
                        && (chain
                            || gap + 1 < self.ends[index]
                                && self.words[gap / 64].stay & (1 << (gap % 64)) != 0
                                && self.dot_gap(gap - 1, self.ends[index]).is_none()
                                && (gap + 1..self.ends[index]).any(|p| {
                                    literals.get(self, p).is_some_and(|(b, _)| b.is_ascii())
                                }))
                    {
                        if let Some(key) =
                            self.suffix_key(base, base + head - 1, &mut literals, false)
                        {
                            prior.insert(key, 4usize);
                        }
                    }
                }
                let mut result = if chain {
                    None
                } else {
                    self.lf_suffix(index, root_guards[index], &starts, &asserted, &mut literals)
                        .or_else(|| {
                            if root_guards[index] == 0 {
                                self.competing(index, &starts, &mut literals)
                            } else {
                                None
                            }
                        })
                };
                // An unresolved pair can expose a terminal infix even
                // if it does not own an independently mergeable suffix.
                if result.is_none()
                    && root_guards[index] == 0
                    && (chain || self.ends[index] - base >= MIN_INFIX && alias(index).is_none())
                {
                    let mut infix = false;
                    let projected = self.chain_suffix(index, &starts, &mut literals, &mut infix);
                    if infix && alias(index).is_none() {
                        // A consuming LF literal is not replayed
                        // at close. Keep the per-write recheck.
                        *flags = deferred;
                    }
                    if chain {
                        result = projected;
                    }
                }
                if let Some((cyclic, mut s)) = result {
                    s.alias = alias(index);
                    if s.leading || chain && cyclic {
                        if s.alias.is_some()
                            || prior.len() == GROUP_SIZE && !prior.contains_key(&s.key)
                        {
                            continue;
                        }
                        prior.insert(s.key, 4usize);
                        if chain {
                            let budget = chains.get_or_insert_with(ChainBudget::default);
                            if !budget.fits(self, &s) {
                                continue;
                            }
                            // Interior pivots share the same vertex budget
                            // as an initial literal when they own a loop.
                            s.leading = true;
                        }
                    }
                    if s.direct_role && s.alias.is_some() {
                        continue;
                    }
                    if let Some(id) = s.alias {
                        // Bound temporary structure keys even on large
                        // banks. Clearing the cache can only lose sharing.
                        if representatives.len() == GROUP_SIZE {
                            representatives.clear();
                        }
                        let owner = *representatives
                            .entry((id, self.lf_shape(&s)))
                            .or_insert(index);
                        if owner != index {
                            shared.push((index, owner, cyclic as usize));
                            continue;
                        }
                    }
                    groups[cyclic as usize].push(s);
                }
            }
        }
        // A common trigger can own the entire suffix, including
        // another literal after a loop. Bound its size by charging all
        // potentially shared branches before considering cyclic merges.
        if !prior.is_empty() {
            let mut base = 0;
            for &end in &self.ends {
                let trigger = (base..end)
                    .take_while(|&p| literals.get(self, p).is_some())
                    .last();
                if let Some(last) = trigger {
                    if let Some(key) = self.suffix_key(base, last, &mut literals, false) {
                        let width = self.branch_width(last, end);
                        if let Some(w) = prior.get_mut(&key) {
                            *w = w.saturating_add(width);
                        }
                        // A folded ASCII head can also have a UTF-8
                        // spelling (e.g. S and long s). A common ASCII
                        // trigger must pay for that alternative as well.
                        if key.iter().any(|&k| k & 0x80 != 0) {
                            if let Some(w) = self
                                .suffix_key(base, last, &mut literals, true)
                                .and_then(|ascii| prior.get_mut(&ascii))
                            {
                                *w = w.saturating_add(width);
                            }
                        }
                    }
                }
                if chains.as_ref().is_some_and(|budget| budget.interior) {
                    self.charge_interiors(
                        trigger.map_or(base, |p| p + 1),
                        end,
                        &mut literals,
                        &mut prior,
                    );
                }
                base = end;
            }
            // An alternative spelling or competing interior cut can
            // leave the suffix behind its earlier shared role.
            for group in &mut groups {
                group.retain(|s| {
                    if s.alias.is_some() {
                        return true;
                    }
                    if prior.get(&s.key).is_some_and(|&w| w > MAX_CYCLIC_VERTICES) {
                        return false;
                    }
                    if s.competing_head && !s.leading {
                        let base = if s.report == 0 {
                            0
                        } else {
                            self.ends[s.report - 1]
                        };
                        let n = (base..self.ends[s.report])
                            .take_while(|&p| literals.get(self, p).is_some())
                            .count();
                        // A UTF-8 spelling can move the effective cut.
                        // A short interior literal can also leave the
                        // first trigger in charge. Only apply this test
                        // to a budget shared with another branch.
                        let gap = base + n;
                        if n >= MIN_HEAD
                            && (s.trigger < gap
                                || s.key[MIN_HEAD - 1] == 0
                                || gap < self.ends[s.report]
                                    && !self.lf_edges(gap).is_empty()
                                    && self.dot_gap(gap - 1, self.ends[s.report]).is_none())
                            && self
                                .suffix_key(base, base + n - 1, &mut literals, false)
                                .and_then(|key| prior.get(&key))
                                .is_some_and(|&w| {
                                    w > MAX_CYCLIC_VERTICES
                                        && w > 4 + self
                                            .branch_width(base + n - 1, self.ends[s.report])
                                })
                        {
                            return false;
                        }
                    }
                    true
                });
            }
        }
        drop(prior);
        drop(representatives);
        self.uncalc_lf_leaves(
            &mut groups,
            &mut shared,
            &starts,
            &root_guards,
            &mut literals,
        );
        // A mixed graph can contain suffixes outside this classification.
        // Multiple loops behind one trigger can also exhaust the
        // accelerator budget even if every cut was classified. Either
        // can leave the last role with its own DFA.
        let mixed = groups[0].len() + groups[1].len() + shared.len() != self.reports;
        let preserve = if mixed || chains.is_some() {
            self.lf_merge_limits(&groups)
        } else {
            [false; 2]
        };
        let acyclic = merge(paths, &groups[0], deferred, preserve[0]);
        let cyclic = merge(paths, &groups[1], deferred, preserve[1]);
        // All heads that alias the same suffix inherit its replay
        // policy. Include the latest occurrence when checking whether
        // a shared suffix might be left over after the final merge.
        let last = [acyclic, cyclic];
        for &(index, owner, group) in &shared {
            if index >= last[group] {
                paths[owner] = lf;
            }
        }
        for (index, owner, _) in shared {
            paths[index] = paths[owner];
        }
        // The direct literal remains replayable. Suppress only the
        // consuming positions owned by the merged suffix graph.
        let mut suppressed = Vec::new();
        for s in groups.iter().flatten() {
            if s.direct_role && paths[s.report] == deferred {
                paths[s.report] = lf;
                suppressed
                    .extend((s.trigger + 1..self.ends[s.report]).map(|p| ACCEPT as usize | p));
            }
        }
        // An unguarded accept shares its position with acceptEod.
        // Ordinary dollar before a final newline still reports from the
        // separate newline position on close. Multiline dollar reports
        // on a new write starting with LF but not again on close.
        for (index, original, pos) in direct {
            if paths[index] != deferred {
                continue;
            }
            if self
                .lf_edges(pos)
                .iter()
                .any(|e| e.guard == super::FINAL_LF)
            {
                paths[index] = lf;
            } else {
                paths[index] = (original & !lf) | deferred;
                suppressed.push((ACCEPT | SOM) as usize | pos);
            }
        }
        suppressed
    }
}
