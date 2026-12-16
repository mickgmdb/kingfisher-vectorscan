// Copyright (c) 2015-2021, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Widths after resolving word assertions, corresponding to the vertex
//! splitting in ng_asserts.cpp and depth calculation in ng_expr_info.cpp.
//! The same four neighbour pairs used by Paths now carry byte distances.
//! No counted subexpression needs to be expanded to compute these bounds.
use super::*;

// An assertion ending a subexpression can still need a predecessor
// from the previous subexpression. Carry this through concatenation in
// each neighbour cell, rather than pooling reachable and unreachable
// predecessors across the entire graph.
const ELIGIBLE: u8 = 1; // ASCII or a byte outside UCP mode.
const PENDING: u8 = 2; // A word assertion before any consuming vertex.
const BOUNDARY: u8 = 4; // A word assertion after an eligible predecessor.
const END: u8 = 8; // Explicit end assertion.
const LINE_START: u8 = 16;
const LINE_END: u8 = 32;
const DELAYED: u8 = LINE_START | LINE_END;
const BYPASSED: u8 = 64; // A word assertion parallel to an unconditional skip.
const START: u8 = 128; // A start vertex with no consumed byte.

#[derive(Clone, Copy)]
struct Span {
    min: u32,
    max: u32,
    // Physical depth including the one-byte lookahead. Zero means
    // no adjusted path. Preserve this separately from ordinary paths.
    adjusted: u32,
    // A bypass carries prior report flags through a nullable suffix.
    bypass: bool,
    tails: u8,
    // Maximum width of a path not forced to EOD, plus one. Zero
    // denotes no such path. A later $ can adjust only these paths.
    before_end: u32,
    // Maximum byte depth ending on a byte or start vertex that can
    // require word lookahead, plus one. High bytes in UCP prefilter
    // mode reach both classes and need no such lookahead.
    eligible: u32,
    unanchored: bool,
    // A floating empty accept has virtual UTF-8 start vertices.
    floating_empty: bool,
}

impl Span {
    const NONE: Self = Self {
        min: u32::MAX,
        max: 0,
        adjusted: 0,
        bypass: false,
        tails: 0,
        before_end: 0,
        eligible: 0,
        unanchored: false,
        floating_empty: false,
    };
    const ZERO: Self = Self {
        min: 0,
        bypass: true,
        floating_empty: true,
        before_end: 1,
        unanchored: true,
        ..Self::NONE
    };
    const BYTE: Self = Self {
        min: 1,
        max: 1,
        before_end: 2,
        eligible: 2,
        tails: ELIGIBLE,
        unanchored: true,
        ..Self::NONE
    };

    fn then(self, other: Self, start_open: bool) -> Self {
        let mut adjusted = if other.bypass { self.adjusted } else { 0 };
        if other.adjusted != 0 {
            // A bare word assertion inherits the preceding eligible
            // depth. Line reports and assertions after a consuming
            // suffix can still follow the longest high-byte path.
            let open = if other.adjusted == 1
                && other.tails & PENDING != 0
                && other.tails & (BOUNDARY | DELAYED) == 0
            {
                self.eligible
                    .max(self.adjusted)
                    .max(u32::from(self.bypass || self.tails & PENDING != 0))
            } else {
                self.before_end.max(self.adjusted)
            };
            if open != 0 {
                adjusted = adjusted.max((open - 1).saturating_add(other.adjusted));
            }
        }
        let mut tails = other.tails & !PENDING;
        // Only an uninterrupted skip can expose a hidden assertion
        // at the start of an enclosing repeated body.
        if !self.bypass {
            tails &= !BYPASSED;
        }
        if other.bypass {
            tails |= self.tails;
        }
        if other.tails & PENDING != 0 {
            // A UCP high byte belongs to both word classes. Its edge
            // directly to accept is unconditional (ng_asserts.cpp).
            // Distinguish this from a bypass, which carries the
            // unresolved assertion to an earlier predecessor.
            if self.bypass || self.tails & PENDING != 0 {
                tails |= PENDING;
            }
            if self.tails & START != 0 {
                if start_open || other.tails & START != 0 {
                    tails |= START;
                } else {
                    tails |= PENDING;
                }
            }
            if self.tails & (ELIGIBLE | BOUNDARY) != 0 {
                tails |= BOUNDARY;
            }
            tails |= self.tails & (END | DELAYED);
        }
        // An absolute start rules out the newline arm of a second
        // multiline start. Discard the depth of any absorbed report.
        if self.tails == START && !self.bypass {
            tails &= !LINE_START;
        }
        if tails & (PENDING | BOUNDARY | DELAYED) == 0 {
            adjusted = 0;
        }
        // A zero-byte path preserves the predecessor. A consuming
        // suffix can supply its own eligible endpoint.
        let mut eligible = if other.bypass || other.tails & PENDING != 0 {
            self.eligible
        } else {
            0
        };
        if other.eligible != 0 && self.before_end != 0 {
            eligible = eligible.max(self.before_end.saturating_add(other.eligible - 1));
        }
        Self {
            eligible,
            min: self.min.saturating_add(other.min),
            max: self.max.saturating_add(other.max),
            adjusted,
            bypass: self.bypass && other.bypass,
            tails,
            before_end: if self.before_end == 0 || other.before_end == 0 {
                0
            } else {
                self.before_end.saturating_add(other.before_end - 1)
            },
            unanchored: self.unanchored && other.unanchored,
            floating_empty: self.floating_empty && other.floating_empty,
        }
    }

    fn include(&mut self, path: Self) {
        self.min = self.min.min(path.min);
        self.max = self.max.max(path.max);
        self.adjusted = self.adjusted.max(path.adjusted);
        self.bypass |= path.bypass;
        self.tails |= path.tails;
        self.before_end = self.before_end.max(path.before_end);
        self.eligible = self.eligible.max(path.eligible);
        self.unanchored |= path.unanchored;
        self.floating_empty |= path.floating_empty;
    }
}

fn is_word_look(look: Look) -> bool {
    matches!(
        look,
        Look::WordAscii | Look::WordAsciiNegate | Look::WordUnicode | Look::WordUnicodeNegate
    )
}

#[derive(Clone, Copy)]
struct Depths([[Span; 4]; 4]);

impl Depths {
    const EMPTY: Self = Self([[Span::NONE; 4]; 4]);

    fn identity() -> Self {
        let mut out = Self::EMPTY;
        for (i, row) in out.0.iter_mut().enumerate() {
            row[i] = Span::ZERO;
        }
        out
    }

    fn look(look: Look, final_lf: bool) -> Self {
        let mask = match look {
            Look::WordUnicode => 0b0110,
            Look::WordUnicodeNegate => 0b1001,
            _ => assertion(look),
        };
        let word = is_word_look(look);
        let mut result = Self::EMPTY;
        for (i, row) in result.0.iter_mut().enumerate() {
            if mask & (1 << i) == 0 {
                continue;
            }
            row[i] = Span {
                min: 0,
                adjusted: u32::from(final_lf || !matches!(look, Look::Start | Look::End)),
                tails: match look {
                    Look::Start => START,
                    Look::StartLF | Look::StartCRLF => START | LINE_START,
                    Look::End if !final_lf => END,
                    Look::End | Look::EndLF | Look::EndCRLF => END | LINE_END,
                    _ => PENDING,
                },
                floating_empty: word,
                before_end: u32::from(look != Look::End),
                eligible: u32::from(matches!(
                    look,
                    Look::Start | Look::StartLF | Look::StartCRLF
                )),
                unanchored: look != Look::Start,
                ..Span::NONE
            };
        }
        result
    }

    fn include(&mut self, other: &Self) {
        for (x, y) in self.0.iter_mut().flatten().zip(other.0.iter().flatten()) {
            x.include(*y);
        }
    }

    fn then(&self, next: &Self) -> Self {
        let mut out = Self::EMPTY;
        // The start vertex is always a non-word predecessor. If
        // parallel assertions cover both right neighbours here, the
        // resulting edge from start needs no word lookahead.
        let start_open = next.0[0][0].tails & PENDING != 0 && next.0[1][1].tails & PENDING != 0;
        for (src, row) in self.0.iter().enumerate() {
            for (via, a) in row.iter().enumerate() {
                if a.min == u32::MAX {
                    continue;
                }
                for (dst, b) in next.0[via].iter().enumerate() {
                    if b.min != u32::MAX {
                        out.0[src][dst].include(a.then(*b, start_open));
                    }
                }
            }
        }
        out
    }

    fn copies(mut self, mut n: u32) -> Self {
        let mut out = Self::identity();
        while n > 0 {
            if n & 1 != 0 {
                out = out.then(&self);
            }
            n >>= 1;
            if n != 0 {
                self = self.then(&self);
            }
        }
        out
    }

    fn word_edges(&self, flags: u8) -> u8 {
        let mut mask = 0;
        for (i, row) in self.0.iter().enumerate() {
            if row[i].tails & flags != 0 {
                mask |= 1 << i;
            }
        }
        mask
    }

    fn bypass_words(&mut self) {
        // A direct skip absorbs a parallel word assertion. End and
        // line reports survive. Save the assertion for an enclosing
        // repeat whose intermediate copies lack a direct skip.
        // Complementary branches may use different start assertions.
        // Keep a genuine floating edge available for later prefixes.
        let covered_start = (0..2).all(|i| {
            let cell = self.0[i][i];
            cell.tails & PENDING != 0 && !cell.floating_empty
        });
        for (i, row) in self.0.iter_mut().enumerate() {
            let cell = &mut row[i];
            if covered_start && i < 2 {
                cell.tails |= START;
            }
            // A parallel start vertex can absorb an anchored edge.
            // An independently floating word edge still needs testing.
            let anchored_skip = cell.tails & START != 0 && !cell.floating_empty;
            if cell.tails & PENDING != 0 && (cell.bypass || anchored_skip) {
                cell.tails = (cell.tails & !PENDING) | BYPASSED;
                if cell.adjusted == 1 && cell.tails & DELAYED == 0 {
                    cell.adjusted = 0;
                }
            }
        }
    }

    fn repeat(self, min: u32, max: Option<u32>, only_word: bool) -> Self {
        // ComponentRepeat::notePositions allocates copies before
        // postSubNotePositionHook makes an empty body optional.
        let copies = max.unwrap_or_else(|| min.max(1));
        let min = if only_word && self.0[0][0].bypass {
            0
        } else {
            min
        };
        let required = self.copies(min);
        let mut optional = Self::identity();
        optional.include(&self);
        optional.bypass_words();
        let mut result = match max {
            Some(max) => required.then(&optional.copies(max - min)),
            None => required.then(&optional.closure()),
        };
        // ComponentRepeat::last exposes the last mandatory copy
        // (or first copy) and the last copy. Only an intermediate
        // copy can feed a bare assertion in the final copy without
        // also having a direct skip to accept.
        let first = min.max(1);
        // Complementary assertions can arrive through different
        // nullable branches. Together they need no lookahead.
        let words = self.word_edges(PENDING | BYPASSED);
        if only_word && copies.saturating_sub(first) > 1 && words != 0 && words != ALL {
            let prior = self
                .copies(first)
                .then(&optional.copies(copies - first - 2));
            for (src, row) in prior.0.iter().enumerate() {
                for (via, prefix) in row.iter().enumerate() {
                    if prefix.before_end == 0 {
                        continue;
                    }
                    for (dst, body) in self.0[via].iter().enumerate() {
                        if words & (1 << dst) != 0 && body.tails & ELIGIBLE != 0 {
                            let end = &mut result.0[src][dst];
                            let width = prefix
                                .before_end
                                .saturating_add(body.eligible.saturating_sub(1));
                            end.tails |= BOUNDARY;
                            end.adjusted = end.adjusted.max(width);
                        }
                    }
                }
            }
        }
        result
    }

    fn closure(self) -> Self {
        // Four transitions suffice to see every simple path and cycle.
        // Only a reachable cycle which consumes bytes is unbounded.
        let mut closure = self.copies(4);
        for via in 0..4 {
            if closure.0[via][via].max == 0 {
                continue;
            }
            for src in 0..4 {
                if closure.0[src][via].min == u32::MAX {
                    continue;
                }
                for dst in 0..4 {
                    if closure.0[via][dst].min != u32::MAX {
                        let tail = closure.0[via][dst];
                        if tail.adjusted != 0 || tail.bypass && closure.0[via][via].adjusted != 0 {
                            closure.0[src][dst].adjusted = u32::MAX;
                        }
                        if closure.0[src][via].before_end != 0 && tail.before_end != 0 {
                            closure.0[src][dst].before_end = u32::MAX;
                        }
                        if tail.eligible != 0 || tail.bypass && closure.0[via][via].eligible != 0 {
                            closure.0[src][dst].eligible = u32::MAX;
                        }
                        closure.0[src][dst].max = u32::MAX;
                    }
                }
            }
        }
        closure
    }

    fn consume(&mut self, first: u8, last: u8, span: Span) {
        for (src, row) in self.0.iter_mut().enumerate() {
            if first & (1 << src) != 0 {
                for (dst, cell) in row.iter_mut().enumerate() {
                    if last & (1 << dst) != 0 {
                        cell.include(span);
                    }
                }
            }
        }
    }

    fn class(&mut self, lo: u32, mut hi: u32, unicode: bool, ucp: bool) {
        let mask = range(lo, hi);
        if mask & WORD_RIGHT != 0 {
            self.consume(WORD_RIGHT, WORD_LEFT, Span::BYTE);
        }
        if mask & NON_WORD_RIGHT != 0 {
            let len = |n: u32| {
                if unicode {
                    char::from_u32(n).unwrap().len_utf8() as u32
                } else {
                    1
                }
            };
            // UCP prefilter splits high bytes into both word classes.
            if ucp && hi >= 128 {
                self.consume(
                    ALL,
                    ALL,
                    Span {
                        min: len(lo.max(128)),
                        tails: 0,
                        max: len(hi),
                        before_end: len(hi) + 1,
                        eligible: 0,
                        ..Span::BYTE
                    },
                );
                // The high part already reaches every cell. Do not
                // count it again as an ordinary non-word predecessor.
                if lo >= 128 || range(lo, 127) & NON_WORD_RIGHT == 0 {
                    return;
                }
                hi = 127;
            }
            self.consume(
                NON_WORD_RIGHT,
                NON_WORD_LEFT,
                Span {
                    min: len(lo),
                    max: len(hi),
                    before_end: len(hi) + 1,
                    eligible: len(hi) + 1,
                    ..Span::BYTE
                },
            );
        }
    }

    fn leaf(hir: &Hir, ucp: bool) -> Self {
        match hir.kind() {
            HirKind::Empty => Self::identity(),
            HirKind::Look(look) => Self::look(*look, false),
            HirKind::Literal(l) => {
                let mut out = Self::EMPTY;
                let n = l.0.len() as u32;
                out.consume(
                    if ucp && l.0[0] >= 128 {
                        ALL
                    } else if word(l.0[0]) {
                        WORD_RIGHT
                    } else {
                        NON_WORD_RIGHT
                    },
                    if ucp && l.0[l.0.len() - 1] >= 128 {
                        ALL
                    } else if word(l.0[l.0.len() - 1]) {
                        WORD_LEFT
                    } else {
                        NON_WORD_LEFT
                    },
                    Span {
                        min: n,
                        tails: if ucp && l.0[l.0.len() - 1] >= 128 {
                            0
                        } else {
                            ELIGIBLE
                        },
                        max: n,
                        before_end: n + 1,
                        eligible: if ucp && l.0[l.0.len() - 1] >= 128 {
                            0
                        } else {
                            n + 1
                        },
                        ..Span::BYTE
                    },
                );
                out
            }
            HirKind::Class(class) => {
                let mut out = Self::EMPTY;
                match class {
                    Class::Bytes(c) => {
                        for r in c.iter() {
                            out.class(r.start().into(), r.end().into(), false, ucp);
                        }
                    }
                    Class::Unicode(c) => {
                        for r in c.iter() {
                            out.class(r.start().into(), r.end().into(), true, ucp);
                        }
                    }
                }
                out
            }
            _ => unreachable!(),
        }
    }

    // Keep the larger matrix temporaries out of recursive stack
    // frames, including when compiling without optimization.
    fn build(mut hir: &Hir, ucp: bool) -> Self {
        while let HirKind::Capture(c) = hir.kind() {
            if c.name.as_deref() == Some("__kfv_eod")
                && matches!(c.sub.kind(), HirKind::Look(Look::End))
            {
                return Self::look(Look::End, true);
            }
            hir = &c.sub;
        }
        match hir.kind() {
            HirKind::Concat(parts) => {
                let mut end = Self::identity();
                for part in parts {
                    end = end.then(&Self::build(part, ucp));
                }
                end
            }
            HirKind::Alternation(parts) => {
                let mut end = Self::EMPTY;
                for part in parts {
                    end.include(&Self::build(part, ucp));
                }
                // compiler/asserts.cpp merges parallel assertions. A
                // word edge for every neighbour pair is unconditional.
                // A direct skip absorbs pending word edges, including
                // those reached through nullable prefixes.
                if end.word_edges(PENDING) == ALL {
                    end.include(&Self::identity());
                }
                end.bypass_words();
                end
            }
            HirKind::Repetition(r) => {
                let looks = r.sub.properties().look_set();
                let only_word = looks.contains_word() && looks.iter().all(is_word_look);
                Self::build(&r.sub, ucp).repeat(r.min, r.max, only_word)
            }
            _ => Self::leaf(hir, ucp),
        }
    }
}

pub(in crate::rust) struct Bounds {
    pub min: u64,
    pub max: u64,
    /// An end-of-data vertex acts like a non-word right neighbour.
    pub min_non_word_end: u32,
    pub max_non_word_end: u64,
    pub empty_non_word_end: bool,
    pub min_physical: u64,
    pub min_leading: u64,
    pub max_adjusted: u64,
    pub at_end: bool,
    /// A line assertion or a word assertion with a known predecessor.
    pub resolved_lookahead: bool,
    pub before_end: bool,
    pub anchored: bool,
    pub floating_empty: bool,
    pub delayed_empty: bool,
}

pub(in crate::rust) fn bounds(hir: &Hir, ucp: bool) -> Option<Bounds> {
    let mut result = Span::NONE;
    let mut min_non_word_end = u32::MAX;
    // Before the graph loses its virtual starts, a required word
    // neighbour cannot be furnished by start or end of data. Count
    // the extra byte on each path before taking the global minimum.
    let mut min_physical = u32::MAX;
    let mut min_leading = u32::MAX;
    let graph = Depths::build(hir, ucp);
    let mut max_non_word_end = 0;
    let mut at_end = false;
    for (src, row) in graph.0.into_iter().enumerate() {
        for (i, span) in row.into_iter().enumerate() {
            result.include(span);
            let prior = u32::from(WORD_LEFT & (1 << src) != 0);
            let next = u32::from(WORD_RIGHT & (1 << i) != 0);
            min_leading = min_leading.min(span.min.saturating_add(prior));
            min_physical = min_physical.min(span.min.saturating_add(prior + next));
            if NON_WORD_RIGHT & (1 << i) != 0 {
                at_end |= span.tails & (END | PENDING | BOUNDARY) != 0;
                min_non_word_end = min_non_word_end.min(span.min);
                max_non_word_end = max_non_word_end.max(span.max);
            }
        }
    }
    let maximum = |n: u32| {
        if n == u32::MAX {
            u64::MAX
        } else {
            u64::from(n)
        }
    };
    // A virtual UTF-8 continuation byte is non-word. It needs a
    // lookahead only when exactly one right neighbour class can exit.
    // UCP prefilters place a high byte in both classes, making the
    // word assertion unconditional (ng_asserts.cpp).
    let empty_non_word_end = graph.0[0][0].floating_empty;
    let empty_word_end = graph.0[1][1].floating_empty;
    (result.min != u32::MAX).then_some(Bounds {
        min: result.min.into(),
        max: maximum(result.max),
        min_non_word_end,
        max_non_word_end: maximum(max_non_word_end),
        // A virtual multibyte UTF-8 start can meet EOD directly
        // only if both neighbouring bytes may be non-word.
        empty_non_word_end,
        min_physical: min_physical.into(),
        min_leading: min_leading.into(),
        max_adjusted: if ucp && result.tails & (DELAYED | PENDING | BOUNDARY) == 0 {
            0
        } else {
            maximum(result.adjusted)
        },
        at_end,
        resolved_lookahead: result.tails & (BOUNDARY | DELAYED) != 0,
        before_end: result.before_end != 0,
        anchored: !result.unanchored,
        floating_empty: result.floating_empty,
        delayed_empty: !ucp && empty_non_word_end != empty_word_end,
    })
}
