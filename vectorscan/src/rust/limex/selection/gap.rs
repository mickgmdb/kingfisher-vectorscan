//! Accelerate delimited loops and bounded repeats at trigger boundaries.
//!
//! When the only path out of a region crosses one position, and all
//! its successors require the same literal byte, the last possible
//! occurrence of that byte bounds the useful life of the whole region.
//! A bounded repeat with a unique exit can instead postpone activation
//! through a report-free run. Both plans are checked against the graph.

use super::{Edge, Entry, Limex, State};
use crate::rust::shufti::Vermicelli;

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Gap {
    // Five bits for distance to the cut, three for the delimiter limit.
    code: u8,
    delimiter: u8,
    literal: u8,
}

impl Limex {
    fn reaches_byte(&self, pos: usize, b: u8) -> bool {
        self.reach(pos / 64, b) & (1 << (pos % 64)) != 0
    }

    fn simple_shift(&self, pos: usize) -> bool {
        let word = &self.words[pos / 64];
        let mask = 1u64 << (pos % 64);
        word.shift & mask != 0 && (word.stay | word.exception) & mask == 0
    }

    fn gap_edges(&self, pos: usize) -> Option<impl Iterator<Item = Edge> + '_> {
        let word = &self.words[pos / 64];
        let mask = 1u64 << (pos % 64);
        let extra = if word.exception & mask != 0 {
            self.outgoing(pos)
        } else {
            &[]
        };
        if extra.len() > 8 {
            return None;
        }
        Some(
            extra
                .iter()
                .copied()
                .chain((word.shift & mask != 0).then_some(Edge {
                    dest: pos as u32 + 1,
                    guard: 0,
                }))
                .chain((word.stay & mask != 0).then_some(Edge {
                    dest: pos as u32,
                    guard: 0,
                })),
        )
    }
}

impl Entry {
    fn trigger_end(&self) -> Option<usize> {
        let &[(w, bits)] = &*self.lanes else {
            return None;
        };
        bits.is_power_of_two()
            .then(|| w * 64 + bits.trailing_zeros() as usize + 1)
    }

    // Prevent two roles activated by the same trigger from losing
    // their simultaneous-report order. A fixed distinction in the
    // first three bytes of each continuation keeps them independent.
    pub(in crate::rust) fn independent(&self, peer: &Self, nfa: &Limex) -> bool {
        if !self.has_gap() || !peer.has_gap() {
            return false;
        }
        if self.gap.literal != peer.gap.literal {
            return true;
        }
        let pos = |entry: &Entry| entry.trigger_end().unwrap() + (entry.gap.code & 31) as usize;
        for a in nfa.gap_edges(pos(self)).unwrap() {
            'pair: for b in nfa.gap_edges(pos(peer)).unwrap() {
                let (mut a, mut b) = (a.dest as usize, b.dest as usize);
                for _ in 0..2 {
                    if !nfa.simple_shift(a) || !nfa.simple_shift(b) {
                        return false;
                    }
                    a += 1;
                    b += 1;
                    if !(0..=255).any(|v| nfa.reaches_byte(a, v) && nfa.reaches_byte(b, v)) {
                        continue 'pair;
                    }
                }
                return false;
            }
        }
        true
    }

    pub(in crate::rust) fn disable_gap(&mut self) {
        self.gap = Gap::default();
    }

    pub(in crate::rust) fn plan_gap(&mut self, engine: &Limex, role: usize, budget: &mut usize) {
        if let Some(gap) = self.gap_plan(engine, role, budget) {
            self.gap = gap;
        }
    }

    fn gap_plan(&self, nfa: &Limex, role: usize, budget: &mut usize) -> Option<Gap> {
        let start = self.trigger_end()?;
        let end = nfa.ends[role];
        if start >= end || !nfa.simple_shift(start - 1) {
            return None;
        }
        let cut = nfa.gap_edges(start)?.map(|e| e.dest as usize).max()?;
        if cut >= end || !(start + 2..=start + 31).contains(&cut) {
            return None;
        }
        let width = cut - start;
        if start / 64 != cut / 64 {
            return None;
        }
        // A second role starting in this word may acquire the older
        // activation's priority for simultaneous reports.
        let prior = role.checked_sub(2).map_or(0, |i| nfa.ends[i]);
        if end < (start / 64 + 1) * 64 || (role > 0 && prior / 64 == start / 64) {
            return None;
        }
        // Ignore assertions and exception filters. This can only
        // enlarge the set of possible successors. All numbers are
        // relative to the position of the final trigger byte.
        let mut rows = [0u32; 31];
        for pos in start..cut {
            for edge in nfa.gap_edges(pos)? {
                let target = edge.dest as usize;
                if !(start + 1..=cut).contains(&target) {
                    return None;
                }
                rows[pos - start] |= 1 << (target - start);
            }
        }
        // Only the cut may leave the region. It has no reports, and
        // every possible successor consumes the same single byte.
        let mut literal = None;
        for edge in nfa.gap_edges(cut)? {
            let target = edge.dest as usize;
            if target >= end {
                return None;
            }
            *budget = budget.checked_sub(1)?;
            let mut choices = (0..=255).filter(|&b| nfa.reaches_byte(target, b));
            let b = choices.next()?;
            if choices.next().is_some() || literal.is_some_and(|x| x != b) {
                return None;
            }
            literal = Some(b);
        }
        let literal = literal?;
        // No suffix path may reactivate the gap.
        if end - cut > 1024 {
            return None;
        }
        for pos in cut..end {
            if nfa
                .outgoing(pos)
                .iter()
                .any(|edge| (edge.dest as usize) < cut)
            {
                return None;
            }
        }
        // Choose a delimiter excluded by an initial self-loop.
        let p = (1..width).find(|&k| rows[0] & rows[k] & (1 << k) != 0)?;
        *budget = budget.checked_sub(1)?;
        let mut excluded = (0..=255).filter(|&b| !nfa.reaches_byte(start + p, b));
        let delimiter = excluded.next()?;
        if excluded.next().is_some() {
            return None;
        }
        let (mut delims, mut other) = (0u32, 0u32);
        for k in 1..width {
            let bit = 1u32 << k;
            *budget = budget.checked_sub(1)?;
            if (0..=255).any(|b| b != delimiter && nfa.reaches_byte(start + k, b)) {
                other |= bit
            }

            if nfa.reaches_byte(start + k, delimiter) {
                delims |= bit
            }
        }
        // Each bit denotes a successor before reading a byte. Treat
        // every non-delimiter as the union of all such bytes. Compute
        // the closure of any positive run between delimiters.
        let follow = |mut states: u32| {
            let mut result = 0;
            while states != 0 {
                result |= rows[states.trailing_zeros() as usize];
                states &= states - 1;
            }
            result
        };
        let mut high = rows[0];
        for n in 0..=7 {
            let mut possible = follow(high & other);
            loop {
                let more = follow(possible & other);
                if more & !possible == 0 {
                    break;
                }
                possible |= more;
            }
            // Only the first delimiter may be immediate. Adjacent
            // delimiters use the ordinary graph at scan time.
            let before = if n == 0 { high | possible } else { possible };
            if before & delims == 0 {
                if n == 0 {
                    return None;
                }
                return Some(Gap {
                    code: width as u8 | (n << 5),
                    delimiter,
                    literal,
                });
            }
            high = follow(before & delims);
        }
        None
    }

    #[inline]
    pub(in crate::rust) fn has_gap(&self) -> bool {
        self.gap.code != 0
    }
}

#[derive(Default)]
pub(in crate::rust) struct Pending {
    entries: [(u16, u8, u32); 8],
    window: Option<Window>,
    n: usize,
}
impl Pending {
    #[inline]
    pub(in crate::rust) fn due(&self, at: usize) -> bool {
        self.n != 0 && self.entries[self.n - 1].0 as usize <= at
    }

    // An older activation from a partial window is not covered by our
    // deadline. Leave it alone until the region is inactive again.
    #[inline(never)]
    pub(in crate::rust) fn skip(
        &mut self,
        nfa: &Limex,
        state: &State,
        entry: &Entry,
        view: &[u8],
        end: usize,
    ) -> bool {
        let start = entry.trigger_end().unwrap();
        let Gap {
            code,
            delimiter,
            literal,
        } = entry.gap;
        let pos = start + (code & 31) as usize;
        let existing = self.entries[..self.n]
            .iter()
            .position(|&(_, _, p)| p == start as u32);
        if existing.is_none()
            && (self.n == self.entries.len()
                || state.current.bits[start / 64] & Self::mask(start, code) != 0)
        {
            return false;
        }
        let window = if self
            .window
            .as_ref()
            .is_some_and(|w| w.key == (end as u16, code >> 5, delimiter, literal))
        {
            self.window.as_ref().unwrap()
        } else {
            // A new trigger without complete lookahead invalidates
            // any earlier deadline for the same role.
            let Some(window) = Window::find(entry.gap, view, end) else {
                if let Some(i) = existing {
                    self.entries[i..self.n].rotate_left(1);
                    self.n -= 1;
                }
                return false;
            };
            self.window.insert(window)
        };
        // Check the entry byte itself, then the next byte when every
        // alternative continues by an unconditional single shift.
        for &offset in window.offsets[..window.count as usize].iter().rev() {
            let at = offset as usize;
            if !nfa.reaches_byte(pos, view[at - 1]) {
                continue;
            }
            if at + 1 < view.len()
                && !nfa.gap_edges(pos).unwrap().any(|e| {
                    let dest = e.dest as usize;
                    !nfa.simple_shift(dest) || nfa.reaches_byte(dest + 1, view[at + 1])
                })
            {
                continue;
            }
            let idx = existing.unwrap_or_else(|| {
                self.n += 1;
                self.n - 1
            });
            self.entries[idx] = (
                existing.map_or(offset, |i| offset.max(self.entries[i].0)),
                code,
                start as u32,
            );
            self.entries[..self.n].sort_unstable_by_key(|r| std::cmp::Reverse(r.0));
            return false;
        }
        true
    }

    fn mask(start: usize, code: u8) -> u64 {
        ((1u64 << (code & 31)) - 1) << (start % 64)
    }

    // Retire only at existing trigger boundaries to preserve active
    // word order and avoid splitting learned cache windows. At the
    // end of this write the delimiters already killed all these bits.
    #[inline(never)]
    pub(in crate::rust) fn retire(&mut self, state: &mut State, at: usize) {
        while self.n != 0 {
            let (until, code, pos) = self.entries[self.n - 1];
            if at < until as usize {
                break;
            }
            self.n -= 1;
            let w = pos as usize / 64;
            if state.current.bits[w] == 0 {
                continue;
            }
            state.current.bits[w] &= !Self::mask(pos as usize, code);
            if state.current.bits[w] == 0 {
                state.current.live.retain(|&word| word != w);
            }
        }
    }
}

// Consumers of one trigger can share the delimiter and literal
// searches. Callers bound the view to 16-bit offsets, including any
// stream history. Excess candidates or an incomplete window use the NFA.
struct Window {
    key: (u16, u8, u8, u8),
    count: u8,
    offsets: [u16; 12],
}
impl Window {
    fn find(
        Gap {
            code,
            delimiter,
            literal,
        }: Gap,
        view: &[u8],
        end: usize,
    ) -> Option<Self> {
        if view.len() - end < 512 {
            return None;
        }
        let mut limit = end;
        let stop = view.len().min(end + 1024);
        let delim = Vermicelli::byte(delimiter, false, false);
        for i in 0..=code >> 5 {
            let k = delim.find(&view[limit..stop])?;
            if k == 0 && i != 0 {
                return None;
            }
            limit += k;
            if i == code >> 5 {
                break;
            }
            limit += 1;
        }
        if limit + 1 >= view.len() {
            return None;
        }
        // The first impossible delimiter can itself take the exit.
        // Its following byte must also be present in the same view.
        let mut from = end + 1;
        let needle = Vermicelli::byte(literal, false, false);

        let mut offsets = [0u16; 12];
        let mut count = 0;
        while let Some(k) = needle.find(&view[from..limit + 2]) {
            let at = from + k;
            *offsets.get_mut(count)? = at as u16;
            count += 1;
            from = at + 1;
        }
        Some(Self {
            key: (end as u16, code >> 5, delimiter, literal),
            count: count as u8,
            offsets,
        })
    }
}

// A run of the form first middle{0,n} last delimiter can be evaluated
// before installing any live positions. This is a property of the
// compiled position graph. Context checks are only a hint about which
// graph to inspect, including on reloaded databases.
impl Entry {
    pub(in crate::rust) fn plan_repeat(
        &mut self,
        nfa: &Limex,
        role: usize,
        middle: &[u64; 4],
        repeat: u8,
    ) {
        if self.has_gap() {
            return;
        }
        let Some(trigger) = self.trigger_end() else {
            return;
        };
        let first = trigger + 1;
        let last = first + repeat as usize + 1;
        let delimiter = last + 1;
        if delimiter >= nfa.ends[role]
            || !nfa.simple_shift(trigger - 1)
            || !nfa.simple_shift(trigger)
            || !nfa.simple_shift(last - 1)
            || !nfa.simple_shift(last)
        {
            return;
        }
        // Every optional branch either consumes another middle
        // position or jumps directly to the mandatory last position.
        for pos in first..last - 1 {
            let word = &nfa.words[pos / 64];
            let bit = 1 << (pos % 64);
            if word.shift & word.exception & !word.stay & bit == 0 {
                return;
            }
            let [edge] = nfa.outgoing(pos) else { return };
            if edge.dest as usize != last || edge.guard != 0 {
                return;
            }
        }
        for byte in 0..=255u8 {
            let member = middle[byte as usize / 64] & (1 << (byte % 64)) != 0;
            // Last is a subset of middle. A delimiter cannot be part of
            // the run. Thus the first nonmember is the only possible cut.
            if member && nfa.reaches_byte(delimiter, byte)
                || !member && nfa.reaches_byte(last, byte)
            {
                return;
            }
            // Saved exception gates may be more restrictive than
            // their destination's reach. Check every optional jump.
            if nfa.reaches_byte(last, byte) {
                let mut pos = first;
                while pos < last - 1 {
                    let w = &nfa.words[pos / 64];
                    let stop = ((pos / 64 + 1) * 64).min(last - 1);
                    if w.exception_offset != 0 {
                        let map = &nfa.reach_maps[w.reach_map as usize];
                        let idx = w.reach_base as usize + map[byte as usize] as usize;
                        let gate = nfa.reach_table[idx + w.exception_offset as usize];
                        let mask = (u64::MAX << (pos % 64)) & (u64::MAX >> (63 - (stop - 1) % 64));
                        if gate & mask != mask {
                            return;
                        }
                    }
                    pos = stop;
                }
            }
            let mut pos = first + 1;
            while pos < last {
                let stop = ((pos / 64 + 1) * 64).min(last);
                let mask = (u64::MAX << (pos % 64)) & (u64::MAX >> (63 - (stop - 1) % 64));
                let expected = if member { mask } else { 0 };
                if nfa.reach(pos / 64, byte) & mask != expected {
                    return;
                }
                pos = stop;
            }
        }
        // A zero code has no gap delimiter. Its otherwise unused
        // literal byte holds the number of optional positions.
        self.gap.literal = repeat;
    }

    #[inline]
    pub(in crate::rust) fn has_repeat(&self) -> bool {
        self.gap.code == 0 && self.gap.literal != 0
    }
}

// Delay only through a report-free part of this write. If a competing
// activation intervenes, put every position back at the original start.
// No part of this buffer survives a write or enters a checkpoint.
#[derive(Default)]
pub(in crate::rust) struct Delayed {
    pub(in crate::rust) len: usize,
    count: usize,
    positions: [(u32, u32); 4],
}

impl Delayed {
    #[inline]
    pub(in crate::rust) fn active(&self) -> bool {
        self.count != 0
    }

    #[inline(never)]
    pub(in crate::rust) fn defer(
        &mut self,
        nfa: &Limex,
        state: &State,
        core: Option<u16>,
        entry: &Entry,
        span: &crate::rust::shufti::Shufti,
        input: &[u8],
    ) -> bool {
        if self.count == self.positions.len() || input.len() < 6 {
            return false;
        }
        let trigger = entry.trigger_end().unwrap();
        let first = trigger + 1;
        let repeat = entry.gap.literal as usize;
        let last = first + repeat + 1;
        let delimiter = last + 1;
        // Leave the last byte of this write to the ordinary transition,
        // which owns the final-LF and right-edge probes.
        let limit = (repeat + 4).min(input.len() - 1);
        let Some(n) = span.find_nonmember(&input[2..limit]) else {
            return false;
        };
        let at = 2 + n;
        if n == 0
            || (self.active() && self.len != at + 1)
            || !nfa.reaches_byte(trigger, input[0])
            || !nfa.reaches_byte(first, input[1])
            || !nfa.reaches_byte(last, input[at - 1])
            || !nfa.reaches_byte(delimiter, input[at])
        {
            return false;
        }

        // Older residuals must stay ahead of the deferred words. Arcs
        // cannot leave an expression, so exclude all live expressions
        // touching a word of this run, including partial boundary words.
        let lo = (trigger - 1) / 64;
        let hi = delimiter / 64;
        let left = nfa.ends.partition_point(|&end| end <= lo * 64);
        let right = nfa.ends.partition_point(|&end| end < (hi + 1) * 64);
        let first_word = if left == 0 {
            0
        } else {
            nfa.ends[left - 1] / 64
        };
        let last_word = nfa
            .ends
            .get(right)
            .map_or(nfa.words.len(), |&end| end.div_ceil(64));
        if state
            .current
            .live
            .iter()
            .any(|&w| (first_word..last_word).contains(&w))
            || self.positions[..self.count]
                .iter()
                .any(|&(before, after)| before as usize / 64 <= hi && after as usize / 64 >= lo)
            // Blocks with no required roots advance only the active
            // suffixes. A streaming core may insert additional words.
            || (!self.active() && core.is_some_and(|tag| !nfa.stays_in_core(tag, &input[..=at])))
        {
            return false;
        }
        self.len = at + 1;
        self.positions[self.count] = ((trigger - 1) as u32, delimiter as u32);
        self.count += 1;
        true
    }

    #[inline]
    pub(in crate::rust) fn apply(&mut self, state: &mut State, advanced: bool) {
        for &(before, after) in &self.positions[..self.count] {
            let pos = if advanced { after } else { before } as usize;
            state.current.insert(pos / 64, 1 << (pos % 64));
        }
        self.count = 0;
    }
}
