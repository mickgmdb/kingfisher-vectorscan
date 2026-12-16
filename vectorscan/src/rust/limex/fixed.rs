//! A floating chain A B R{n} Z over arbitrary byte classes. The two
//! prefix bytes may start a new match even while an earlier candidate
//! is in the repeat. A counter alone cannot represent these overlaps.
//! Within an input slice, look back by the fixed width. Across writes,
//! retain the same live positions as the ordinary LimEx graph.

mod ending;
mod rotation;
use super::{Active, Delivered, Edge, Limex, State, ACCEPT};
use crate::rust::repeat::{ClassRepeat, Escape};
pub(super) use rotation::RunState;

#[derive(Clone, Debug)]
pub(super) enum Run {
    Class(ClassRepeat),
    Chain(Chain),
    Ending(ending::Ending),
    Classes(Box<super::class::Tables>),
    Mixed(super::class::mixed::Mixed),
}

impl Run {
    pub(super) fn heap_bytes(&self) -> usize {
        std::mem::size_of_val(self)
            + match self {
                Self::Class(_) => 0,
                Self::Mixed(m) => m.bytes(),
                Self::Classes(rows) => {
                    std::mem::size_of_val(&**rows)
                        + rows.split.len()
                        + rows.ascii.as_deref().map_or(0, std::mem::size_of_val)
                }
                Self::Chain(chain) => std::mem::size_of_val(&*chain.classes),
                Self::Ending(end) => std::mem::size_of_val(&*end.classes),
            }
    }
}

const FIRST: u8 = 1;
const SECOND: u8 = 2;
const REPEAT: u8 = 4;
const LAST: u8 = 8;

#[derive(Clone, Debug)]
pub(super) struct Chain {
    enter: Escape,
    escape: Escape,
    classes: Box<[u8; 256]>,
    width: u16,
}

impl Limex {
    pub(in crate::rust) fn accelerate_fixed_chain(&mut self) {
        if let Some(chain) = Chain::from_graph(self) {
            *self = Self {
                run_class: Some(Box::new(Run::Chain(chain))),
                reports: 1,
                ends: std::mem::take(&mut self.ends),
                ..Self::default()
            };
        }
    }
}

impl Chain {
    fn width(&self) -> usize {
        usize::from(self.width)
    }
    fn verified_width(graph: &Limex, guard: u32, max: usize) -> Option<usize> {
        let width = graph.positions();
        // Only a compacted graph with one unconditional forward shift
        // from each nonterminal state, and one checked final report.
        if !(67..=max).contains(&width)
            || graph.words.len() != width.div_ceil(64)
            || graph.reports != 1
            || graph.som
            || graph.relative_width != 0
            || graph.looks != guard
            || graph.prefixes.is_some()
            || graph.first != 1
            || !graph.starts.is_empty()
            || !graph.guarded.is_empty()
            || !graph.exceptions.is_empty()
            || graph.edge_sets != [0, 0, 1]
            || graph.edges
                != [Edge {
                    dest: ACCEPT,
                    guard,
                }]
        {
            return None;
        }
        let terminal = 1u64 << ((width - 1) % 64);
        let last = graph.words.len() - 1;
        for (i, word) in graph.words.iter().enumerate() {
            if word.stay != 0
                || word.shift != if i == last { terminal - 1 } else { u64::MAX }
                || word.exception != if i == last { terminal } else { 0 }
            {
                return None;
            }
        }
        Some(width)
    }
    fn from_graph(graph: &Limex) -> Option<Self> {
        let width = Self::verified_width(graph, 0, 4099)?;
        let terminal = 1u64 << ((width - 1) % 64);
        let last = graph.words.len() - 1;
        // Check all 256 columns, including the high bytes. Every
        // position strictly between AB and Z must have the same reach.
        let mut classes = Box::new([0u8; 256]);
        for byte in 0..=u8::MAX {
            let first = graph.reach(0, byte);
            let repeat = first & 4 != 0;
            for (i, word) in graph.words.iter().enumerate() {
                let middle = word.shift & if i == 0 { !3 } else { u64::MAX };
                if graph.reach(i, byte) & middle != if repeat { middle } else { 0 } {
                    return None;
                }
            }
            let tail = graph.reach(last, byte) & terminal != 0;
            classes[byte as usize] = (first & 7) as u8 | (u8::from(tail) * LAST);
        }
        Some(Self {
            enter: Escape::new(&classes.map(|v| v & FIRST == 0)),
            escape: Escape::new(&classes.map(|v| v & REPEAT != 0)),
            classes,
            width: width as u16,
        })
    }

    #[inline]
    fn has(&self, byte: u8, class: u8) -> bool {
        self.classes[byte as usize] & class != 0
    }

    // End offsets are exclusive and relative to this slice.
    pub(super) fn scan(
        &self,
        state: &mut State,
        mut data: &[u8],
        mut report: impl FnMut(u64, u64) -> bool,
    ) -> bool {
        let Some(&last) = data.last() else {
            return false;
        };
        let end = state.offset + data.len() as u64;
        if data.len() > 16 {
            state.unrotate();
        }
        if matches!(state.run, RunState::Plain) && state.current.live.is_empty() {
            let Some(start) = self.enter.find(data) else {
                state.offset = end;
                state.previous = Some(last);
                return false;
            };
            data = &data[start..];
        }
        let base = end - data.len() as u64;
        if data.len() <= 16 {
            return self.short(state, base, data, report);
        }
        let mut recent = 0u8;
        let mut emit = |consumed: usize| {
            let lag = data.len() - consumed;
            if lag < 2 {
                recent |= 1 << lag;
            }
            report(0, base + consumed as u64)
        };
        if (!state.current.live.is_empty() && self.crossing(&state.current, data, &mut emit))
            || self.contained(data, &mut emit)
        {
            return true;
        }
        state.next.clear();
        self.suffixes(data, &mut state.next);
        if !state.current.live.is_empty() && data.len() < self.width() - 1 {
            self.carry(&state.current, data, &mut state.next);
        }
        if recent & 1 != 0 {
            insert(&mut state.next, self.width() - 1);
        }
        for lag in 0..2 {
            if recent & (1 << lag) != 0 {
                let offset = end - lag;
                state.reports.mark_dirty(0);
                state.reports.last[0][offset as usize & 1] = Delivered { offset, bits: 1 };
            }
        }
        std::mem::swap(&mut state.current, &mut state.next);
        state.offset = end;
        state.previous = Some(last);
        false
    }

    // The old bit q has already consumed q+1 bytes. For q >= 1 only
    // R bytes and the final Z remain. The first non-R byte may be Z.
    // Visit bits from high to low so callbacks are ordered by end.
    fn crossing(&self, active: &Active, data: &[u8], emit: &mut impl FnMut(usize) -> bool) -> bool {
        let max = self.width() - 2;
        let n = data.len().min(max);
        let through = self.escape.find(&data[..n]).map_or(n, |i| i + 1);
        let min = max + 1 - through;
        for w in (min / 64..=max / 64).rev() {
            let mut bits = active.bits[w];
            if w == min / 64 {
                bits &= u64::MAX << (min % 64);
            }
            if w == max / 64 {
                bits &= through_bit(max);
            }
            while bits != 0 {
                let bit = 63 - bits.leading_zeros() as usize;
                let i = max - (w * 64 + bit);
                if self.has(data[i], LAST) && emit(i + 1) {
                    return true;
                }
                bits ^= 1 << bit;
            }
        }
        // Only A was consumed at the previous boundary.
        data.len() > max
            && active.bits[0] & 1 != 0
            && self.has(data[0], SECOND)
            && self.has(data[max], LAST)
            && self.escape.find(&data[1..max]).is_none()
            && emit(max + 1)
    }

    fn contained(&self, data: &[u8], emit: &mut impl FnMut(usize) -> bool) -> bool {
        let count = data.len().saturating_sub(self.width() - 1);
        let mut start = 0;
        while start < count {
            if !self.has(data[start], FIRST) {
                let Some(skip) = self.enter.find(&data[start..count]) else {
                    break;
                };
                start += skip;
            }
            // A failed R at k rules out every start through k-2.
            let check = start + self.width() - 2;
            if !self.has(data[check], REPEAT) {
                start = check - 1;
                continue;
            }
            let stop = self
                .escape
                .find(&data[start + 2..data.len() - 1])
                .map_or(data.len() - 1, |i| start + 2 + i);
            let limit = (stop + 2).saturating_sub(self.width());
            while start < limit {
                if self.has(data[start], FIRST)
                    && self.has(data[start + 1], SECOND)
                    && self.has(data[start + self.width() - 1], LAST)
                    && emit(start + self.width())
                {
                    return true;
                }
                start += 1;
                if start % 32 == 0 && start + 32 < limit && !self.has(data[start], FIRST) {
                    let Some(skip) = self.enter.find(&data[start..limit]) else {
                        break;
                    };
                    start += skip;
                }
            }
            start = stop - 1;
        }
        false
    }

    // Recreate the live suffixes in position order. A non-R at k can
    // still be B, but no earlier A can have survived through that byte.
    fn suffixes(&self, data: &[u8], next: &mut Active) {
        let tail = &data[data.len().saturating_sub(self.width() - 1)..];
        let Some(first) = self.enter.find(tail) else {
            return;
        };
        let end = tail.len() - 1;
        if self.has(tail[end], FIRST) {
            insert(next, 0);
        }
        for i in (first..end).rev() {
            if self.has(tail[i], FIRST) && self.has(tail[i + 1], SECOND) {
                insert(next, end - i);
            }
            if !self.has(tail[i + 1], REPEAT) {
                break;
            }
        }
    }

    // Shift the earlier positions that are still in R. Old position
    // zero needs a separate check for B and then the rest of the run.
    fn carry(&self, active: &Active, data: &[u8], next: &mut Active) {
        let n = data.len();
        if self.escape.find(&data[1..]).is_some() {
            return;
        }
        if active.bits[0] & 1 != 0 && self.has(data[0], SECOND) {
            insert(next, n);
        }
        if !self.has(data[0], REPEAT) {
            return;
        }
        let max = self.width() - 2 - n;
        let shift = n % 64;
        for &w in &active.live {
            if w > max / 64 {
                continue;
            }
            let mut bits = active.bits[w];
            if w == 0 {
                bits &= !1;
            }
            if w == max / 64 {
                bits &= through_bit(max);
            }
            let dst = w + n / 64;
            insert_word(next, dst, bits << shift);
            if shift != 0 {
                insert_word(next, dst + 1, bits >> (64 - shift));
            }
        }
    }
}

fn through_bit(pos: usize) -> u64 {
    u64::MAX >> (63 - pos % 64)
}

fn insert(active: &mut Active, pos: usize) {
    insert_word(active, pos / 64, 1 << (pos % 64));
}

// A fixed chain can never have more live entries than mask words.
// Avoid a final geometric growth from 64 to 128 slots for a graph
// with 65 words. Sparse chains still allocate only as they fill.
#[inline]
fn insert_word(active: &mut Active, word: usize, bits: u64) {
    if bits != 0 && active.bits[word] == 0 && active.live.len() == active.live.capacity() {
        let remaining = active.bits.len() - active.live.len();
        if remaining < active.live.len().max(4) {
            active.live.reserve_exact(remaining);
        }
    }
    active.insert(word, bits);
}

#[cfg(test)]
mod tests;
