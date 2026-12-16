//! The small-write compiler builds and minimizes a DFA for each
//! expression before merging their reports. A probe of the raw position
//! sets can be much larger than the resulting product.
use super::super::{assertions, selection::Roots, ACCEPT};
use super::Limex;
use std::collections::HashMap;

// Bound both scratch space and compile time on arbitrary snapshots.
// Ignore expressions straddling the last word and stop on a large
// guard set. A failed probe leaves the ordinary short-block cutoff.
const WORDS: usize = 10;
// Same product limit as DFA_MERGE_MAX_STATES in the original
// small-write builder. The other caps bound temporary compile work.
const LIMIT: usize = 8000;
const MAX_WORK: usize = 8_000_000;
const MAX_COMPONENT_STATES: usize = 1024;
const MAX_PAIRS: usize = 2_000_000;

// Word membership, LF, CR and UTF-8 continuation bytes distinguish
// the assertion masks. An additional row represents start-of-data.
const TAGS: [u8; 6] = *b" a\n\r\x80\xc0";
const START: usize = TAGS.len();
type Bits = [u64; WORDS];
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq)]
struct State {
    // Delayed assertions report on the following transition. Distinct
    // report masks separate states even when their live positions agree.
    active: Bits,
    prev: usize,
    deferred: bool,
    exhausted: bool,
}
impl Limex {
    pub(super) fn exceeds_small_write(
        &self,
        roots: Option<&Roots>,
        patterns: &[crate::Pattern],
    ) -> bool {
        let end = self
            .ends
            .iter()
            .copied()
            .take_while(|&end| end <= WORDS * 64)
            .last()
            .unwrap_or_default();
        if end == 0 {
            return false;
        }
        let words = end.div_ceil(64);
        let mut starts = Bits::default();
        let mut guards = Vec::new();
        for edge in self.guarded.iter().chain(
            roots
                .into_iter()
                .flat_map(|r| r.start.iter().take(64).flat_map(|r| r.iter())),
        ) {
            let pos = edge.dest as usize;
            if pos >= end {
                continue;
            }
            if edge.guard == 0 {
                starts[pos / 64] |= 1 << (pos % 64);
            } else {
                if guards.len() >= 64 {
                    return false;
                }
                guards.push(*edge);
            }
        }

        starts[0] |= self.first;
        for row in &self.starts {
            for &(w, bits) in row.iter().take(WORDS) {
                if w < words {
                    starts[w] |= bits;
                }
            }
        }
        let mut init = [[starts; START]; START + 1];
        for (prev, row) in init.iter_mut().enumerate() {
            for (b, dest) in TAGS.iter().zip(row) {
                let mask = assertions(TAGS.get(prev).copied(), Some(*b), false, false, None);
                for edge in &guards {
                    if edge.guard & !mask == 0 {
                        let p = edge.dest as usize;
                        // The virtual start predecessor for a UTF-8
                        // assertion excludes leading multibyte bytes
                        // (ng_asserts.cpp, makeClone on startDs).
                        if TAGS.get(prev) == Some(&0xc0)
                            && patterns[self.ends.partition_point(|&end| end <= p)]
                                .flags
                                .contains(crate::Flag::UTF8)
                        {
                            continue;
                        }
                        dest[p / 64] |= 1 << (p % 64);
                    }
                }
            }
        }
        let mut alphabet = Vec::new();
        for b in 0..=255 {
            let mut reach = Bits::default();
            for (w, r) in reach.iter_mut().enumerate().take(words) {
                *r = self.reach(w, b);
            }
            if !end.is_multiple_of(64) {
                reach[words - 1] &= (1 << (end % 64)) - 1;
            }
            let tag = if matches!(b, b'\n' | b'\r') {
                b
            } else if (0x80..=0xbf).contains(&b) {
                0x80
            } else if (0xc0..=0xf4).contains(&b) {
                0xc0
            } else if regex_syntax::is_word_byte(b) {
                b'a'
            } else {
                b' '
            };
            let col = (TAGS.iter().position(|t| *t == tag).unwrap(), reach);
            if !alphabet.contains(&col) {
                alphabet.push(col);
            }
        }
        let mut parts = Vec::new();
        let mut lo = 0;
        let mut work = 0;
        for (&hi, p) in self.ends.iter().zip(patterns).take(64) {
            if hi > end {
                break;
            }
            let config = Component {
                init: &init,
                alphabet: &alphabet,
                lo,
                hi,
                once: p.flags.contains(crate::Flag::SINGLEMATCH),
            };
            let Some(part) = self.component(config, &mut work) else {
                return false;
            };
            if part.rows(alphabet.len()) > 1 {
                parts.push(part);
            }
            lo = hi;
        }
        let cols = alphabet.len();
        // Larger tables tend to reach the cutoff sooner.
        parts.sort_unstable_by_key(|p| p.rows(cols));
        let Some(mut product) = parts.pop() else {
            return false;
        };
        // Reuse the pair index. Each merge resets only the reachable
        // pairs, even if the full Cartesian product is much larger.
        let mut pairs = Vec::new();
        while let Some(next) = parts.pop() {
            if work > MAX_WORK {
                return false;
            }
            match product.merge(&next, cols, &mut work, &mut pairs) {
                Some(true) => {
                    return true;
                }
                Some(false) => (),
                None => {
                    return false;
                }
            }
        }
        false
    }

    fn component(&self, c: Component<'_>, work: &mut usize) -> Option<Table> {
        let mut owner = Bits::default();
        for p in c.lo..c.hi {
            owner[p / 64] |= 1 << (p % 64);
        }
        let mut todo = vec![
            State {
                prev: START,
                ..State::default()
            },
            State::default(),
        ];
        let mut seen = HashMap::from([(todo[0], 0u16), (todo[1], 1u16)]);
        let mut rows = Vec::new();
        let mut outputs = Vec::new();
        let mut conditions = Vec::new();
        let mut j = 0;
        let words = c.hi.div_ceil(64);
        let first = c.lo / 64;
        while let Some(&state) = todo.get(j) {
            j += 1;
            let mut dest = Bits::default();
            let mut immediate = false;
            let mut eod = false;
            let mut deferred = [false; START];
            let left = TAGS.get(state.prev).copied();
            conditions.clear();
            for w in first..words {
                let bits = state.active[w];
                let word = &self.words[w];
                let shift = bits & word.shift;
                dest[w] |= (shift << 1) | (bits & word.stay);
                if w + 1 < words {
                    dest[w + 1] |= shift >> 63;
                }
                let mut except = bits & word.exception;
                while except != 0 {
                    let p = 64 * w + except.trailing_zeros() as usize;
                    except &= except - 1;
                    for edge in self.outgoing(p) {
                        *work += 1;
                        if *work > MAX_WORK {
                            return None;
                        }
                        if edge.dest & ACCEPT != 0 {
                            if edge.guard == 0 {
                                immediate = true;
                            } else {
                                eod |= edge.guard & !assertions(left, None, true, false, None) == 0;
                                for (t, &b) in TAGS.iter().enumerate() {
                                    deferred[t] |= edge.guard
                                        & !assertions(left, Some(b), false, false, None)
                                        == 0;
                                }
                            }
                        } else if !(c.lo..c.hi).contains(&(edge.dest as usize)) {
                            return None;
                        } else if edge.guard == 0 {
                            let p = edge.dest as usize;
                            dest[p / 64] |= 1 << (p % 64);
                        } else {
                            if conditions.len() >= 64 {
                                return None;
                            }
                            conditions.push(*edge);
                        }
                    }
                }
            }
            // A delayed callback has a different end, even when the
            // same rule also accepts at the current byte.
            outputs.push(u16::from(immediate) + 2 * u16::from(eod) + 4 * u16::from(state.deferred));
            *work += c.alphabet.len() * (conditions.len() + words - first);
            if *work > MAX_WORK || todo.len() > MAX_COMPONENT_STATES {
                return None;
            }
            for &(tag, ref reach) in c.alphabet {
                let exhausted = state.exhausted || c.once && (immediate || deferred[tag]);
                let mut next = State {
                    prev: tag,
                    deferred: deferred[tag],
                    exhausted,
                    ..State::default()
                };
                if !exhausted {
                    let mask = assertions(left, Some(TAGS[tag]), false, false, None);
                    next.active = dest;
                    for edge in &conditions {
                        if edge.guard & !mask == 0 {
                            let pos = edge.dest as usize;
                            next.active[pos / 64] |= 1 << (pos % 64);
                        }
                    }
                    for k in first..words {
                        next.active[k] =
                            (next.active[k] | c.init[state.prev][tag][k]) & reach[k] & owner[k];
                    }
                }
                let id = *seen.entry(next).or_insert_with(|| {
                    todo.push(next);
                    (todo.len() - 1) as u16
                });
                rows.push(id);
            }
        }
        Table::minimize(outputs, &rows, c.alphabet.len(), work)
    }
}

struct Component<'a> {
    init: &'a [[Bits; START]; START + 1],
    alphabet: &'a [(usize, Bits)],
    lo: usize,
    hi: usize,
    once: bool,
}

// The reports of separate rules are disjoint, so the product of
// their minimized states needs no additional output sets here.
struct Table {
    start: [u16; 2],
    transitions: Vec<u16>,
}
impl Table {
    fn rows(&self, cols: usize) -> usize {
        self.transitions.len() / cols
    }
    // Refine equal-output partitions until every member transitions
    // to the same partition for every alphabet column. IDs are assigned
    // in first occurrence order, so equal counts imply stable IDs.
    fn minimize(
        mut classes: Vec<u16>,
        rows: &[u16],
        cols: usize,
        work: &mut usize,
    ) -> Option<Self> {
        let mut ids = Vec::with_capacity(classes.len());
        let mut key = Vec::with_capacity(cols + 1);
        let mut transitions = Vec::new();
        let mut count = 0;
        loop {
            *work += rows.len();
            if *work > MAX_WORK {
                return None;
            }
            let mut distinct = HashMap::new();
            ids.clear();
            transitions.clear();
            for (i, row) in rows.chunks_exact(cols).enumerate() {
                key.clear();
                key.push(classes[i]);
                key.extend(row.iter().map(|&s| classes[s as usize]));
                let id = if let Some(&id) = distinct.get(&key) {
                    id
                } else {
                    let id = distinct.len() as u16;
                    transitions.extend_from_slice(&key[1..]);
                    distinct.insert(key.clone(), id);
                    id
                };
                ids.push(id);
            }
            if distinct.len() == count {
                return Some(Self {
                    start: [ids[0], ids[1]],
                    transitions,
                });
            }
            count = distinct.len();
            std::mem::swap(&mut classes, &mut ids);
        }
    }

    // Seed both the anchored and floating entries. Explore only
    // reachable pairs and abandon this product at the native limit.
    fn merge(
        &mut self,
        right: &Self,
        cols: usize,
        work: &mut usize,
        seen: &mut Vec<u16>,
    ) -> Option<bool> {
        let width = right.rows(cols);
        let size = self.rows(cols) * width;
        *work += size.saturating_sub(seen.len());
        if size > MAX_PAIRS || *work > MAX_WORK {
            return None;
        }
        if seen.len() < size {
            seen.resize(size, u16::MAX);
        }
        let mut todo = Vec::new();
        let mut add = |a: u16, b: u16, todo: &mut Vec<(u16, u16)>| {
            let slot = &mut seen[usize::from(a) * width + usize::from(b)];
            if *slot == u16::MAX {
                *slot = todo.len() as u16;
                todo.push((a, b));
            }
            *slot
        };
        let start = std::array::from_fn(|i| add(self.start[i], right.start[i], &mut todo));
        let mut transitions = Vec::new();
        let mut j = 0;
        while let Some(&(a, b)) = todo.get(j) {
            j += 1;
            *work += cols;
            if *work > MAX_WORK {
                return None;
            }
            let l = usize::from(a) * cols;
            let r = usize::from(b) * cols;
            for k in 0..cols {
                let to = add(self.transitions[l + k], right.transitions[r + k], &mut todo);
                if usize::from(to) >= LIMIT {
                    return Some(true);
                }
                transitions.push(to);
            }
        }
        for (a, b) in todo {
            seen[usize::from(a) * width + usize::from(b)] = u16::MAX;
        }
        self.start = start;
        self.transitions = transitions;
        Some(false)
    }
}
