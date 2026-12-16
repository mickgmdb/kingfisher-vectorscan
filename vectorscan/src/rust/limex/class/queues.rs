//! Large independent class banks are merged as outfix DFAs. The
//! priority queue is visible on ties when the product does not fit.
//! Only count states at compile time. Scanning still uses class masks.
use super::{Limex, Tables};
use crate::Pattern;
use regex_syntax::hir::{Class, HirKind};
use std::collections::HashSet;

// rose_build_merge.cpp uses a greedy merge with a limit of 8,000
// states before minimization. This implementation handles two queues
// of class components from one native merge chunk.
const MAX_STATES: usize = 8000;
const CHUNK_SIZE: usize = 200;
const COMPONENTS: [u8; 3] = [SCALAR, WORD, NONWORD];

// State of the product before consuming the next byte. The two pending
// masks distinguish guards that need a word byte from those that need a
// nonword byte. For a shared UTF-8 suffix the countdown suffices.

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
struct Product {
    accepts: u32,
    retired: u32,
    word: u32,
    other: u32,
    continuation: u8,
}

#[derive(Default)]
struct Graph {
    alphabet: Vec<(u32, bool, u8)>,
    utf8: u32,
    ordinary: u32,
    boundary: u32,
    same: u32,
    once: u32,
    aliases: Vec<u32>,
}

impl Graph {
    // Components of one source can share a report. Collapse these
    // reports in the existing machine, but keep the new component
    // independent until it passes the pre-minimization size check.
    // Exhaustible alternatives must retain individual pending states.
    fn canonical(&self, mut mask: u32, report: bool, added: u32) -> u32 {
        for &all in &self.aliases {
            let group = all & !added;
            if (report || group & self.once == 0) && mask & group != 0 {
                mask = (mask & !group) | (group & group.wrapping_neg());
            }
        }
        mask
    }

    fn fits(&self, lanes: u32, added: u32, budget: &mut usize) -> Option<bool> {
        let mut alphabet = self
            .alphabet
            .iter()
            .map(|&(reach, word, ty)| {
                (
                    reach & lanes,
                    word,
                    if lanes & self.utf8 == 0 { 0 } else { ty },
                )
            })
            .collect::<Vec<_>>();
        alphabet.sort_unstable();
        alphabet.dedup();
        let mut known = HashSet::new();
        let mut queue = vec![Product::default()];
        known.insert(Product::default());
        let mut cursor = 0;
        while cursor < queue.len() {
            *budget = budget.checked_sub(alphabet.len())?;
            let s = queue[cursor];
            for &(mut active, word, ty) in &alphabet {
                let remaining = if ty == 1 {
                    if s.continuation == 1 {
                        active = lanes & self.utf8;
                    }
                    s.continuation.saturating_sub(1)
                } else {
                    ty.saturating_sub(1)
                };
                let prior = if word { s.word } else { s.other };
                let hits = (prior | (self.ordinary & active)) & !s.retired;
                let retired = s.retired | (hits & self.once);
                // A state that just retired a report can still carry
                // a distinct end-of-data accept on the same byte.
                let (on_word, on_other) = if word {
                    (self.same, self.boundary)
                } else {
                    (self.boundary, self.same)
                };
                let dest = Product {
                    accepts: self.canonical(hits, true, added),
                    retired,
                    word: self.canonical(active & on_word & !retired, false, added),
                    other: self.canonical(active & on_other & !s.retired, false, added),
                    continuation: if self.utf8 & lanes & !retired == 0 {
                        0
                    } else {
                        remaining
                    },
                };
                if known.insert(dest) {
                    queue.push(dest);
                    if queue.len() > MAX_STATES {
                        return Some(false);
                    }
                }
            }
            cursor += 1;
        }
        // A non-exhaustible component cannot reach the dead state,
        // which still occupies a row of the native machine.
        Some(queue.len() + usize::from(lanes & !self.once != 0) <= MAX_STATES)
    }
}

const WORD: u8 = 1;
const SCALAR: u8 = 2;
const NONWORD: u8 = 4;

// Only model a single common UTF-8 suffix language. Other class shapes
// retain the normal graph order, including classes with holes above ASCII.
fn scalar(pattern: &Pattern) -> Option<bool> {
    let hir = crate::rust::parser::parse(pattern, false).ok()?;
    let mut expr = &hir;
    loop {
        match expr.kind() {
            HirKind::Capture(c) => expr = &c.sub,
            HirKind::Concat(parts) => expr = parts.first()?,
            HirKind::Literal(l) if l.0.is_ascii() => return Some(false),
            HirKind::Class(Class::Unicode(c)) => {
                let last = c.ranges().last()?;
                return if last.end().is_ascii() {
                    Some(false)
                } else if last.start() <= '\u{80}' && last.end() == char::MAX {
                    Some(true)
                } else {
                    None
                };
            }
            HirKind::Class(Class::Bytes(c)) if c.ranges().last()?.end().is_ascii() => {
                return Some(false)
            }
            _ => return None,
        }
    }
}

impl Limex {
    pub(in crate::rust) fn plan_class_queues(
        &mut self,
        patterns: &[Pattern],
        sources: &[(u32, u32)],
    ) {
        let Some(super::super::fixed::Run::Classes(table)) = self.run_class.as_deref_mut() else {
            return;
        };
        if let Some(plan) = plan(table, patterns, sources) {
            table.split = plan;
        }
    }
}

fn plan(t: &Tables, patterns: &[Pattern], sources: &[(u32, u32)]) -> Option<Box<[u8]>> {
    let ascii = t.ascii.as_deref()?;
    if t.once.count_ones() < 4
        || t.once.count_ones() as usize == patterns.len()
        || patterns.len() > 32
        || sources.len() > CHUNK_SIZE
    {
        return None;
    }
    // Bound work across all attempted products. On exhaustion keep
    // declaration order and the ordinary class matcher.
    let mut budget = 8_000_000;
    let mut g = Graph::default();
    let mut rows = [0u32; 128];
    let mut parts = [[0u32; 3]; 32];
    let mut count = 0;
    for (i, pattern) in patterns.iter().enumerate() {
        let bit = 1u64 << i;
        let has_scalar = scalar(pattern)?;
        let mut mask = 0;
        for (index, kind) in COMPONENTS.into_iter().enumerate() {
            if kind == SCALAR && !has_scalar {
                continue;
            }
            let lane = 1u32.checked_shl(count)?;
            if kind == SCALAR {
                g.utf8 |= lane;
            } else {
                let mut any = false;
                for (j, &reach) in ascii.iter().enumerate() {
                    let word = t.ordinary & bit != 0 || regex_syntax::is_word_byte(j as u8);
                    if reach & bit != 0 && word == (kind == WORD) {
                        rows[j] |= lane;
                        any = true;
                    }
                }
                if !any {
                    continue;
                }
            }
            if t.once & bit != 0 {
                g.once |= lane;
            }
            if t.ordinary & bit != 0 {
                g.ordinary |= lane;
            }
            if t.boundary & bit != 0 {
                g.boundary |= lane;
            }
            if t.same & bit != 0 {
                g.same |= lane;
            }
            mask |= lane;
            parts[i][index] = lane;
            count += 1;
        }
        if mask.count_ones() > 1 {
            g.aliases.push(mask);
        }
    }
    for (i, reach) in rows.into_iter().enumerate() {
        g.alphabet
            .push((reach, regex_syntax::is_word_byte(i as u8), 0));
    }
    for ty in 0..=4 {
        g.alphabet.push((0, false, ty));
    }
    let mut primary = 0;
    let mut rest = 0;
    let mut plan = vec![0u8; sources.len()];
    // The merge considers declarations, including duplicates, in
    // source order. Reuse a decision only while the primary graph
    // has the same components.
    let mut checked = 0;
    let mut rejected = 0;
    for (j, &(i, _)) in sources.iter().enumerate() {
        for (k, &lane) in parts[i as usize].iter().enumerate() {
            if lane == 0 {
                continue;
            }
            if checked & lane == 0 {
                if g.fits(primary | lane, lane, &mut budget)? {
                    if primary & lane == 0 {
                        checked = 0;
                        rejected = 0;
                    }
                    primary |= lane;
                } else {
                    rejected |= lane;
                }
                checked |= lane;
            }
            if rejected & lane != 0 {
                plan[j] |= COMPONENTS[k];
                rest |= lane;
            }
        }
    }
    (rest != 0 && g.fits(rest, 0, &mut budget)?).then(|| plan.into_boxed_slice())
}

// A later queue wins the first equal-end comparison on insertion.
// On replacement the incumbent wins. This makes the last queue to
// run the owner of the next tie. EOD visits queues in index order.
pub(super) struct Order<'a> {
    table: &'a Tables,
    data: &'a [u8],
    seen: [u64; 3],
    second: bool,
}

impl<'a> Order<'a> {
    pub(super) fn new(table: &'a Tables, data: &'a [u8]) -> Option<Self> {
        // SmallWrite's single program handles shorter blocks.
        (data.len() >= 35 && !table.split.is_empty()).then_some(Self {
            table,
            data,
            seen: [0; 3],
            second: true,
        })
    }

    // A scalar and its ASCII alternatives can reside in different
    // queues. Each branch may still fire internally after the shared
    // report ID is exhausted. These firings change the queue priority
    // even when no user callback is delivered.
    pub(super) fn emit(
        &mut self,
        candidates: u64,
        enabled: u64,
        end: u64,
        sources: &[(u32, u32)],
        report: &mut dyn FnMut(u32, u64, u64, u32) -> crate::Scan,
    ) -> bool {
        let (table, data) = (self.table, self.data);
        let i = end as usize;
        let plain = candidates & table.ordinary;
        let guarded = candidates & !table.ordinary;
        let mut parts = [0u64; 3];
        if plain != 0 {
            let lane = if data[i].is_ascii() { WORD } else { SCALAR };
            parts[lane.trailing_zeros() as usize] = plain;
        }
        if guarded != 0 {
            let b = data[i - 1];
            let lane = if !b.is_ascii() {
                SCALAR
            } else if regex_syntax::is_word_byte(b) {
                WORD
            } else {
                NONWORD
            };
            parts[lane.trailing_zeros() as usize] |= guarded;
        }
        let mut active = 0;
        for (&bits, seen) in parts.iter().zip(&mut self.seen) {
            active |= bits & !*seen;
            *seen |= bits & table.once;
        }
        let first = self.second && i < data.len();
        let mut last = first;
        for second in [first, !first] {
            for (&(index, id), &split) in sources.iter().zip(table.split.iter()) {
                let bit = 1u64 << index;
                if active & bit == 0 {
                    continue;
                }
                let in_second = (split & WORD != 0 && parts[0] & bit != 0)
                    || (split & SCALAR != 0 && parts[1] & bit != 0)
                    || (split & NONWORD != 0 && parts[2] & bit != 0);
                if in_second != second {
                    continue;
                }
                last = second;
                if enabled & bit != 0
                    && matches!(
                        report(id, 0, end + u64::from(bit & plain != 0), 0),
                        crate::Scan::Terminate
                    )
                {
                    return true;
                }
            }
        }
        self.second = last;
        false
    }
}
