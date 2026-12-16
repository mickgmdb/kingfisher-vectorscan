// Copyright (c) 2015-2019, Intel Corporation
// Copyright (c) 2024, VectorCamp PC
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Literal roles from Rose (rose_program.h and program_runtime.c).
//! Factor each expression into a floating literal trigger and straight-line
//! confirmation instructions. If the distances from trigger end to report
//! differ, interleave the reports in a bounded delay queue. A variable
//! leftfix can be checked at the terminal literal without any delay.

mod delayed;
mod exclusive;
pub(super) mod floating;
mod leaves;
mod leftfix;
mod masked;
mod queued;
pub(super) use queued::merge as merge_queues;
mod suffix;
mod tails;
pub(super) use leftfix::Stream as StreamLeftfix;

use super::{hwlm::Matcher, shufti::Shufti};
use regex_syntax::hir::{Class, Hir, HirKind, Look};
use std::{collections::BTreeMap, mem::size_of_val};

#[derive(Clone, Debug)]
pub(super) struct Rose {
    roles: Box<[Role]>,
    trigger: Trigger,
    delay: usize,
}

#[derive(Clone, Debug)]
enum Trigger {
    Tails(Box<tails::Tails>),
    Leaves(Box<leaves::Leaves>),
    Suffixes(Box<suffix::Bank>),
    Queued(Box<queued::Bank>),
    Exclusive(Box<exclusive::Bank>),
    Delayed(Box<delayed::Delayed>),
    Masked(Box<masked::Masked>),
    Alternatives(Box<masked::Alternatives>),
    SuffixPair(Box<masked::SuffixPair>),
    Leftfix(Box<leftfix::Leftfix>, bool),
    Chain(Box<leftfix::Chain>),
    Bank(Box<leftfix::Bank>),
    AnchoredBank(Box<leftfix::anchored::Bank>),
    Anchored(Box<leftfix::Anchored>),
    Literal(Matcher, Box<[Box<[usize]>]>),
    Prefix(Matcher, Confirm),
    Class(Shufti, usize),
    Boundary(Boundary),
    Exhaustible(Box<[Shufti]>),
}

#[derive(Clone, Debug, Default)]
struct Role {
    width: usize,
    checks: Vec<(usize, Check)>,
}

#[derive(Clone, Debug)]
enum Check {
    Literal(Box<[u8]>),
    Class(Shufti, usize),
    Look(Look),
    BeforeFinalLf,
}

impl Role {
    fn heap_bytes(&self) -> usize {
        let mut bytes = self.checks.capacity() * size_of::<(usize, Check)>();
        for (_, check) in &self.checks {
            if let Check::Literal(s) = check {
                bytes += s.len();
            }
        }
        bytes
    }

    fn push(&mut self, hir: &Hir, count: usize) -> Option<()> {
        if count == 0 {
            return Some(());
        }
        if count > 32767 || self.checks.len() > 256 {
            return None;
        }
        let check = match hir.kind() {
            HirKind::Empty => return Some(()),
            HirKind::Literal(lit) if count == 1 => Check::Literal(lit.0.clone()),
            HirKind::Class(_) => Check::Class(Shufti::new(&super::repeat::byte_class(hir)?), count),
            HirKind::Look(
                look @ (Look::Start
                | Look::End
                | Look::StartLF
                | Look::EndLF
                | Look::WordAscii
                | Look::WordAsciiNegate),
            ) => Check::Look(*look),
            HirKind::Capture(cap) => {
                if cap.name.as_deref() == Some("__kfv_utf8_nonword") {
                    return None;
                }
                if cap.name.as_deref() == Some("__kfv_eod")
                    && matches!(cap.sub.kind(), HirKind::Look(Look::End))
                {
                    Check::BeforeFinalLf
                } else {
                    return self.push(&cap.sub, count);
                }
            }
            HirKind::Concat(subs) if count == 1 => {
                for part in subs {
                    self.push(part, 1)?;
                }
                return Some(());
            }
            HirKind::Repetition(r) if r.max == Some(r.min) => {
                return self.push(&r.sub, count.checked_mul(r.min as usize)?);
            }
            _ => return None,
        };
        let len = match &check {
            Check::Literal(bytes) => bytes.len(),
            Check::Class(_, n) => *n,
            _ => 0,
        };
        self.checks.push((self.width, check));
        self.width = self.width.checked_add(len)?;
        Some(())
    }

    // Prefer a long literal. Given a tie, prefer the least report delay.
    fn take_literal(&mut self) -> Option<(Box<[u8]>, usize)> {
        let index = self
            .checks
            .iter()
            .enumerate()
            .filter_map(|(i, (_, check))| {
                if let Check::Literal(s) = check {
                    Some((i, s.len()))
                } else {
                    None
                }
            })
            .max_by_key(|&(_, len)| len)?
            .0;
        let (offset, Check::Literal(s)) = self.checks.remove(index) else {
            unreachable!()
        };
        let delay = self.width - (offset + s.len());
        Some((s, delay))
    }

    #[inline]
    fn matches(&self, data: &[u8], start: usize) -> bool {
        Self::verify(&self.checks, data, start)
    }

    // A long class can occur at overlapping starts. Verify each
    // uninterrupted run once, then test just the remaining checks at
    // each possible start. A rejected byte at k kills every window
    // whose required class includes k, even if it can be a prefix.
    fn scan_run(
        &self,
        data: &[u8],
        trigger: &Shufti,
        index: usize,
        mut report: impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        let (offset, Check::Class(class, count)) = &self.checks[index] else {
            unreachable!()
        };
        let limit = data.len() - self.width + 1;
        let last = limit - 1 + offset + count;
        let mut verified = 0;
        let mut start = 0;
        while start < limit {
            let Some(skip) = trigger.find(&data[start..limit]) else {
                break;
            };
            start += skip;
            let probe = start + offset + count - 1;
            if !class.contains(data[probe]) {
                start += count;
                continue;
            }
            // Limit lookahead on long runs so a stopping callback
            // never depends on inspecting the rest of a large block.
            // Keep the verified overlap when advancing to a new batch.
            let from = verified.max(start + offset);
            let until = (probe + 1 + 512).min(last);
            let (end, next) = if let Some(n) = class.find_nonmember(&data[from..until]) {
                let blocked = from + n - offset;
                ((blocked + 1).saturating_sub(*count), blocked + 1)
            } else {
                verified = until;
                let end = until + 1 - offset - count;
                (end, end)
            };
            while start < end {
                if Self::verify(&self.checks[..index], data, start)
                    && Self::verify(&self.checks[index + 1..], data, start)
                    && report(0, start as u64, (start + self.width) as u64)
                {
                    return true;
                }
                start += 1;
                if start < end && !trigger.contains(data[start]) {
                    let Some(skip) = trigger.find(&data[start..end]) else {
                        break;
                    };
                    start += skip;
                }
            }
            start = next;
        }
        false
    }

    #[inline]
    fn verify(checks: &[(usize, Check)], data: &[u8], start: usize) -> bool {
        checks.iter().all(|(offset, check)| {
            let at = start + offset;
            match check {
                Check::Literal(bytes) => data[at..].starts_with(bytes),
                Check::Class(class, 1) => class.contains(data[at]),
                Check::Class(class, n) => class.all(&data[at..at + n]),
                Check::BeforeFinalLf => at == data.len() || &data[at..] == b"\n",
                Check::Look(look) => match look {
                    Look::Start => at == 0,
                    Look::End => at == data.len(),
                    Look::StartLF => at == 0 || data[at - 1] == b'\n',
                    Look::EndLF => at == data.len() || data[at] == b'\n',
                    Look::WordAscii | Look::WordAsciiNegate => {
                        let before = at != 0 && word(data[at - 1]);
                        let after = at != data.len() && word(data[at]);
                        (before != after) == (*look == Look::WordAscii)
                    }
                    _ => unreachable!(),
                },
            }
        })
    }
}

#[inline]
fn word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

// A literal proves the inner half of an ASCII word assertion. Keep the
// required word status of each outer byte in the trigger itself. At either
// block edge the missing byte is a non-word character.
#[derive(Clone, Debug)]
struct Boundary {
    literal: super::Noodle,
    before: Option<bool>,
    after: Option<bool>,
}

impl Boundary {
    fn build(hir: &Hir) -> Option<Self> {
        let HirKind::Concat(parts) = hir.kind() else {
            return None;
        };
        let (before, middle, after) = match parts.as_slice() {
            [left, lit, right] => (Some(left), lit, Some(right)),
            [left, lit] if matches!(left.kind(), HirKind::Look(_)) => (Some(left), lit, None),
            [lit, right] => (None, lit, Some(right)),
            _ => return None,
        };
        let HirKind::Literal(lit) = middle.kind() else {
            return None;
        };
        let literal = super::Noodle::exact(&lit.0)?;
        let required = |look: &Hir, inner| match look.kind() {
            HirKind::Look(Look::WordAscii) => Some(!word(inner)),
            HirKind::Look(Look::WordAsciiNegate) => Some(word(inner)),
            _ => None,
        };
        Some(Self {
            literal,
            before: match before {
                Some(look) => Some(required(look, lit.0[0])?),
                None => None,
            },
            after: match after {
                Some(look) => Some(required(look, *lit.0.last()?)?),
                None => None,
            },
        })
    }

    fn scan(&self, data: &[u8], mut report: impl FnMut(usize, u64, u64) -> bool) -> bool {
        let width = self.literal.exact_bytes().len();
        self.literal.scan(data, 0, |end| {
            let start = end - width;
            self.before
                .is_none_or(|want| (start != 0 && word(data[start - 1])) == want)
                && self
                    .after
                    .is_none_or(|want| (end != data.len() && word(data[end])) == want)
                && report(0, start as u64, end as u64)
        })
    }
}

const CLASS_LIMIT: usize = 8;

impl Rose {
    pub(super) fn shared_tail(patterns: &[super::Pattern], suffix: &[u8]) -> Option<(Self, usize)> {
        let (bank, width) = exclusive::Bank::from_sources(patterns, suffix)?;
        Some((
            Self {
                roles: Box::new([]),
                trigger: Trigger::Exclusive(bank),
                delay: 0,
            },
            width,
        ))
    }

    // Each one-byte expression has an independent exhaustion key. A
    // vector search for each first hit avoids revisiting a common byte
    // while waiting for a rare class to exhaust.
    pub(super) fn exhaustible(patterns: &[(&Hir, bool)]) -> Option<Self> {
        if !(2..=CLASS_LIMIT).contains(&patterns.len()) {
            return None;
        }
        let classes = patterns
            .iter()
            .map(|(hir, _)| Some(Shufti::new(&super::repeat::byte_class(hir)?)))
            .collect::<Option<_>>()?;
        Some(Self {
            roles: Box::new([]),
            trigger: Trigger::Exhaustible(classes),
            delay: 0,
        })
    }

    pub(super) fn queued(patterns: &[(&Hir, bool)]) -> Option<Self> {
        Some(Self {
            roles: Box::new([]),
            trigger: Trigger::Queued(queued::Bank::build(patterns)?),
            delay: 0,
        })
    }

    pub(super) fn compile(patterns: &[(&Hir, bool)]) -> Option<Self> {
        if let Some(rose) = Self::compact(patterns) {
            return Some(rose);
        }
        if let Some(roles) = Self::fixed(patterns) {
            return Some(roles);
        }
        let single = match patterns {
            [(hir, som)] => leftfix::Leftfix::build(hir)
                .map(|role| Trigger::Leftfix(role, *som))
                .or_else(|| leftfix::Anchored::build(hir).map(Trigger::Anchored))
                .or_else(|| leftfix::Chain::build(hir, *som).map(Trigger::Chain)),
            _ => None,
        };
        let trigger = single
            .or_else(|| leftfix::anchored::Bank::build(patterns).map(Trigger::AnchoredBank))
            .or_else(|| leftfix::Bank::build(patterns).map(Trigger::Bank))
            .or_else(|| suffix::Bank::build(patterns).map(Trigger::Suffixes))
            .or_else(|| exclusive::Bank::build(patterns).map(Trigger::Exclusive))?;
        Some(Self {
            roles: Box::new([]),
            trigger,
            delay: 0,
        })
    }

    pub(super) fn stream_suffixes(
        patterns: &[(&Hir, bool)],
        limit: usize,
    ) -> Option<(Self, usize)> {
        let (bank, history) = suffix::Bank::bounded(patterns, limit)?;
        Some((
            Self {
                roles: Box::new([]),
                trigger: Trigger::Suffixes(bank),
                delay: 0,
            },
            history,
        ))
    }

    pub(super) fn compact(patterns: &[(&Hir, bool)]) -> Option<Self> {
        let trigger = if let [(hir, _)] = patterns {
            masked::Masked::build(hir)
                .map(Trigger::Masked)
                .or_else(|| masked::SuffixPair::build(hir).map(Trigger::SuffixPair))
                .or_else(|| masked::Alternatives::build(hir).map(Trigger::Alternatives))?
        } else {
            Trigger::Leaves(leaves::Leaves::build(patterns)?)
        };
        Some(Self {
            roles: Box::new([]),
            trigger,
            delay: 0,
        })
    }

    #[inline]
    pub(super) fn exact(word: &[u8], tail: Option<(&[bool; 256], usize)>) -> Self {
        let delay = tail.map_or(0, |(_, n)| n);
        let checks = match tail {
            Some((class, n)) => vec![(word.len(), Check::Class(Shufti::new(class), n))],
            None => Vec::new(),
        };
        Self {
            roles: Box::new([Role {
                width: word.len() + delay,
                checks,
            }]),
            trigger: Trigger::Literal(Matcher::single(word), Box::new([Box::new([0])])),
            delay,
        }
    }

    fn fixed(patterns: &[(&Hir, bool)]) -> Option<Self> {
        if let [(hir, _)] = patterns {
            if let Some(boundary) = Boundary::build(hir) {
                return Some(Self {
                    roles: Box::new([]),
                    trigger: Trigger::Boundary(boundary),
                    delay: 0,
                });
            }
        }
        if let Some(tails) = tails::Tails::build(patterns) {
            return Some(Self {
                roles: Box::new([]),
                trigger: Trigger::Tails(tails),
                delay: 0,
            });
        }
        let mut roles = Vec::with_capacity(patterns.len());
        let mut literals = BTreeMap::<Box<[u8]>, Vec<usize>>::new();
        let mut delay = None;
        let mut delays = Vec::new();
        for (i, (hir, _)) in patterns.iter().enumerate() {
            let mut role = Role::default();
            role.push(hir, 1)?;
            if let Some((literal, d)) = role.take_literal() {
                let first = *delay.get_or_insert(d);
                if d != first || !delays.is_empty() {
                    if patterns.len() > delayed::ROLES {
                        return None;
                    }
                    if delays.is_empty() {
                        delays.reserve_exact(patterns.len());
                        delays.resize(i, first);
                    }
                    delays.push(d);
                }
                literals.entry(literal).or_default().push(i);
            } else if patterns.len() == 1 {
                // Shufti acceleration on the first required byte class.
                let (pos, mask) = role.checks.iter().find_map(|(pos, check)| match check {
                    Check::Class(class, _) => Some((*pos, class.clone())),
                    _ => None,
                })?;
                // The class path returns before the common compaction
                // below. Discard spare check slots here as well.
                role.checks.shrink_to_fit();
                return Some(Self {
                    roles: Box::new([role]),
                    trigger: Trigger::Class(mask, pos),
                    delay: 0,
                });
            } else {
                return None;
            }
            role.checks.shrink_to_fit();
            roles.push(role);
        }
        let delay = delay?;
        let trigger = if !delays.is_empty() {
            Trigger::Delayed(delayed::Delayed::build(&literals, &delays)?)
        } else if let Some((prefix, table)) = Confirm::build(&literals, delay) {
            Trigger::Prefix(Matcher::new(&[prefix]), table)
        } else {
            let needles: Vec<&[u8]> = literals.keys().map(AsRef::as_ref).collect();
            let matcher = Matcher::new(&needles);
            let groups = literals.into_values().map(Vec::into_boxed_slice).collect();
            Trigger::Literal(matcher, groups)
        };
        Some(Self {
            roles: roles.into_boxed_slice(),
            trigger,
            delay,
        })
    }

    #[inline]
    pub(super) fn scan(
        &self,
        data: &[u8],
        mut report: impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        let mut confirm = |i: usize, end: usize| {
            let role = &self.roles[i];
            let Some(start) = end.checked_sub(role.width) else {
                return false;
            };
            role.matches(data, start) && report(i, start as u64, end as u64)
        };
        match &self.trigger {
            Trigger::Tails(tails) => tails.scan(data, report),
            Trigger::Leaves(leaves) => leaves.scan(data, report),
            Trigger::Suffixes(bank) => bank.scan(data, report),
            Trigger::Queued(bank) => bank.scan(data, report),
            Trigger::Exclusive(bank) => bank.scan(data, report),
            Trigger::Delayed(queue) => queue.scan(&self.roles, data, confirm),
            Trigger::Masked(mask) => mask.scan(data, report),
            Trigger::Alternatives(branches) => branches.scan(data, report),
            Trigger::SuffixPair(pair) => pair.scan(data, report),
            Trigger::Anchored(role) => role.scan(data, report),
            Trigger::Bank(bank) => bank.scan(data, &mut report),
            Trigger::Chain(chain) => chain.scan(data, &mut report),
            Trigger::AnchoredBank(bank) => bank.scan(data, &mut report),
            Trigger::Leftfix(role, som) => role.scan(data, *som, &mut |from, end| {
                report(0, from as u64, end as u64)
            }),
            Trigger::Literal(matcher, groups) => matcher.scan(data, |id, end| {
                let Some(end) = end.checked_add(self.delay) else {
                    return false;
                };
                end <= data.len() && groups[id].iter().any(|&i| confirm(i, end))
            }),
            Trigger::Prefix(matcher, table) => {
                matcher.scan(data, |_, end| table.run(data, end, &mut confirm))
            }
            Trigger::Exhaustible(classes) => {
                let mut hits = [(0, 0); CLASS_LIMIT];
                let mut count = 0;
                for (i, class) in classes.iter().enumerate() {
                    if let Some(start) = class.find(data) {
                        hits[count] = (start, i);
                        count += 1;
                    }
                }
                let hits = &mut hits[..count];
                hits.sort_unstable();
                hits.iter()
                    .any(|&(start, i)| report(i, start as u64, start as u64 + 1))
            }
            Trigger::Boundary(boundary) => boundary.scan(data, report),
            Trigger::Class(mask, at) => {
                let mut pos = *at;
                let width = self.roles[0].width;
                if width > data.len() {
                    return false;
                }
                if width == 1 && self.roles[0].checks.len() == 1 {
                    // The trigger alone proves a one-byte class. On dense
                    // hits avoid restarting SIMD at every successive byte.
                    while let Some(skip) = mask.find(&data[pos..]) {
                        pos += skip;
                        if report(0, pos as u64, pos as u64 + 1) {
                            return true;
                        }
                        pos += 1;
                        if skip < 4 {
                            let limit = (pos + 32).min(data.len());
                            while pos < limit {
                                if mask.contains(data[pos]) && report(0, pos as u64, pos as u64 + 1)
                                {
                                    return true;
                                }
                                pos += 1;
                            }
                        }
                    }
                    return false;
                }
                if *at == 0 && width >= 64 {
                    let role = &self.roles[0];
                    if let Some(index) = role
                        .checks
                        .iter()
                        .position(|(_, check)| matches!(check, Check::Class(_, n) if *n >= 64))
                    {
                        return role.scan_run(data, mask, index, report);
                    }
                }
                let limit = data.len() - width + at + 1;
                while pos < limit {
                    let Some(skip) = mask.find(&data[pos..limit]) else {
                        break;
                    };
                    pos += skip;
                    if confirm(0, pos - at + width) {
                        return true;
                    }
                    pos += 1;
                }
                false
            }
        }
    }

    pub(super) fn heap_bytes(&self) -> usize {
        let bytes =
            size_of_val(&*self.roles) + self.roles.iter().map(Role::heap_bytes).sum::<usize>();
        bytes
            + match &self.trigger {
                Trigger::Tails(tails) => tails.heap_bytes(),
                Trigger::Leaves(leaves) => leaves.heap_bytes(),
                Trigger::Suffixes(bank) => bank.heap_bytes(),
                Trigger::Queued(bank) => bank.heap_bytes(),
                Trigger::Exclusive(bank) => bank.heap_bytes(),
                Trigger::Delayed(queue) => queue.heap_bytes(),
                Trigger::Masked(mask) => size_of_val(&**mask),
                Trigger::Alternatives(branches) => branches.heap_bytes(),
                Trigger::SuffixPair(pair) => size_of_val(&**pair),
                Trigger::Anchored(role) => role.heap_bytes(),
                Trigger::Bank(bank) => bank.heap_bytes(),
                Trigger::Chain(chain) => size_of_val(&**chain),
                Trigger::AnchoredBank(bank) => bank.heap_bytes(),
                Trigger::Leftfix(role, _) => role.heap_bytes(),
                Trigger::Class(..) | Trigger::Boundary(_) => 0,
                Trigger::Exhaustible(classes) => size_of_val(&**classes),
                Trigger::Literal(m, groups) => {
                    m.heap_bytes()
                        + size_of_val(&**groups)
                        + groups.iter().map(|v| size_of_val(&**v)).sum::<usize>()
                }
                Trigger::Prefix(m, c) => {
                    m.heap_bytes() + size_of_val(&*c.starts) + size_of_val(&*c.entries)
                }
            }
    }
}

// FDR's getFDRConfirm / confWithBit for a group with a common literal
// prefix and an equal-length remainder. Check the entire remainder, even on
// hash collisions. The input is only read after a bounds check.
#[derive(Clone, Debug)]
struct Confirm {
    starts: Box<[usize]>,
    entries: Box<[(u64, usize)]>,
    bits: u32,
    suffix: usize,
    delay: usize,
}

impl Confirm {
    fn hash(value: u64, bits: u32) -> usize {
        (value.wrapping_mul(0x0b4e_0ef3_7bc3_2127) >> (64 - bits)) as usize
    }

    #[inline]
    fn key(s: &[u8]) -> u64 {
        let mut bytes = [0; 8];
        bytes[8 - s.len()..].copy_from_slice(s);
        u64::from_le_bytes(bytes)
    }

    fn build(literals: &BTreeMap<Box<[u8]>, Vec<usize>>, delay: usize) -> Option<(&[u8], Self)> {
        if literals.len() <= 8 {
            return None;
        }
        let first = literals.first_key_value()?.0;
        let last = literals.last_key_value()?.0;
        let prefix = first
            .iter()
            .zip(last.iter())
            .take_while(|(a, b)| a == b)
            .count();
        let suffix = first.len() - prefix;
        if prefix < 2
            || !(1..=8).contains(&suffix)
            || !literals.keys().all(|s| s.len() == first.len())
        {
            return None;
        }
        let bits = literals.len().ilog2() + 4;
        let mut entries = Vec::new();
        for (lit, indices) in literals {
            let key = Self::key(&lit[prefix..]);
            entries.extend(indices.iter().map(|&i| (key, i)));
        }
        entries.sort_by_key(|&(key, _)| Self::hash(key, bits));
        let mut starts = vec![0; (1 << bits) + 1];
        for &(key, _) in &entries {
            starts[Self::hash(key, bits) + 1] += 1;
        }
        for i in 1..starts.len() {
            starts[i] += starts[i - 1];
        }
        Some((
            &first[..prefix],
            Self {
                starts: starts.into_boxed_slice(),
                entries: entries.into_boxed_slice(),
                bits,
                suffix,
                delay,
            },
        ))
    }

    #[inline]
    fn run(&self, data: &[u8], at: usize, mut confirm: impl FnMut(usize, usize) -> bool) -> bool {
        if self.suffix + self.delay > data.len() - at {
            return false;
        }
        let key = Self::key(&data[at..at + self.suffix]);
        let hash = Self::hash(key, self.bits);
        self.entries[self.starts[hash]..self.starts[hash + 1]]
            .iter()
            .any(|&(wanted, id)| wanted == key && confirm(id, at + self.suffix + self.delay))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn class_roles_compact_checks_and_count_reserved_storage() {
        let hir = super::super::parser::parse_source(b"[pqr]", crate::Flag::empty()).unwrap();
        let mut rose = Rose::fixed(&[(&hir, false)]).unwrap();
        assert!(matches!(rose.trigger, Trigger::Class(..)));
        let role = &mut rose.roles[0];
        assert_eq!(role.checks.len(), 1);
        assert_eq!(role.checks.capacity(), role.checks.len());
        let bytes = role.heap_bytes();
        role.checks.reserve_exact(3);
        assert_eq!(
            role.heap_bytes() - bytes,
            (role.checks.capacity() - role.checks.len()) * size_of::<(usize, Check)>()
        );
    }

    #[test]
    fn shared_class_run_respects_tail_guards_and_callback_stop() {
        for expr in [
            r"[a-z]{2}[^a]{2048}[a-z]",
            r"[a-z][x-z][^a]{65}[a-b]",
            r"[a-z]{64}[^a]{65}",
            r"[a-z]{64}\b",
            r"^[a-z]{2}[^a]{64}[x-z]",
            r"[a-z]{2}[^a]{64}$",
        ] {
            let hir =
                super::super::parser::parse_source(expr.as_bytes(), crate::Flag::empty()).unwrap();
            let mut role = Role::default();
            role.push(&hir, 1).unwrap();
            let first = role
                .checks
                .iter()
                .find_map(|(_, check)| match check {
                    Check::Class(mask, _) => Some(mask),
                    _ => None,
                })
                .unwrap();
            let index = role
                .checks
                .iter()
                .position(|(_, c)| matches!(c, Check::Class(_, n) if *n>=64))
                .unwrap();
            let mut data = vec![b'z'; role.width * 2 + 2063];
            data.extend_from_slice(b"aaaz");
            data.extend_from_slice(&[b'z'; 65]);
            data.extend_from_slice(b"a\x00!zz");
            data.extend_from_slice(&[b'z'; 64]);
            data.push(b'\n');
            let expected = (0..=data.len() - role.width)
                .filter(|&i| role.matches(&data, i))
                .map(|i| (i as u64, (i + role.width) as u64))
                .collect::<Vec<_>>();
            let mut got = Vec::new();
            assert!(!role.scan_run(&data, first, index, |_, from, to| {
                got.push((from, to));
                false
            }));
            assert_eq!(got, expected, "{expr}");
            let stopped = role.scan_run(&data, first, index, |_, from, to| {
                assert_eq!((from, to), expected[0]);
                true
            });
            assert_eq!(stopped, !expected.is_empty());
        }
    }

    #[test]
    fn literal_word_assertions_match_generic_rose_at_every_edge() {
        for text in ["a", "aa", "_", "!", "a!", "!x", "token", "abc123_!"] {
            for left in [r"", r"\b", r"\B"] {
                for right in [r"", r"\b", r"\B"] {
                    if left.is_empty() && right.is_empty() {
                        continue;
                    }
                    let pattern = format!("{left}{text}{right}");
                    let hir = super::super::parser::parse_source(
                        pattern.as_bytes(),
                        crate::Flag::empty(),
                    )
                    .unwrap();
                    let rose = Rose::compile(&[(&hir, true)]).unwrap();
                    assert!(matches!(rose.trigger, Trigger::Boundary(_)), "{pattern}");
                    assert_eq!(rose.heap_bytes(), 0);
                    let mut role = Role::default();
                    role.push(&hir, 1).unwrap();
                    let mut data = text.as_bytes().to_vec();
                    for sep in [b"", b"a".as_slice(), b"_", b"7", b"-", b"\n", b"\xff"] {
                        data.extend_from_slice(sep);
                        data.extend_from_slice(text.as_bytes());
                    }
                    let expected: Vec<_> = (0..=data.len() - text.len())
                        .filter(|&i| role.matches(&data, i))
                        .map(|i| (0, i as u64, (i + text.len()) as u64))
                        .collect();
                    let mut actual = Vec::new();
                    assert!(!rose.scan(&data, |id, start, end| {
                        actual.push((id, start, end));
                        false
                    }));
                    assert_eq!(actual, expected, "{pattern}");
                    assert_eq!(
                        rose.scan(&data, |id, start, end| {
                            assert_eq!((id, start, end), expected[0]);
                            true
                        }),
                        !expected.is_empty()
                    );
                }
            }
        }
    }
}
