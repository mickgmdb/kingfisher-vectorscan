// Copyright (c) 2015-2020, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Anchored Rose leftfixes with a single class repeat. Each head is
//! evaluated once at offset zero. The first byte outside the repeat and
//! its upper bound restrict the range of terminal literal hits.

use super::{End, Hir, HirKind, Look, Matcher, Noodle, Run, BUCKETS};
use crate::rust::rose::Role;
use std::mem::size_of_val;

#[derive(Clone, Debug)]
struct Entry {
    head: Role,
    run: Run,
    end: End,
    width: usize,
    short: Option<Noodle>,
}

impl Entry {
    fn interval(&self, data: &[u8]) -> Option<(usize, usize)> {
        let start = self.head.width;
        let first = start.checked_add(self.run.min)?;
        let limit = data.len().checked_sub(self.width)?;
        if first > limit || !self.head.matches(data, 0) {
            return None;
        }
        let mut last = limit.min(start.saturating_add(self.run.max));
        if let Some(reject) = &self.run.reject {
            if let Some(i) = reject.find(&data[start..last]) {
                last = start + i;
            }
        }
        (first <= last).then_some((first + self.width, last + self.width))
    }
}

#[derive(Clone, Debug)]
pub(in crate::rust::rose) struct Bank {
    entries: Box<[Entry]>,
    matcher: Matcher,
}

impl Bank {
    pub(in crate::rust::rose) fn build(patterns: &[(&Hir, bool)]) -> Option<Box<Self>> {
        if !(1..=BUCKETS).contains(&patterns.len()) {
            return None;
        }
        let mut entries = Vec::new();
        let mut words = Vec::new();
        for &(hir, _) in patterns {
            let HirKind::Concat(parts) = hir.kind() else {
                return None;
            };
            let mut parts = parts.as_slice();
            let end = End::trailing(&mut parts);
            let [start, prefix @ .., repeat, last] = parts else {
                return None;
            };
            if !matches!(start.kind(), HirKind::Look(Look::Start)) {
                return None;
            }
            let HirKind::Literal(word) = last.kind() else {
                return None;
            };
            let run = Run::build(repeat)?;
            let mut head = Role::default();
            for part in prefix {
                head.push(part, 1)?;
            }
            head.checks.shrink_to_fit();
            entries.push(Entry {
                head,
                run,
                end,
                width: word.0.len(),
                short: Noodle::exact(&word.0),
            });
            words.push(word.0.as_ref());
        }
        Some(Box::new(Self {
            entries: entries.into_boxed_slice(),
            matcher: Matcher::new(&words),
        }))
    }

    pub(in crate::rust::rose) fn scan(
        &self,
        data: &[u8],
        mut report: impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        let mut bounds = [(usize::MAX, 0); BUCKETS];
        let mut active = 0u8;
        let mut stop = 0;
        for (i, entry) in self.entries.iter().enumerate() {
            if let Some((first, last)) = entry.interval(data) {
                bounds[i] = (first, last);
                active |= 1 << i;
                stop = stop.max(last);
            }
        }
        if active == 0 {
            return false;
        }
        if active.is_power_of_two() {
            let i = active.trailing_zeros() as usize;
            let entry = &self.entries[i];
            if let Some(needle) = &entry.short {
                return needle.scan(&data[..stop], bounds[i].0 - entry.width, |end| {
                    entry.end.matches(data, end) && report(i, 0, end as u64)
                });
            }
        }
        self.matcher.scan(&data[..stop], |i, end| {
            let (first, last) = bounds[i];
            first <= end
                && end <= last
                && self.entries[i].end.matches(data, end)
                && report(i, 0, end as u64)
        })
    }

    pub(in crate::rust::rose) fn heap_bytes(&self) -> usize {
        size_of_val(self)
            + size_of_val(&*self.entries)
            + self.matcher.heap_bytes()
            + self
                .entries
                .iter()
                .map(|role| role.head.heap_bytes())
                .sum::<usize>()
    }
}
