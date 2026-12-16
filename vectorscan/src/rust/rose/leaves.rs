// Copyright (c) 2015-2020, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Combine leaf suffixes after shared Rose literals, as in
//! rose_build_role_aliasing.cpp. Each fixed-width suffix is a path
//! through byte classes. A lane survives only when every byte of its
//! path matched. Classes common to every path are checked once.

use super::super::{
    graph::Graph,
    hwlm::Matcher,
    repeat::byte_class,
    role_aliasing::{uncalc_leaves, SuffixRole},
    shufti::Shufti,
};
use regex_syntax::hir::{Hir, HirKind};
use std::{collections::BTreeMap, mem::size_of_val, sync::Arc};

#[derive(Clone, Debug)]
pub(super) struct Leaves {
    matcher: Matcher,
    groups: Box<[Box<[Batch]>]>,
    delay: usize,
    width: usize,
}

#[derive(Clone, Debug)]
struct Batch {
    ids: Box<[usize]>,
    filters: Box<[Filter]>,
    common: Box<[Run]>,
}

#[derive(Clone, Debug)]
struct Filter {
    offset: usize,
    map: [u8; 256],
    masks: Box<[u64]>,
}

#[derive(Clone, Debug)]
struct Run {
    start: usize,
    end: usize,
    class: Shufti,
}

impl Batch {
    fn build(ids: &[usize], tails: &[&[Hir]], delay: usize) -> Option<Self> {
        let all = u64::MAX >> (64 - ids.len());
        let mut reaches = vec![[0u64; 256]; delay];
        for (lane, &id) in ids.iter().enumerate() {
            let bit = 1 << lane;
            let mut rows = reaches.iter_mut();
            for part in tails[id] {
                match part.kind() {
                    HirKind::Literal(lit) => {
                        for &b in lit.0.iter() {
                            rows.next()?[b as usize] |= bit;
                        }
                    }
                    _ => {
                        let (class, count) = match part.kind() {
                            HirKind::Repetition(rep) if rep.max == Some(rep.min) => {
                                (byte_class(&rep.sub)?, rep.min)
                            }
                            _ => (byte_class(part)?, 1),
                        };
                        for _ in 0..count {
                            for (mask, accept) in rows.next()?.iter_mut().zip(&class) {
                                if *accept {
                                    *mask |= bit;
                                }
                            }
                        }
                    }
                }
            }
            if rows.next().is_some() {
                return None;
            }
        }
        let mut common = vec![];
        let mut filters = vec![];
        let mut i = 0;
        while i < delay {
            let row = &reaches[i];
            if row.iter().all(|&m| m == 0 || m == all) {
                let start = i;
                i += 1;
                while i < delay && reaches[i] == *row {
                    i += 1;
                }
                if row.contains(&0) {
                    common.push(Run {
                        start,
                        end: i,
                        class: Shufti::new(&row.map(|m| m != 0)),
                    });
                }
            } else {
                // Bound the extra storage for unrelated sibling paths.
                if filters.len() == 4 {
                    return None;
                }
                let mut masks = Vec::new();
                let mut codes = BTreeMap::new();
                let map = row.map(|mask| {
                    *codes.entry(mask).or_insert_with(|| {
                        let code = masks.len() as u8;
                        masks.push(mask);
                        code
                    })
                });
                filters.push(Filter {
                    offset: i,
                    map,
                    masks: masks.into_boxed_slice(),
                });
                i += 1;
            }
        }
        Some(Self {
            ids: ids.into(),
            common: common.into_boxed_slice(),
            filters: filters.into_boxed_slice(),
        })
    }

    #[inline]
    fn confirm(&self, suffix: &[u8], mut report: impl FnMut(usize) -> bool) -> bool {
        let mut bits = u64::MAX >> (64 - self.ids.len());
        for filter in self.filters.iter() {
            let code = filter.map[suffix[filter.offset] as usize];
            bits &= filter.masks[code as usize];
            if bits == 0 {
                return false;
            }
        }
        for run in self.common.iter() {
            if !run.class.all(&suffix[run.start..run.end]) {
                return false;
            }
        }
        while bits != 0 {
            let lane = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            if report(self.ids[lane]) {
                return true;
            }
        }
        false
    }

    fn heap_bytes(&self) -> usize {
        size_of_val(&*self.ids)
            + size_of_val(&*self.common)
            + size_of_val(&*self.filters)
            + self
                .filters
                .iter()
                .map(|f| size_of_val(&*f.masks))
                .sum::<usize>()
    }
}

impl Leaves {
    pub(super) fn build(patterns: &[(&Hir, bool)]) -> Option<Box<Self>> {
        if !(4..=1024).contains(&patterns.len()) {
            return None;
        }
        let width = patterns[0].0.properties().maximum_len()?;
        let mut keys = BTreeMap::new();
        let mut literals = vec![];
        let mut paths = vec![];
        let mut triggers = vec![];
        let mut delay = None;
        for &(hir, _) in patterns {
            let props = hir.properties();
            if props.minimum_len() != Some(width) || props.maximum_len() != Some(width) {
                return None;
            }
            let HirKind::Concat(parts) = hir.kind() else {
                return None;
            };
            let (first, tail) = parts.split_first()?;
            let HirKind::Literal(lit) = first.kind() else {
                return None;
            };
            let key = lit.0.as_ref();
            let after = width.checked_sub(key.len())?;
            if key.len() < 2
                || !(1..=64).contains(&after)
                || delay.replace(after).is_some_and(|d| d != after)
            {
                return None;
            }
            let trigger = *keys.entry(key).or_insert_with(|| {
                literals.push(key);
                literals.len() - 1
            });
            triggers.push(trigger);
            paths.push(tail);
        }
        if literals.len() * 4 > patterns.len() {
            return None;
        }

        // Each original suffix references a single immutable path. The
        // union of two such suffixes can share one word up to 64 lanes.
        let mut graph = Graph::<SuffixRole<Vec<usize>>, ()>::default();
        let root = graph.add_vertex(SuffixRole::default());
        for (id, trigger) in triggers.into_iter().enumerate() {
            let leaf = graph.add_vertex(SuffixRole {
                literals: [trigger as u32].into(),
                suffix: Some(Arc::new(vec![id])),
                ..Default::default()
            });
            graph.add_edge(root, leaf, ())?;
        }
        uncalc_leaves(&mut graph, |a, b| {
            (a.len() + b.len() <= 64).then(|| [a.as_slice(), b.as_slice()].concat())
        });
        let delay = delay?;
        let mut groups = vec![Vec::new(); literals.len()];
        for edge in graph.outgoing(root) {
            let role = graph.vertex(graph.endpoints(*edge)?.1)?;
            let trigger = *role.literals.first()? as usize;
            groups[trigger].push(Batch::build(role.suffix.as_deref()?, &paths, delay)?);
        }
        for group in &mut groups {
            group.sort_unstable_by_key(|batch| batch.ids[0]);
        }
        Some(Box::new(Self {
            matcher: Matcher::new(&literals),
            groups: groups.into_iter().map(Vec::into_boxed_slice).collect(),
            delay,
            width,
        }))
    }

    pub(super) fn scan(
        &self,
        data: &[u8],
        mut report: impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        if data.len() < self.width {
            return false;
        }
        self.matcher
            .scan(&data[..data.len() - self.delay], |trigger, offset| {
                let end = offset + self.delay;
                self.groups[trigger].iter().any(|batch| {
                    batch.confirm(&data[offset..end], |id| {
                        report(id, (end - self.width) as u64, end as u64)
                    })
                })
            })
    }

    pub(super) fn heap_bytes(&self) -> usize {
        size_of_val(self)
            + self.matcher.heap_bytes()
            + size_of_val(&*self.groups)
            + self
                .groups
                .iter()
                .map(|group| {
                    size_of_val(&**group) + group.iter().map(Batch::heap_bytes).sum::<usize>()
                })
                .sum::<usize>()
    }
}
