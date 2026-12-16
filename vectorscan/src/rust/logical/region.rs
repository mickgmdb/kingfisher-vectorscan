// Copyright (c) 2015-2021, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! The anchored distance, floating groups and active leaves used by
//! rose/stream.c:can_never_match. Only combinations observe this distinction:
//! a stream exhausted at the end of a write skips the final combination flush.

use super::super::{
    info,
    repeat::{byte_class, Pure},
    Ext,
};
use super::{Hir, HirKind, Input, Look};
use crate::Flag;

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Region {
    Floating,
    // Wait for catch-up after the one-byte floating matcher or a suffix.
    Deferred,
    Anchored(u16),
    // An unbounded anchored pure repeat remains live while reporting.
    Run(u16),
    // One-byte prefix, unrestricted or line-bounded gap, short suffix.
    Leaf {
        first: u8,
        stop: Option<u8>,
        last_start: u16,
        last_end: u16,
        deferred: bool,
        merge: bool,
    },
}

impl Region {
    pub(super) fn compile(hir: &Hir, flags: Flag, ext: Ext) -> Self {
        // ng_extparam.cpp:anchorPatternWithBoundedRepeat prepends up to
        // max_offset - min_width optional dots to a floating expression.
        const MAX_MAXOFFSET_TO_ANCHOR: u64 = 2000;
        let props = hir.properties();
        let Some(min) = props.minimum_len() else {
            return Self::Floating;
        };
        let single = flags.contains(Flag::SINGLEMATCH);
        let anchored = props.look_set_prefix().contains(Look::Start)
            && !props.look_set().contains(Look::End)
            && !info::delayed(hir);
        let limit = ext.max_offset.filter(|&limit| {
            limit <= MAX_MAXOFFSET_TO_ANCHOR
                && ext.min_length == 0
                && !flags.contains(Flag::SOM_LEFTMOST)
                && props.look_set().is_empty()
        });
        let pure = Pure::from_hir(hir).is_some();
        let trim = single && ext.min_offset == 0 && ext.min_length == 0;
        let max = if trim && pure {
            Some(min)
        } else if trim {
            shortest_tail(hir)
        } else {
            props.maximum_len()
        };

        if !anchored && limit.is_none() {
            return if single && (max == Some(1) && min == 1 || deferred_suffix(hir)) {
                Self::Deferred
            } else {
                Self::Floating
            };
        }
        if let Some(max) = max {
            let distance = if anchored {
                (max as u64).min(ext.max_offset.unwrap_or(u64::MAX))
            } else {
                limit.unwrap().saturating_add((max - min) as u64)
            };
            return u16::try_from(distance).map_or(Self::Floating, Self::Anchored);
        }
        if pure && ext.min_length == 0 && ext.min_offset == 0 {
            if let Some(limit) = limit {
                return u16::try_from(limit).map_or(Self::Floating, Self::Anchored);
            }
            if min != 0 {
                return u16::try_from(min).map_or(Self::Floating, Self::Run);
            }
        }
        // Keep unknown or more complex leaves live. They may still feed a
        // combination at EOD, even if their anchored prefix has expired.
        gap(hir, anchored, ext).unwrap_or(Self::Floating)
    }

    pub(super) fn deferred(self) -> bool {
        matches!(
            self,
            Self::Deferred | Self::Run(_) | Self::Leaf { deferred: true, .. }
        )
    }

    pub(super) fn leaf(self) -> bool {
        matches!(self, Self::Leaf { .. })
    }

    pub(super) fn live(
        self,
        hit: bool,
        single: bool,
        end: u64,
        data: &[u8],
        leaves: &mut [bool],
    ) -> bool {
        match self {
            Self::Floating | Self::Deferred => !hit || !single,
            Self::Anchored(at) | Self::Run(at) => end <= u64::from(at),
            Self::Leaf {
                first,
                stop,
                last_start,
                last_end,
                ..
            } => {
                let live = &mut leaves[0];
                let offset = end - data.len() as u64;
                let start = u64::from(last_start);
                if (last_end != 0 && end > u64::from(last_end)) || (single && hit) {
                    *live = false;
                } else {
                    let begin = stop
                        .and_then(|b| data.iter().rposition(|&c| c == b))
                        .map_or(0, |i| i + 1);
                    let finish = (end.min(start).saturating_sub(offset)) as usize;
                    *live = (*live && begin == 0)
                        || (begin < finish && data[begin..finish].contains(&first));
                }
                *live || end <= start
            }
        }
    }
}

fn shortest_tail(hir: &Hir) -> Option<usize> {
    match hir.kind() {
        HirKind::Capture(c) => shortest_tail(&c.sub),
        HirKind::Concat(parts) => {
            let (tail, prefix) = parts.split_last()?;
            prefix.iter().try_fold(shortest_tail(tail)?, |w, h| {
                w.checked_add(h.properties().maximum_len()?)
            })
        }
        HirKind::Repetition(r) => {
            if r.min == 0 {
                Some(0)
            } else {
                r.sub
                    .properties()
                    .maximum_len()?
                    .checked_mul(r.min as usize)
            }
        }
        _ => hir.properties().maximum_len(),
    }
}

fn deferred_suffix(hir: &Hir) -> bool {
    let HirKind::Concat(parts) = hir.kind() else {
        return false;
    };
    let [first, tail] = parts.as_slice() else {
        return false;
    };
    first.properties().maximum_len() == Some(1)
        && (tail.properties().maximum_len().is_none()
            || byte_class(tail).is_some_and(|c| c.iter().filter(|&&b| !b).count() <= 1))
}

fn gap(hir: &Hir, anchored: bool, ext: Ext) -> Option<Region> {
    let HirKind::Concat(parts) = hir.kind() else {
        return None;
    };
    let [first, repeat, last] = parts.get(anchored as usize..)? else {
        return None;
    };
    let HirKind::Literal(first) = first.kind() else {
        return None;
    };
    let [first] = *first.0 else { return None };
    let HirKind::Repetition(r) = repeat.kind() else {
        return None;
    };
    if r.min != 0 || r.max.is_some() {
        return None;
    }
    let class = byte_class(&r.sub)?;
    let mut excluded = class
        .iter()
        .enumerate()
        .filter_map(|(i, b)| (!b).then_some(i as u8));
    let stop = excluded.next();
    if excluded.next().is_some() || stop == Some(first) {
        return None;
    }
    // Multi-byte literal tails can use their own matcher. With an offset
    // bound the whole role has a finite anchored horizon.
    let size = match last.kind() {
        HirKind::Literal(l)
            if (1..=27).contains(&l.0.len())
                && !l.0[..l.0.len() - 1].iter().any(|&b| stop == Some(b)) =>
        {
            l.0.len() as u16
        }
        _ if byte_class(last).is_some() => 1,
        _ => return None,
    };
    let last_end = u16::try_from(ext.max_offset.unwrap_or(0)).ok()?;
    if size > 1 && last_end != 0 {
        return Some(Region::Anchored(last_end));
    }
    let last_start = if anchored {
        1
    } else {
        last_end.checked_sub(size)?
    };
    Some(Region::Leaf {
        first,
        stop,
        last_start,
        last_end,
        deferred: false,
        merge: size == 1,
    })
}

// rose_build_merge.cpp:mergeSmallSuffixes. The queue can only be retired
// at its largest maxOffset (zero is unbounded), even when a particular
// report inside the queue has already reached its own limit.
pub(super) fn merge_small_suffixes(inputs: &mut [Input]) {
    const MERGE_GROUP_SIZE_MAX: usize = 200;
    let mut leaves = inputs
        .iter_mut()
        .filter(|input| matches!(input.region, Region::Leaf { merge: true, .. }))
        .collect::<Vec<_>>();
    for group in leaves
        .chunks_mut(MERGE_GROUP_SIZE_MAX)
        .filter(|g| g.len() > 1)
    {
        let mut bound = 0;
        for input in group.iter_mut() {
            if let Region::Leaf { last_end, .. } = input.region {
                if last_end == 0 {
                    bound = 0;
                    break;
                }
                bound = bound.max(last_end);
            }
        }
        for input in group.iter_mut() {
            if let Region::Leaf {
                last_end, deferred, ..
            } = &mut input.region
            {
                *last_end = bound;
                *deferred = input.single;
            }
        }
    }
}
