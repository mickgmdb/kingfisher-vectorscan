// Copyright (c) 2015-2019, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Adaptation of nfagraph/ng_prefilter.cpp. When a prefilter is too
//! large, replace its largest regions with the union of their character
//! reaches repeated over the same width interval. This may only add
//! candidates. Use top-level concatenation boundaries as region cuts.
use regex_syntax::hir::{Class, ClassBytes, ClassBytesRange, Hir, HirKind, Repetition};

const MAX_COMPONENT_VERTICES: usize = 128;
const PENALTY_BOUNDARY: usize = 32;
const MAX_REPLACE_BOUND: usize = 10_000;
const BOUNDED_REPEAT_COUNT: usize = 4;

fn positions(hir: &Hir) -> usize {
    match hir.kind() {
        HirKind::Literal(s) => s.0.len(),
        HirKind::Class(_) => 1,
        HirKind::Repetition(r) => {
            positions(&r.sub).saturating_mul(r.max.unwrap_or(r.min.max(1)) as usize)
        }
        _ => hir
            .kind()
            .subs()
            .iter()
            .map(positions)
            .fold(0, usize::saturating_add),
    }
}

fn reach(hir: &Hir, set: &mut ClassBytes) {
    match hir.kind() {
        HirKind::Literal(s) => {
            for &b in s.0.iter() {
                set.push(ClassBytesRange::new(b, b));
            }
        }
        HirKind::Class(Class::Bytes(c)) => set.union(c),
        HirKind::Class(Class::Unicode(_)) => set.push(ClassBytesRange::new(0, 255)),
        _ => {
            for child in hir.kind().subs() {
                reach(child, set)
            }
        }
    }
}

// A nest of counted repetitions around a nullable sequence has a
// contiguous interval of repeat counts from zero. If expanding it would
// overflow the region budget, relax the upper bound before losing byte
// ordering. Keep the whole repeated language (including its final byte).
fn nullable_repeat(mut h: &Hir) -> Option<Hir> {
    let mut nullable = false;
    loop {
        match h.kind() {
            HirKind::Capture(c) => h = &c.sub,
            HirKind::Repetition(r) => {
                nullable |= r.min == 0;
                h = &r.sub;
            }
            _ => break,
        }
    }
    if !nullable || positions(h) > BOUNDED_REPEAT_COUNT || h.properties().minimum_len()? == 0 {
        return None;
    }
    Some(Hir::repetition(Repetition {
        min: 0,
        max: None,
        greedy: true,
        sub: Box::new(h.clone()),
    }))
}

pub(super) fn reduce(hir: Hir) -> Hir {
    let mut remaining = positions(&hir);
    if remaining <= MAX_COMPONENT_VERTICES {
        return hir;
    }
    let mut parts = if matches!(hir.kind(), HirKind::Concat(_)) {
        let HirKind::Concat(v) = hir.into_kind() else {
            unreachable!()
        };
        v
    } else {
        vec![hir]
    };
    let mut regions: Vec<_> = parts
        .iter()
        .enumerate()
        .filter_map(|(i, h)| {
            let n = positions(h);
            if n <= BOUNDED_REPEAT_COUNT || matches!(h.kind(), HirKind::Literal(_)) {
                return None;
            }
            let score = if i + 1 == parts.len() {
                n.saturating_sub(PENALTY_BOUNDARY)
            } else {
                n
            };
            Some((score, i, n))
        })
        .collect();
    regions.sort_unstable();
    for (_, i, n) in regions.into_iter().rev() {
        if remaining <= MAX_COMPONENT_VERTICES {
            break;
        }
        let region = &parts[i];
        let Some(min) = region.properties().minimum_len() else {
            continue;
        };
        if min > MAX_REPLACE_BOUND {
            continue;
        }
        let max = region
            .properties()
            .maximum_len()
            .filter(|&v| v <= MAX_REPLACE_BOUND);
        if min == 0 && max.is_none() {
            if let Some(relaxed) = nullable_repeat(region) {
                parts[i] = relaxed;
                remaining = remaining.saturating_sub(n) + BOUNDED_REPEAT_COUNT;
                continue;
            }
        }
        let mut set = ClassBytes::empty();
        reach(region, &mut set);
        parts[i] = Hir::repetition(Repetition {
            min: min as u32,
            max: max.map(|v| v as u32),
            greedy: true,
            sub: Box::new(Hir::class(Class::Bytes(set))),
        });
        remaining = remaining.saturating_sub(n) + BOUNDED_REPEAT_COUNT;
    }
    Hir::concat(parts)
}
