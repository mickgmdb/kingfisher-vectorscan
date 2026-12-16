// Copyright (c) 2015-2020, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Suffix role clustering from rose/rose_build_role_aliasing.cpp.
//!
//! A suffix can be combined with a sibling only if no other role triggers
//! that suffix. In particular we must count non-leaf triggers before filtering
//! candidate leaves. The caller supplies the graph-specific NFA union policy.

use super::graph::Graph;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

/// A trigger in a Rose graph. Share suffixes with `Arc::clone` when multiple
/// roles trigger the same engine.
#[derive(Clone, Debug)]
pub struct SuffixRole<S> {
    /// Trigger literal identifiers.
    pub literals: BTreeSet<u32>,
    /// Optional left-hand-side engine identifier.
    pub left: Option<usize>,
    /// Reports produced by this role before the suffix runs.
    pub reports: BTreeSet<u32>,
    /// Minimum input offset where this role can fire.
    pub min_offset: u64,
    /// Maximum input offset where this role can fire.
    pub max_offset: u64,
    /// Suffix engine triggered by this role, if any.
    pub suffix: Option<Arc<S>>,
}

impl<S> Default for SuffixRole<S> {
    fn default() -> Self {
        Self {
            literals: BTreeSet::new(),
            left: None,
            reports: BTreeSet::new(),
            min_offset: 0,
            max_offset: u64::MAX,
            suffix: None,
        }
    }
}

/// Merge uniquely owned leaf suffixes with identical triggers, incoming edges
/// and left engines. `combine` must return a suffix accepting the union with
/// all original reports, or None when that pair cannot be combined. Returns
/// the number of removed vertices. Surviving vertex IDs stay stable.
pub fn uncalc_leaves<S, E: Clone + Ord>(
    graph: &mut Graph<SuffixRole<S>, E>,
    mut combine: impl FnMut(&S, &S) -> Option<S>,
) -> usize {
    let mut uses = HashMap::new();
    let mut leaves = Vec::new();
    for id in graph.vertices() {
        if let Some(suffix) = &graph.vertex(id).unwrap().suffix {
            let ptr = Arc::as_ptr(suffix);
            *uses.entry(ptr).or_insert(0usize) += 1;
            if graph.outgoing(id).is_empty() && !graph.incoming(id).is_empty() {
                leaves.push((id, ptr));
            }
        }
    }
    let mut lookup = BTreeMap::new();
    let mut clusters = Vec::<Vec<usize>>::new();
    for (id, ptr) in leaves {
        if uses[&ptr] != 1 {
            continue;
        }
        let role = graph.vertex(id).unwrap();
        let preds = graph
            .incoming(id)
            .iter()
            .map(|&edge| {
                (
                    graph.endpoints(edge).unwrap().0,
                    graph.edge(edge).unwrap().clone(),
                )
            })
            .collect::<BTreeSet<_>>();
        let key = (role.literals.clone(), preds, role.left);
        let group = *lookup.entry(key).or_insert_with(|| {
            clusters.push(Vec::new());
            clusters.len() - 1
        });
        clusters[group].push(id);
    }
    let mut removed = 0;
    for cluster in clusters {
        for batch in cluster.chunks(200) {
            let mut survivors = Vec::new();
            for &id in batch {
                let role = graph.vertex(id).unwrap();
                let merged = survivors.iter().find_map(|&other| {
                    let candidate = graph.vertex(other).unwrap();
                    combine(
                        candidate.suffix.as_deref().unwrap(),
                        role.suffix.as_deref().unwrap(),
                    )
                    .map(|suffix| (other, suffix))
                });
                if let Some((winner, suffix)) = merged {
                    let victim = graph.remove_vertex(id).unwrap();
                    let target = graph.vertex_mut(winner).unwrap();
                    target.min_offset = target.min_offset.min(victim.min_offset);
                    target.max_offset = target.max_offset.max(victim.max_offset);
                    target.reports.extend(victim.reports);
                    target.suffix = Some(Arc::new(suffix));
                    removed += 1;
                } else {
                    survivors.push(id);
                }
            }
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;
    type Suffix = BTreeMap<(u8, u8), BTreeSet<u32>>;
    type Rose = Graph<SuffixRole<Suffix>, (u32, u32)>;

    fn suffix(report: u32) -> Arc<Suffix> {
        Arc::new(BTreeMap::from([((b'A', b'Z'), BTreeSet::from([report]))]))
    }

    fn add(g: &mut Rose, parent: usize, lit: u32, suffix: Option<Arc<Suffix>>) -> usize {
        let v = g.add_vertex(SuffixRole {
            literals: BTreeSet::from([lit]),
            suffix,
            ..Default::default()
        });
        g.add_edge(parent, v, (0, u32::MAX)).unwrap();
        v
    }

    fn unique(g: &Rose) -> usize {
        g.vertices()
            .filter_map(|id| g.vertex(id)?.suffix.as_ref().map(Arc::as_ptr))
            .collect::<BTreeSet<_>>()
            .len()
    }

    // The original one-state suffix accepts [A-Z] and reports on the edge
    // to accept. A union retains every report attached to each byte range.
    fn union(a: &Suffix, b: &Suffix) -> Option<Suffix> {
        let mut merged = a.clone();
        for (&range, reports) in b {
            merged.entry(range).or_default().extend(reports);
        }
        Some(merged)
    }

    #[test]
    fn uncalc_leaves_nonleaf() {
        // unit/internal/rose_build_merge.cpp, RoseMerge.uncalcLeaves_nonleaf
        let mut g = Rose::default();
        let root = g.add_vertex(Default::default());
        let _anchored_root = g.add_vertex(Default::default());
        let (foo, bar) = (0, 1);
        let shared = suffix(1000);
        let _v1 = add(&mut g, root, foo, Some(shared.clone()));
        let v2 = add(&mut g, root, foo, Some(shared));
        let v3 = add(&mut g, v2, bar, None);
        g.vertex_mut(v3).unwrap().reports.insert(1001);
        let _v4 = add(&mut g, root, foo, Some(suffix(2000)));
        assert_eq!((g.vertex_count(), unique(&g)), (6, 2));
        assert_eq!(uncalc_leaves(&mut g, union), 0);
        assert_eq!((g.vertex_count(), unique(&g)), (6, 2));
    }

    #[test]
    fn compatible_unique_suffixes_merge_and_preserve_reports() {
        let mut g = Rose::default();
        let root = g.add_vertex(Default::default());
        let a = add(&mut g, root, 1, Some(suffix(1)));
        let b = add(&mut g, root, 1, Some(suffix(2)));
        let c = add(&mut g, root, 1, Some(suffix(3)));
        g.vertex_mut(a).unwrap().min_offset = 4;
        g.vertex_mut(b).unwrap().reports.insert(11);
        g.vertex_mut(c).unwrap().left = Some(17);
        assert_eq!(uncalc_leaves(&mut g, union), 1);
        let winner = g.vertex(a).unwrap();
        assert_eq!(winner.min_offset, 0);
        assert_eq!(winner.reports, BTreeSet::from([11]));
        assert_eq!(
            winner.suffix.as_ref().unwrap()[&(b'A', b'Z')],
            BTreeSet::from([1, 2])
        );
        assert!(g.vertex(b).is_none());
        assert!(g.vertex(c).is_some());
    }
}
