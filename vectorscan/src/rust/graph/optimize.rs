//! Position graph transformations from ng_{equivalence,redundancy,split,
//! calc_components,literal_analysis}. The first four vertices are reserved.
use super::Graph;
use std::collections::{BTreeMap, BTreeSet};

const START: usize = 0;
const START_DS: usize = 1;
const ACCEPT: usize = 2;
const ACCEPT_EOD: usize = 3;
const SPECIALS: usize = 4;

/// Byte reachability and terminal reports of one position.
#[derive(Default, Clone, Debug, Eq, PartialEq)]
pub struct State {
    pub reach: [u64; 4],
    pub reports: BTreeSet<u32>,
}
pub type Nfa = Graph<State, ()>;

/// Create the anchored and floating starts, regular and end-only accepts.
pub fn new_nfa() -> Nfa {
    let mut graph = Nfa::default();
    for _ in 0..SPECIALS {
        graph.add_vertex(State::default());
    }
    for v in [START, START_DS] {
        let state = graph.vertex_mut(v).unwrap();
        state.reach = [!0; 4];
        state.reports.insert(0);
    }
    for (s, t) in [
        (START, START_DS),
        (START_DS, START_DS),
        (ACCEPT, ACCEPT_EOD),
    ] {
        graph.add_edge(s, t, ());
    }
    graph
}

impl Nfa {
    fn ordinary(&self) -> impl Iterator<Item = usize> + '_ {
        self.vertices().filter(|&v| v >= SPECIALS)
    }

    fn link(&mut self, u: usize, v: usize) {
        if self.find_edge(u, v).is_none() {
            self.add_edge(u, v, ());
        }
    }

    fn subset(&self, v: usize, u: usize) -> bool {
        let a = self.vertex(v).unwrap();
        let b = self.vertex(u).unwrap();
        a.reach.iter().zip(b.reach).all(|(x, y)| x & !y == 0)
    }

    fn combine(&mut self, keep: usize, remove: usize) {
        let redirect = |i| if i == remove { keep } else { i };
        let preds: Vec<_> = self.predecessors(remove).map(redirect).collect();
        let succs: Vec<_> = self.successors(remove).map(redirect).collect();
        let old = self.remove_vertex(remove).unwrap();
        let dest = self.vertex_mut(keep).unwrap();
        for (word, x) in dest.reach.iter_mut().zip(old.reach) {
            *word |= x;
        }
        dest.reports.extend(old.reports);
        for v in preds {
            self.link(v, keep);
        }
        for v in succs {
            self.link(keep, v);
        }
    }

    /// Refine position classes until the incoming (left) or outgoing (right)
    /// equivalence relation stabilizes. This also identifies equivalent loops.
    fn partition(&self, left: bool) -> Vec<Vec<usize>> {
        let mut classes = vec![SPECIALS; self.vertices.len()];
        for (v, c) in classes.iter_mut().take(SPECIALS).enumerate() {
            *c = v;
        }
        loop {
            let mut next = classes.clone();
            let mut ids = BTreeMap::new();
            for v in self.ordinary() {
                let state = self.vertex(v).unwrap();
                let adjacent: BTreeSet<_> = if left {
                    self.predecessors(v).map(|i| classes[i]).collect()
                } else {
                    self.successors(v).map(|i| classes[i]).collect()
                };
                let key = (
                    classes[v],
                    state.reach,
                    (!left).then_some(&state.reports),
                    adjacent,
                );
                let fresh = ids.len() + SPECIALS;
                next[v] = *ids.entry(key).or_insert(fresh);
            }
            if next == classes {
                let mut groups = vec![Vec::new(); ids.len()];
                for v in self.ordinary() {
                    groups[classes[v] - SPECIALS].push(v);
                }
                return groups;
            }
            classes = next;
        }
    }

    /// Merge positions with equivalent left or right languages. Distinct
    /// reports cannot be propagated across different accepting boundaries.
    pub fn reduce_equivalences(&mut self) -> bool {
        let mut candidates = false;
        for left in [true, false] {
            for group in self.partition(left) {
                if group.len() < 2 {
                    continue;
                }
                candidates = true;
                let mut keepers = Vec::new();
                for v in group {
                    let dst = keepers.iter().copied().find(|&k| {
                        let a = &self.vertex(v).unwrap().reports;
                        let b = &self.vertex(k).unwrap().reports;
                        a.is_empty()
                            || b.is_empty()
                            || a == b
                            || [ACCEPT, ACCEPT_EOD].into_iter().all(|t| {
                                self.find_edge(v, t).is_some() == self.find_edge(k, t).is_some()
                            })
                    });
                    if let Some(k) = dst {
                        self.combine(k, v);
                    } else {
                        keepers.push(v);
                    }
                }
            }
        }
        candidates
    }

    /// Fold an anchored, skippable all-byte loop into the floating start.
    pub fn merge_dot_stars(&mut self) -> bool {
        let mut changed = false;
        let starts: Vec<_> = self.successors(START).filter(|&v| v >= SPECIALS).collect();
        for v in starts {
            if self.find_edge(v, v).is_none()
                || self.vertex(v).unwrap().reach != [!0; 4]
                || !self.predecessors(v).all(|s| s == START || s == v)
                || !self
                    .successors(v)
                    .all(|w| w == v || self.find_edge(START, w).is_some())
            {
                continue;
            }
            let out: Vec<_> = self.successors(v).filter(|&w| w != v).collect();
            self.remove_vertex(v);
            for t in out {
                self.link(START_DS, t);
            }
            changed = true;
        }
        changed
    }

    /// Combine identical neighborhoods and remove positions already
    /// subsumed by a skippable wider loop, including the floating start.
    pub fn remove_redundancy(&mut self) {
        let mut groups = BTreeMap::new();
        let vertices: Vec<_> = self.ordinary().collect();
        for &v in &vertices {
            let preds: BTreeSet<_> = self.predecessors(v).collect();
            let succs: BTreeSet<_> = self.successors(v).collect();
            let key = (preds, succs, self.vertex(v).unwrap().reports.clone());
            if let Some(&k) = groups.get(&key) {
                self.combine(k, v);
            } else {
                groups.insert(key, v);
            }
        }
        self.remove_covered();
    }

    fn remove_covered(&mut self) {
        let vertices: Vec<_> = self.ordinary().collect();
        for v in vertices {
            if self.find_edge(v, ACCEPT).is_some() || self.find_edge(v, ACCEPT_EOD).is_some() {
                continue;
            }
            let redundant = self.predecessors(v).any(|u| {
                u != v
                    && self.find_edge(u, u).is_some()
                    && self.subset(v, u)
                    && self
                        .predecessors(v)
                        .all(|p| p == v || self.find_edge(p, u).is_some())
                    && self
                        .successors(v)
                        .all(|w| w == v || self.find_edge(u, w).is_some())
            });
            if redundant {
                self.remove_vertex(v);
            }
        }
    }

    /// Remove self loops that only duplicate positions available via the
    /// floating start. Valid when no leftmost start needs to be preserved.
    pub fn remove_edge_redundancy(&mut self) {
        self.remove_covered();
        let starts: Vec<_> = self
            .successors(START_DS)
            .filter(|&v| v >= SPECIALS)
            .collect();
        for v in starts {
            if let Some(e) = self.find_edge(v, v) {
                self.remove_edge(e);
            }
        }
    }

    fn induced(&self, keep: &BTreeSet<usize>) -> (Self, BTreeMap<usize, usize>) {
        let mut new = Self::default();
        let mut map = BTreeMap::new();
        for v in self
            .vertices()
            .filter(|&v| v < SPECIALS || keep.contains(&v))
        {
            map.insert(v, new.add_vertex(self.vertex(v).unwrap().clone()));
        }
        for e in self.edges() {
            let (s, t) = self.endpoints(e).unwrap();
            if let (Some(&a), Some(&b)) = (map.get(&s), map.get(&t)) {
                new.link(a, b);
            }
        }
        (new, map)
    }

    /// Split a graph at a set of positions. Cycles crossing a pivot can
    /// cause a vertex to occur in both halves. Keep the old-to-new ID maps.
    pub fn split(&self, pivots: &BTreeSet<usize>) -> [(Self, BTreeMap<usize, usize>); 2] {
        // Cut only common outgoing edges. In particular a self-loop on
        // one pivot in a multi-pivot cut must remain in the left graph.
        let exits: Vec<_> = pivots
            .first()
            .into_iter()
            .flat_map(|&v| self.successors(v))
            .filter(|&t| pivots.iter().all(|&v| self.find_edge(v, t).is_some()))
            .collect();
        let mut lhs = self.clone();
        lhs.clear_in(ACCEPT);
        lhs.clear_in(ACCEPT_EOD);
        lhs.link(ACCEPT, ACCEPT_EOD);
        for &pivot in pivots {
            for &v in &exits {
                if let Some(edge) = lhs.find_edge(pivot, v) {
                    lhs.remove_edge(edge);
                }
            }
            if let Some(state) = lhs.vertex_mut(pivot) {
                state.reports.insert(0);
                lhs.link(pivot, ACCEPT);
            }
        }
        let mut rhs = self.clone();
        rhs.clear_out(START);
        rhs.clear_out(START_DS);
        rhs.link(START, START_DS);
        rhs.link(START_DS, START_DS);
        for v in exits {
            rhs.link(START, v);
        }
        [lhs.pruned(), rhs.pruned()]
    }

    fn pruned(&self) -> (Self, BTreeMap<usize, usize>) {
        let mut reachable = BTreeSet::new();
        let mut stack = vec![START];
        while let Some(v) = stack.pop() {
            if reachable.insert(v) {
                stack.extend(self.successors(v));
            }
        }
        let mut live = BTreeSet::new();
        stack.extend([ACCEPT, ACCEPT_EOD]);
        while let Some(v) = stack.pop() {
            if reachable.contains(&v) && live.insert(v) {
                stack.extend(self.predecessors(v));
            }
        }
        self.induced(&live)
    }

    /// Split weakly connected sets of ordinary positions. Keep a group
    /// consisting solely of single-character alternatives together.
    pub fn components(&self) -> Vec<Self> {
        let mut rest: BTreeSet<_> = self.ordinary().collect();
        let mut result = Vec::new();
        let mut single = BTreeSet::new();
        while let Some(&root) = rest.first() {
            let mut stack = vec![root];
            let mut part = BTreeSet::new();
            while let Some(v) = stack.pop() {
                if !rest.remove(&v) {
                    continue;
                }
                part.insert(v);
                stack.extend(self.predecessors(v).chain(self.successors(v)));
            }
            if part.len() == 1 && self.find_edge(root, root).is_none() {
                single.insert(root);
            } else {
                result.push(self.induced(&part).0);
            }
        }
        if !single.is_empty() || result.is_empty() {
            result.push(self.induced(&single).0);
        }
        result
    }
}

/// Minimum-cost suffix cut for case-sensitive trigger literals.
///
/// Build a reversed trie. Each edge has the original inverse-cubic literal
/// cost (75% length, 25% character diversity). In a tree the minimum cut
/// below a node is either the edge leading into it or the sum of cuts under
/// its children. A terminal node must cut its incoming edge. No flow network
/// or recursive walk is needed.
pub fn compress_literals(lits: &mut BTreeSet<Vec<u8>>) {
    if lits.len() < 2 || lits.contains(&Vec::new()) {
        return;
    }
    #[derive(Default)]
    struct Node<'a> {
        suffix: &'a [u8],
        children: BTreeMap<u8, usize>,
        cost: u64,
        terminal: bool,
        cut: bool,
    }
    let mut nodes = vec![Node::default()];
    for lit in lits.iter() {
        let mut seen = [0u64; 4];
        let mut unique = 0;
        let mut parent = 0;
        for (i, &b) in lit.iter().enumerate().rev() {
            let word = &mut seen[usize::from(b) / 64];
            let bit = 1u64 << (b % 64);
            if *word & bit == 0 {
                unique += 1;
                *word |= bit;
            }
            let id = nodes.len();
            parent = *nodes[parent].children.entry(b).or_insert(id);
            if parent == id {
                let suffix = &lit[i..];
                let weighted = 750 * suffix.len() as u64 + 250 * unique;
                let cost = (1_000_000_000_000_000u64 / weighted.saturating_pow(3)).max(1);
                nodes.push(Node {
                    suffix,
                    cost,
                    ..Node::default()
                });
            }
        }
        nodes[parent].terminal = true;
    }
    for i in (1..nodes.len()).rev() {
        let split = nodes[i]
            .children
            .values()
            .map(|&j| nodes[j].cost)
            .sum::<u64>();
        if nodes[i].terminal || nodes[i].cost <= split {
            nodes[i].cut = true;
        } else {
            nodes[i].cost = split;
        }
    }
    let mut stack = vec![0];
    let mut result = BTreeSet::new();
    while let Some(i) = stack.pop() {
        if nodes[i].cut {
            result.insert(nodes[i].suffix.to_vec());
        } else {
            stack.extend(nodes[i].children.values().copied());
        }
    }
    *lits = result;
}
