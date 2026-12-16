//! Compiler graph primitives, adapted from Vectorscan util/ue2_graph.h,
//! graph.h and depth.h. See LICENSE-VECTORSCAN for the BSD terms.
//!
//! Vertex and edge IDs are stable across unrelated insertions and deletions.
//! Traversal is in insertion order, with the global edge sequence grouped by
//! source vertex. Parallel edges and loops are preserved.

use std::collections::{BTreeSet, HashSet};

/// Width and distance lattice used when traversing a pattern graph.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Depth(u32);

impl Depth {
    pub const MAX: u32 = (1 << 31) - 2;
    pub const INFINITY: Self = Self(Self::MAX + 1);
    pub const UNREACHABLE: Self = Self(Self::MAX + 2);

    pub fn new(n: u32) -> Option<Self> {
        (n <= Self::MAX).then_some(Self(n))
    }

    pub fn finite(self) -> Option<u32> {
        (self < Self::INFINITY).then_some(self.0)
    }

    pub fn checked_add(self, other: Self) -> Option<Self> {
        if self >= Self::INFINITY || other >= Self::INFINITY {
            Some(self.max(other))
        } else {
            Self::new(self.0 + other.0)
        }
    }

    pub fn checked_sub(self, other: Self) -> Option<Self> {
        self.shift(-i64::from(other.finite()?))
    }

    pub fn shift(self, delta: i64) -> Option<Self> {
        if self >= Self::INFINITY {
            return Some(self);
        }
        Self::new(i64::from(self.0).checked_add(delta)?.try_into().ok()?)
    }
}

impl Default for Depth {
    fn default() -> Self {
        Self::UNREACHABLE
    }
}

/// A directed multigraph. IDs are scoped to their graph.
#[derive(Clone, Debug)]
pub struct Graph<V, E> {
    vertices: Vec<Option<Vertex<V>>>,
    edges: Vec<Option<Edge<E>>>,
    vertex_count: usize,
    edge_count: usize,
}

#[derive(Clone, Debug)]
struct Vertex<V> {
    value: V,
    incoming: Vec<usize>,
    outgoing: Vec<usize>,
}

#[derive(Clone, Debug)]
struct Edge<E> {
    source: usize,
    target: usize,
    value: E,
}

impl<V, E> Default for Graph<V, E> {
    fn default() -> Self {
        Self {
            vertices: Vec::new(),
            edges: Vec::new(),
            vertex_count: 0,
            edge_count: 0,
        }
    }
}

impl<V, E> Graph<V, E> {
    pub fn vertex_count(&self) -> usize {
        self.vertex_count
    }
    pub fn edge_count(&self) -> usize {
        self.edge_count
    }

    pub fn add_vertex(&mut self, value: V) -> usize {
        let id = self.vertices.len();
        self.vertices.push(Some(Vertex {
            value,
            incoming: Vec::new(),
            outgoing: Vec::new(),
        }));
        self.vertex_count += 1;
        id
    }

    /// Returns None if either endpoint is absent.
    pub fn add_edge(&mut self, source: usize, target: usize, value: E) -> Option<usize> {
        self.vertex(source)?;
        self.vertex(target)?;
        let id = self.edges.len();
        self.edges.push(Some(Edge {
            source,
            target,
            value,
        }));
        self.vertices[source].as_mut()?.outgoing.push(id);
        self.vertices[target].as_mut()?.incoming.push(id);
        self.edge_count += 1;
        Some(id)
    }

    pub fn vertices(&self) -> impl Iterator<Item = usize> + '_ {
        self.vertices
            .iter()
            .enumerate()
            .filter_map(|(i, v)| v.as_ref().map(|_| i))
    }
    pub fn edges(&self) -> impl Iterator<Item = usize> + '_ {
        self.vertices
            .iter()
            .flatten()
            .flat_map(|v| v.outgoing.iter().copied())
    }
    pub fn vertex(&self, id: usize) -> Option<&V> {
        Some(&self.vertices.get(id)?.as_ref()?.value)
    }
    pub fn vertex_mut(&mut self, id: usize) -> Option<&mut V> {
        Some(&mut self.vertices.get_mut(id)?.as_mut()?.value)
    }
    pub fn edge(&self, id: usize) -> Option<&E> {
        Some(&self.edges.get(id)?.as_ref()?.value)
    }
    pub fn edge_mut(&mut self, id: usize) -> Option<&mut E> {
        Some(&mut self.edges.get_mut(id)?.as_mut()?.value)
    }
    pub fn endpoints(&self, id: usize) -> Option<(usize, usize)> {
        let e = self.edges.get(id)?.as_ref()?;
        Some((e.source, e.target))
    }
    pub fn incoming(&self, v: usize) -> &[usize] {
        self.vertices
            .get(v)
            .and_then(Option::as_ref)
            .map_or(&[], |v| &v.incoming)
    }
    pub fn outgoing(&self, v: usize) -> &[usize] {
        self.vertices
            .get(v)
            .and_then(Option::as_ref)
            .map_or(&[], |v| &v.outgoing)
    }
    pub fn successors(&self, v: usize) -> impl Iterator<Item = usize> + '_ {
        self.outgoing(v)
            .iter()
            .map(|&e| self.edges[e].as_ref().unwrap().target)
    }
    pub fn predecessors(&self, v: usize) -> impl Iterator<Item = usize> + '_ {
        self.incoming(v)
            .iter()
            .map(|&e| self.edges[e].as_ref().unwrap().source)
    }
    pub fn find_edge(&self, from: usize, to: usize) -> Option<usize> {
        self.outgoing(from)
            .iter()
            .copied()
            .find(|&e| self.endpoints(e) == Some((from, to)))
    }
    pub fn remove_edge(&mut self, id: usize) -> Option<E> {
        let e = self.edges.get_mut(id)?.take()?;
        self.vertices[e.source]
            .as_mut()
            .unwrap()
            .outgoing
            .retain(|&i| i != id);
        self.vertices[e.target]
            .as_mut()
            .unwrap()
            .incoming
            .retain(|&i| i != id);
        self.edge_count -= 1;
        Some(e.value)
    }
    pub fn clear_in(&mut self, v: usize) {
        while let Some(&id) = self.incoming(v).last() {
            self.remove_edge(id);
        }
    }
    pub fn clear_out(&mut self, v: usize) {
        while let Some(&id) = self.outgoing(v).last() {
            self.remove_edge(id);
        }
    }
    pub fn remove_vertex(&mut self, v: usize) -> Option<V> {
        self.clear_out(v);
        self.clear_in(v);
        let vertex = self.vertices.get_mut(v)?.take()?;
        self.vertex_count -= 1;
        Some(vertex.value)
    }

    pub fn has_parallel_edge(&self) -> bool {
        let mut seen = HashSet::new();
        self.vertices().any(|v| {
            seen.clear();
            self.successors(v).any(|w| !seen.insert(w))
        })
    }

    /// Keep a single representative of each unordered pair of endpoints.
    pub fn undirected_edges(&self) -> impl Iterator<Item = usize> + '_ {
        let mut seen = HashSet::new();
        self.edges().filter(move |&e| {
            let (s, t) = self.endpoints(e).unwrap();
            seen.insert((s.min(t), s.max(t)))
        })
    }

    /// Return exactly the vertices on directed cycles, using two iterative
    /// graph walks so deep pattern graphs cannot exhaust the call stack.
    pub fn cyclic_vertices(&self, ignore_self_loops: bool) -> BTreeSet<usize> {
        let mut seen = vec![false; self.vertices.len()];
        let mut order = Vec::with_capacity(self.vertex_count);
        let mut stack = Vec::new();
        for v in self.vertices() {
            if seen[v] {
                continue;
            }
            stack.push((v, false));
            while let Some((u, done)) = stack.pop() {
                if done {
                    order.push(u);
                } else if !seen[u] {
                    seen[u] = true;
                    stack.push((u, true));
                    stack.extend(self.successors(u).map(|w| (w, false)));
                }
            }
        }
        let mut cyclic = BTreeSet::new();
        let mut component = Vec::new();
        for v in order.into_iter().rev() {
            if !seen[v] {
                continue;
            }
            component.clear();
            component.push(v);
            seen[v] = false;
            let mut i = 0;
            while i < component.len() {
                for u in self.predecessors(component[i]) {
                    if seen[u] {
                        seen[u] = false;
                        component.push(u);
                    }
                }
                i += 1;
            }
            if component.len() > 1 || (!ignore_self_loops && self.find_edge(v, v).is_some()) {
                cyclic.extend(&component);
            }
        }
        cyclic
    }
}

mod optimize;
pub use optimize::{compress_literals, new_nfa, Nfa, State};

pub mod build;
