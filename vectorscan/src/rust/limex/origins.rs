//! Per-position starts for SOM_LEFTMOST. Triggered suffixes normally
//! touch just one or two positions. Small vectors save two full arrays in
//! that case. When many paths overlap, promote once to direct indexing.

use super::bytes;
const LIMIT: usize = 16;

#[derive(Clone, Debug)]
pub(super) enum Origins {
    Dense(Vec<u64>),
    Sparse {
        count: usize,
        active: Vec<(usize, u64)>,
    },
}

impl Origins {
    pub(super) fn new(count: usize, sparse: bool) -> Self {
        if sparse && count > 2 * LIMIT {
            Self::Sparse {
                count,
                active: Vec::new(),
            }
        } else {
            Self::Dense(vec![0; count])
        }
    }

    pub(super) fn tracked(&self) -> bool {
        !matches!(self, Self::Dense(d) if d.is_empty())
    }

    pub(super) fn heap_bytes(&self) -> usize {
        match self {
            Self::Dense(v) => bytes(v),
            Self::Sparse { active, .. } => bytes(active),
        }
    }

    #[inline]
    pub(super) fn clear(&mut self) {
        if let Self::Sparse { active, .. } = self {
            active.clear();
        }
    }

    #[inline]
    pub(super) fn get(&self, pos: usize) -> u64 {
        match self {
            Self::Dense(v) => v[pos],
            Self::Sparse { active, .. } => {
                // Non-SOM arcs can share the same word and have no origin.
                active
                    .iter()
                    .find(|(p, _)| *p == pos)
                    .map_or(0, |(_, v)| *v)
            }
        }
    }

    #[inline]
    pub(super) fn write(&mut self, pos: usize, from: u64, merge: bool) {
        match self {
            Self::Dense(v) => v[pos] = if merge { v[pos].min(from) } else { from },
            Self::Sparse { count, active } => {
                if merge {
                    let (_, old) = active.iter_mut().find(|(p, _)| *p == pos).unwrap();
                    *old = (*old).min(from);
                } else if active.len() < LIMIT {
                    active.push((pos, from));
                } else {
                    let mut all = vec![0; *count];
                    for &(p, v) in active.iter() {
                        all[p] = v;
                    }
                    all[pos] = from;
                    *self = Self::Dense(all);
                }
            }
        }
    }

    /// A single live position moves along a single unguarded SOM arc.
    #[inline]
    pub(super) fn transfer(&mut self, pos: usize, next: usize) {
        match self {
            Self::Dense(v) => v[next] = v[pos],
            Self::Sparse { active, .. } => {
                debug_assert_eq!(active.len(), 1);
                debug_assert_eq!(active[0].0, pos);
                active[0].0 = next;
            }
        }
    }
}
