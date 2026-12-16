// Copyright (c) 2015-2021, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Vectorscan utility containers. The flat collections keep keys sorted
//! in contiguous storage. Insertion-ordered collections retain encounter
//! order and maintain a separate hash index. All insertions preserve the
//! original value of an existing key.

use std::collections::hash_map::{Entry, HashMap};
use std::hash::Hash;
use std::ops::Range;

/// Binary heap over caller-owned storage, corresponding to util/pqueue.h.
/// The largest key has priority. Use `Reverse` for a min-heap.
pub mod pqueue {
    fn sift<T: Ord + Copy>(heap: &mut [T], item: T) {
        let mut i = 0;
        while i < heap.len() / 2 {
            let left = 2 * i + 1;
            let child = if left + 1 < heap.len() && heap[left + 1] > heap[left] {
                left + 1
            } else {
                left
            };
            if heap[child] <= item {
                break;
            }
            heap[i] = heap[child];
            i = child;
        }
        heap[i] = item;
    }

    /// Insert the last element into a heap stored in the preceding slots.
    pub fn insert<T: Ord + Copy>(heap: &mut [T]) {
        let Some(&item) = heap.last() else { return };
        let mut pos = heap.len() - 1;
        while pos != 0 {
            let parent = (pos - 1) / 2;
            if heap[parent] > item {
                break;
            }
            heap[pos] = heap[parent];
            pos = parent;
        }
        heap[pos] = item;
    }

    /// Return the top and restore heap order in all but the last slot.
    pub fn pop<T: Ord + Copy>(heap: &mut [T]) -> Option<T> {
        let top = *heap.first()?;
        let (last, rest) = heap.split_last_mut()?;
        if !rest.is_empty() {
            sift(rest, *last);
        }
        Some(top)
    }

    pub fn replace_top<T: Ord + Copy>(heap: &mut [T], item: T) -> Option<T> {
        let top = *heap.first()?;
        sift(heap, item);
        Some(top)
    }
}

/// Sorted key/value pairs, corresponding to util/flat_containers.h.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FlatMap<K, V> {
    data: Vec<(K, V)>,
}

impl<K, V> Default for FlatMap<K, V> {
    fn default() -> Self {
        Self { data: Vec::new() }
    }
}

impl<K: Ord, V> FlatMap<K, V> {
    pub fn as_slice(&self) -> &[(K, V)] {
        &self.data
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn clear(&mut self) {
        self.data.clear();
    }

    pub fn reserve(&mut self, additional: usize) {
        self.data.reserve(additional);
    }

    pub fn lower_bound(&self, key: &K) -> usize {
        self.data.partition_point(|(k, _)| k < key)
    }

    pub fn upper_bound(&self, key: &K) -> usize {
        self.data.partition_point(|(k, _)| k <= key)
    }

    pub fn find(&self, key: &K) -> Option<usize> {
        self.data.binary_search_by(|(k, _)| k.cmp(key)).ok()
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        self.find(key).map(|i| &self.data[i].1)
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.find(key).map(|i| &mut self.data[i].1)
    }

    /// Return the slot and whether a new element was inserted.
    pub fn insert(&mut self, key: K, value: V) -> (usize, bool) {
        let index = self.lower_bound(&key);
        if index < self.data.len() && self.data[index].0 == key {
            return (index, false);
        }
        self.data.insert(index, (key, value));
        (index, true)
    }

    pub fn remove(&mut self, key: &K) -> Option<V> {
        let i = self.find(key)?;
        Some(self.data.remove(i).1)
    }

    pub fn erase(&mut self, range: Range<usize>) {
        self.data.drain(range);
    }
}

impl<K: Ord, V> FromIterator<(K, V)> for FlatMap<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut data: Vec<_> = iter.into_iter().collect();
        data.sort_by(|a, b| a.0.cmp(&b.0));
        data.dedup_by(|a, b| a.0 == b.0);
        Self { data }
    }
}

/// Insertion-ordered element store from util/insertion_ordered.h.
/// The index contains one stable integer slot per unique key.
#[derive(Clone, Debug)]
pub struct InsertionOrderedMap<K, V> {
    data: Vec<(K, V)>,
    index: HashMap<K, usize>,
}

impl<K, V> Default for InsertionOrderedMap<K, V> {
    fn default() -> Self {
        Self {
            data: Vec::new(),
            index: HashMap::new(),
        }
    }
}

impl<K: Eq + Hash, V> InsertionOrderedMap<K, V> {
    pub fn as_slice(&self) -> &[(K, V)] {
        &self.data
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn clear(&mut self) {
        self.index.clear();
        self.data.clear();
    }

    pub fn reserve(&mut self, additional: usize) {
        self.data.reserve(additional);
        self.index.reserve(additional);
    }

    pub fn find(&self, key: &K) -> Option<usize> {
        self.index.get(key).copied()
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        self.find(key).map(|i| &self.data[i].1)
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.find(key).map(|i| &mut self.data[i].1)
    }

    pub fn insert(&mut self, key: K, value: V) -> (usize, bool)
    where
        K: Clone,
    {
        match self.index.entry(key) {
            Entry::Occupied(slot) => (*slot.get(), false),
            Entry::Vacant(slot) => {
                let i = self.data.len();
                self.data.push((slot.key().clone(), value));
                slot.insert(i);
                (i, true)
            }
        }
    }
}

impl<K: Eq + Hash + Clone, V> FromIterator<(K, V)> for InsertionOrderedMap<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let iter = iter.into_iter();
        let mut out = Self::default();
        out.reserve(iter.size_hint().0);
        for (key, value) in iter {
            out.insert(key, value);
        }
        out
    }
}

/// A zero-sized value keeps a set's representation as compact as a key vector.
pub type FlatSet<K> = FlatMap<K, ()>;
pub type InsertionOrderedSet<K> = InsertionOrderedMap<K, ()>;

impl<K: Ord> FlatSet<K> {
    pub fn insert_key(&mut self, key: K) -> (usize, bool) {
        self.insert(key, ())
    }
}

impl<K: Eq + Hash + Clone> InsertionOrderedSet<K> {
    pub fn insert_key(&mut self, key: K) -> (usize, bool) {
        self.insert(key, ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_heap_replaces_and_pops_in_order() {
        let mut heap: Vec<_> = (0..1000).map(|i| (i * 337) % 97).collect();
        let mut reference = heap.clone();
        reference.sort_unstable();
        for n in 1..=heap.len() {
            pqueue::insert(&mut heap[..n]);
        }
        assert_eq!(pqueue::replace_top(&mut heap, -1), reference.pop());
        reference.insert(0, -1);
        for n in (0..=heap.len()).rev() {
            assert_eq!(pqueue::pop(&mut heap[..n]), reference.pop());
        }
    }

    #[test]
    fn original_keys_win_and_order_is_stable() {
        let rows = [(4, "a"), (2, "b"), (1, "c"), (4, "d")];
        let mut flat: FlatMap<_, _> = rows.into_iter().collect();
        let mut ordered: InsertionOrderedMap<_, _> = rows.into_iter().collect();
        assert_eq!(flat.as_slice(), &[(1, "c"), (2, "b"), (4, "a")]);
        assert_eq!(ordered.as_slice(), &rows[..3]);
        assert_eq!(flat.insert(2, "e"), (1, false));
        assert_eq!(ordered.insert(2, "e"), (1, false));
        *ordered.get_mut(&2).unwrap() = "f";
        assert_eq!(ordered.get(&2), Some(&"f"));
        assert_eq!(flat.get(&2), Some(&"b"));
        flat.erase(flat.lower_bound(&2)..flat.upper_bound(&3));
        assert_eq!(flat.remove(&1), Some("c"));
        assert_eq!(flat.as_slice(), &[(4, "a")]);
        let mut flat = FlatSet::default();
        let mut ordered = InsertionOrderedSet::default();
        for (key, _) in rows {
            flat.insert_key(key);
            ordered.insert_key(key);
        }
        assert_eq!(flat.as_slice(), &[(1, ()), (2, ()), (4, ())]);
        assert_eq!(ordered.as_slice(), &[(4, ()), (2, ()), (1, ())]);
    }
}
