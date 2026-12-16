// Copyright (c) 2015-2020, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Vectorscan multibit sets (util/multibit.h and multibit_build.cpp).
//!
//! Small sets use a flat byte vector. For larger sets every internal bit
//! identifies a potentially live 64-bit word one level below it. Clearing
//! the root invalidates the entire tree. Setting a bit lazily initializes
//! the formerly unreachable nodes along its path. Removing individual bits
//! deliberately leaves stale ancestors, so use [Layout::first] for an
//! exact emptiness check. Buffers can be embedded at any stream alignment.

use std::ops::Range;

pub const MAX_BITS: u32 = 1 << 31;
const FLAT: u32 = 256;

#[derive(Clone, Copy, Debug)]
pub struct Layout {
    bits: u32,
    depth: u32,
}

fn level_start(level: u32) -> usize {
    (((1u64 << (6 * level)) - 1) / 63) as usize
}
fn low(n: u32) -> u64 {
    if n == 0 {
        0
    } else {
        u64::MAX >> (64 - n)
    }
}

fn load(bytes: &[u8], word: usize) -> u64 {
    let tail = &bytes[word * 8..];
    if let Some(n) = tail.get(..8) {
        return u64::from_le_bytes(n.try_into().unwrap());
    }
    let mut last = [0; 8];
    last[..tail.len()].copy_from_slice(tail);
    u64::from_le_bytes(last)
}
fn store(bytes: &mut [u8], word: usize, value: u64) {
    let tail = &mut bytes[word * 8..];
    let n = tail.len().min(8);
    tail[..n].copy_from_slice(&value.to_le_bytes()[..n]);
}

impl Layout {
    pub fn new(bits: u32) -> Option<Self> {
        if bits > MAX_BITS {
            return None;
        }
        let depth = if bits <= FLAT {
            0
        } else {
            (31 - (bits - 1).leading_zeros()) / 6
        };
        Some(Self { bits, depth })
    }
    pub fn size(self) -> usize {
        if self.bits <= FLAT {
            return self.bits.div_ceil(8) as usize;
        }
        (level_start(self.depth) + self.bits.div_ceil(64) as usize) * 8
    }
    pub fn levels(self) -> u32 {
        self.depth + 1
    }
    pub fn bits(self) -> u32 {
        self.bits
    }

    pub fn clear(self, bytes: &mut [u8]) {
        let n = if self.depth == 0 { self.size() } else { 8 };
        bytes[..n].fill(0)
    }
    /// A cheap conservative test. For a tree the root can have stale bits.
    pub fn any(self, bytes: &[u8]) -> bool {
        if self.depth == 0 {
            self.first(bytes, 0..self.bits).is_some()
        } else {
            load(bytes, 0) != 0
        }
    }

    pub fn contains(self, bytes: &[u8], key: u32) -> bool {
        if key >= self.bits {
            return false;
        }
        for level in 0..=self.depth {
            let index = key >> (6 * (self.depth - level));
            let pos = level_start(level) * 8 + (index / 8) as usize;
            if bytes[pos] & (1 << (index % 8)) == 0 {
                return false;
            }
        }
        true
    }

    /// Return the previous value of the bit.
    pub fn set(self, bytes: &mut [u8], key: u32) -> bool {
        assert!(key < self.bits);
        let mut stale = false;
        for level in 0..=self.depth {
            let index = key >> (6 * (self.depth - level));
            let word = level_start(level) + (index / 64) as usize;
            let mask = 1u64 << (index % 64);
            let old = if stale { 0 } else { load(bytes, word) };
            stale = old & mask == 0;
            if stale {
                store(bytes, word, old | mask);
            }
        }
        !stale
    }
    pub fn unset(self, bytes: &mut [u8], key: u32) {
        assert!(key < self.bits);
        bytes[level_start(self.depth) * 8 + (key / 8) as usize] &= !(1 << (key % 8));
    }
    pub fn unset_range(self, bytes: &mut [u8], range: Range<u32>) {
        assert!(range.start <= range.end && range.end <= self.bits);
        if range.is_empty() {
            return;
        }
        let base = level_start(self.depth);
        let a = base + (range.start / 64) as usize;
        let b = base + ((range.end - 1) / 64) as usize;
        let left = low(range.start % 64);
        let right = !low((range.end - 1) % 64 + 1);
        if a == b {
            store(bytes, a, load(bytes, a) & (left | right));
            return;
        }
        store(bytes, a, load(bytes, a) & left);
        bytes[(a + 1) * 8..b * 8].fill(0);
        store(bytes, b, load(bytes, b) & right);
    }

    /// Emit the scatter writes that establish exactly this range. Only
    /// reachable words are initialized, irrespective of the storage history.
    pub fn plan(self, range: Range<u32>, mut emit: impl FnMut(usize, u64)) {
        assert!(range.start <= range.end && range.end <= self.bits);
        if self.depth == 0 {
            for word in 0..self.bits.div_ceil(64) {
                let from = range.start.saturating_sub(64 * word).min(64);
                let to = range.end.saturating_sub(64 * word).min(64);
                emit(word as usize, low(to) & !low(from));
            }
            return;
        }
        if range.is_empty() {
            emit(0, 0);
            return;
        }
        for level in 0..=self.depth {
            let shift = 6 * (self.depth - level);
            let lo = range.start >> shift;
            let hi = (range.end - 1) >> shift;
            let base = level_start(level);
            for word in lo / 64..=hi / 64 {
                let lhs = if word == lo / 64 {
                    !low(lo % 64)
                } else {
                    u64::MAX
                };
                let rhs = if word == hi / 64 {
                    low(hi % 64 + 1)
                } else {
                    u64::MAX
                };
                emit(base + word as usize, lhs & rhs);
            }
        }
    }
    pub fn init_range(self, bytes: &mut [u8], range: Range<u32>) {
        let bytes = &mut bytes[..self.size()];
        self.plan(range, |word, value| store(bytes, word, value))
    }

    /// The first enabled key at or after the lower bound and below the upper.
    pub fn first(self, bytes: &[u8], range: Range<u32>) -> Option<u32> {
        let end = range.end.min(self.bits);
        if range.start >= end {
            return None;
        }
        if self.depth == 0 {
            for word in range.start / 64..=(end - 1) / 64 {
                let mask = load(&bytes[..self.size()], word as usize)
                    & !low(range.start.saturating_sub(word * 64));
                if mask != 0 {
                    let key = word * 64 + mask.trailing_zeros();
                    return (key < end).then_some(key);
                }
            }
            return None;
        }
        self.descend(bytes, 0, 0, range.start, end)
    }
    fn descend(self, bytes: &[u8], level: u32, word: u32, start: u32, end: u32) -> Option<u32> {
        let shift = 6 * (self.depth - level);
        let base = word * 64;
        let first = (start >> shift).saturating_sub(base);
        let last = (((end - 1) >> shift) - base).min(63);
        let mut mask =
            load(bytes, level_start(level) + word as usize) & !low(first) & low(last + 1);
        if level == self.depth {
            return (mask != 0).then(|| base + mask.trailing_zeros());
        }
        while mask != 0 {
            let next = base + mask.trailing_zeros();
            if let Some(hit) = self.descend(bytes, level + 1, next, start, end) {
                return Some(hit);
            }
            mask &= mask - 1;
        }
        None
    }
    pub fn all(self, bytes: &[u8]) -> bool {
        // A level has one live bit per required word of the following level.
        for level in 0..=self.depth {
            let n = ((self.bits.saturating_sub(1)) >> (6 * (self.depth - level))) + 1;
            let base = level_start(level);
            let whole = n as usize / 64;
            if bytes[base * 8..(base + whole) * 8]
                .iter()
                .any(|&b| b != 0xff)
            {
                return false;
            }
            let tail = low(n % 64);
            if tail != 0 && self.bits != 0 && load(bytes, base + whole) & tail != tail {
                return false;
            }
        }
        true
    }

    // The wire format is a depth-first traversal of reachable nodes, with
    // no stream offsets or pointers. An empty tree needs one word.
    fn walk(
        self,
        level: u32,
        word: u32,
        visit: &mut impl FnMut(usize) -> Option<u64>,
    ) -> Option<()> {
        let mut mask = visit(level_start(level) + word as usize)?;
        if level != self.depth {
            while mask != 0 {
                let child = word * 64 + mask.trailing_zeros();
                if child > ((self.bits - 1) >> (6 * (self.depth - level))) {
                    return None;
                }
                self.walk(level + 1, child, visit)?;
                mask &= mask - 1;
            }
        }
        Some(())
    }
    pub fn packed_size(self, bytes: &[u8]) -> Option<usize> {
        if self.depth == 0 {
            return Some(self.size());
        }
        let mut n = 0;
        self.walk(0, 0, &mut |word| {
            n += 8;
            Some(load(bytes, word))
        })?;
        Some(n)
    }
    pub fn compress(self, bytes: &[u8], out: &mut [u8]) -> Option<usize> {
        if self.depth == 0 {
            out.get_mut(..self.size())?
                .copy_from_slice(&bytes[..self.size()]);
            return Some(self.size());
        }
        let mut offset = 0;
        self.walk(0, 0, &mut |word| {
            let value = load(bytes, word);
            out.get_mut(offset..offset + 8)?
                .copy_from_slice(&value.to_le_bytes());
            offset += 8;
            Some(value)
        })?;
        Some(offset)
    }
    pub fn decompress(self, bytes: &mut [u8], input: &[u8]) -> Option<usize> {
        if self.depth == 0 {
            bytes[..self.size()].copy_from_slice(input.get(..self.size())?);
            return Some(self.size());
        }
        let mut offset = 0;
        self.walk(0, 0, &mut |word| {
            let value = u64::from_le_bytes(input.get(offset..offset + 8)?.try_into().ok()?);
            store(bytes, word, value);
            offset += 8;
            Some(value)
        })?;
        Some(offset)
    }
}

/// A level-order sparse iterator. Interior offsets point at the first child.
/// Leaf offsets are counts of selected keys preceding the leaf.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct Record {
    pub mask: u64,
    pub offset: u32,
}

impl Layout {
    pub fn sparse(self, keys: &[u32]) -> Vec<Record> {
        let mut keys = keys.to_vec();
        keys.sort_unstable();
        keys.dedup();
        assert!(keys.last().is_none_or(|&k| k < self.bits));
        let depth = if self.bits > 64 { self.depth.max(1) } else { 0 };
        let mut records: Vec<Record> = Vec::new();
        for level in 0..=depth {
            let start = records.len();
            let mut prev = None;
            for &key in &keys {
                let index = key >> (6 * (depth - level));
                if prev != Some(index / 64) {
                    records.push(Record { mask: 0, offset: 0 });
                    prev = Some(index / 64);
                }
                records.last_mut().unwrap().mask |= 1 << (index % 64);
            }
            let mut offset = if level < depth {
                records.len() as u32
            } else {
                0
            };
            for rec in &mut records[start..] {
                rec.offset = offset;
                offset += rec.mask.count_ones();
            }
        }
        records
    }

    /// Return both the enabled key and its zero-based rank in the selection.
    pub fn sparse_first(self, bytes: &[u8], records: &[Record], start: u32) -> Option<(u32, u32)> {
        if start >= self.bits {
            return None;
        }
        let depth = if self.bits > 64 { self.depth.max(1) } else { 0 };
        self.sparse_node(bytes, records, 0, 0, start, depth)
    }

    fn sparse_node(
        self,
        bytes: &[u8],
        records: &[Record],
        r: usize,
        word: u32,
        start: u32,
        remaining: u32,
    ) -> Option<(u32, u32)> {
        let rec = records.get(r)?;
        let level = self.depth.saturating_sub(remaining);
        let active = if remaining > self.depth {
            u64::MAX
        } else {
            load(bytes, level_start(level) + word as usize)
        };
        let base = word * 64;
        let from = (start >> (6 * remaining)).saturating_sub(base);
        let mut mask = active & rec.mask & !low(from);
        while mask != 0 {
            let bit = mask.trailing_zeros();
            let rank = rec.offset + (rec.mask & low(bit)).count_ones();
            let key = base + bit;
            if remaining == 0 {
                return Some((key, rank));
            }
            if let Some(hit) =
                self.sparse_node(bytes, records, rank as usize, key, start, remaining - 1)
            {
                return Some(hit);
            }
            mask &= mask - 1;
        }
        None
    }
}
