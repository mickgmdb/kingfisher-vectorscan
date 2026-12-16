// Copyright (c) 2015-2021, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Ring, range-list and period-constrained sparse histories. The latter
//! ranks each patch with f(n) = f(n-1) + f(n-period), so a whole group of
//! tops can be stored in one small integer even for long repeats.

use super::super::multibit::Layout as Bits;
use super::{packed_bytes, Control, Layout, Model};

impl Control {
    pub(super) fn first(&self) -> u32 {
        self.data as u16 as u32
    }
    pub(super) fn last(&self) -> u32 {
        (self.data >> 16) as u32
    }
    pub(super) fn set_indices(&mut self, first: u32, last: u32) {
        self.data = u64::from(first) | (u64::from(last) << 16);
    }
}

pub(super) fn bitset_size(count: u32) -> u32 {
    Bits::new(count).unwrap().size() as u32
}

fn read_le(bytes: &[u8]) -> u64 {
    let mut raw = [0u8; 8];
    raw[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(raw)
}

pub(super) fn range_at(buf: &[u8], idx: usize) -> u64 {
    let at = idx * 2;
    u64::from(u16::from_le_bytes([buf[at], buf[at + 1]]))
}

fn set_range(buf: &mut [u8], idx: usize, value: u64) {
    buf[idx * 2..idx * 2 + 2].copy_from_slice(&(value as u16).to_le_bytes());
}

impl Layout {
    pub(super) fn store_range(&self, ctrl: &mut Control, buf: &mut [u8], top: u64, alive: bool) {
        let count = if alive { ctrl.data as usize } else { 0 };
        let mut discard = 0;
        while discard < count && top - (ctrl.base + range_at(buf, discard)) > self.max.into() {
            discard += 1;
        }
        let mut retained = count - discard;
        if retained == 0 {
            ctrl.base = top;
        } else if discard != 0 {
            let shift = range_at(buf, discard);
            ctrl.base += shift;
            for i in 0..retained {
                set_range(buf, i, range_at(buf, i + discard) - shift);
            }
        }
        let val = top - ctrl.base;
        // If two consecutive intervals overlap, the middle interval
        // adds nothing once both outside endpoints are represented.
        if retained >= 2 && val - range_at(buf, retained - 2) <= (self.max - self.min).into() {
            retained -= 1;
        }
        set_range(buf, retained, val);
        ctrl.data = (retained + 1) as u64;
    }

    pub(super) fn sparse_layout(&mut self) -> Vec<u64> {
        let max = self.max;
        let period = self.period;
        assert!(period > 0 && max > 0);
        let mut table: Vec<u64> = (1..=u64::from(period.min(max)) + 1).collect();
        for n in period.min(max) + 1..=max {
            let Some(value) = table[n as usize - 1].checked_add(table[(n - period) as usize])
            else {
                break;
            };
            table.push(value);
        }
        let (size, count) = if period > max {
            (max, 1)
        } else {
            // First minimum wins, as in findOptimalPatchSize.
            (period..table.len() as u32)
                .map(|size| (size, max.div_ceil(size) + 1))
                .min_by_key(|&(size, count)| packed_bytes(table[size as usize]) * count)
                .unwrap()
        };
        table.truncate(size as usize + 1);
        self.patch_count = count;
        self.patch_size = size;
        self.encoding_size = packed_bytes(table[size as usize]);
        self.patches_offset = bitset_size(count);
        self.state_size = self.patches_offset + self.encoding_size * count;
        self.horizon = size * count * 2 + 1;
        table
    }

    fn capacity(&self) -> (u32, u32) {
        if self.model == Model::Ring {
            (self.max + 1, 1)
        } else {
            (self.patch_count, self.patch_size)
        }
    }

    fn patch(&self, index: u32) -> std::ops::Range<usize> {
        let start = (self.patches_offset + index * self.encoding_size) as usize;
        start..start + self.encoding_size as usize
    }

    // Both ring types advance in whole slots. In the sparse ring each
    // slot additionally contains the rank of its occupied positions.
    pub(super) fn store_ring(
        &self,
        ctrl: &mut Control,
        buf: &mut [u8],
        table: &[u64],
        top: u64,
        alive: bool,
    ) {
        let (cap, width) = self.capacity();
        let bits = Bits::new(cap).unwrap();
        let span = u64::from(cap) * u64::from(width);
        if !alive || top - ctrl.base >= span * 2 {
            bits.clear(buf);
            *ctrl = Control { base: top, data: 0 };
            bits.set(&mut buf[..bits.size()], 0);
            if self.model == Model::SparseOptimal {
                buf[self.patch(0)].fill(0);
                buf[self.patches_offset as usize] = 1;
            }
            return;
        }
        let delta = (top - ctrl.base) as u32;
        let slot = delta / width;
        let first = ctrl.first();
        let old = (ctrl.last() + cap - first) % cap;
        let next = (first + slot) % cap;
        // Invalidate expired slots even if a long gap wraps the ring.
        if slot - old >= cap {
            bits.clear(buf);
        } else if slot > old + 1 {
            let start = (ctrl.last() + 1) % cap;
            let dir = &mut buf[..bits.size()];
            if start < next {
                bits.unset_range(dir, start..next);
            } else {
                bits.unset_range(dir, start..cap);
                bits.unset_range(dir, 0..next);
            }
        }
        if self.model == Model::SparseOptimal {
            let range = self.patch(next);
            let retained = if slot == old {
                read_le(&buf[range.clone()])
            } else {
                0
            };
            let rank = retained + table[(delta % width) as usize];
            buf[range].copy_from_slice(&rank.to_le_bytes()[..self.encoding_size as usize]);
        }
        bits.set(&mut buf[..bits.size()], next);
        let retire = (slot + 1).saturating_sub(cap);
        ctrl.base += u64::from(retire * width);
        ctrl.set_indices((first + retire) % cap, next);
    }

    pub(super) fn last_ring(&self, ctrl: &Control, buf: &[u8], table: &[u64]) -> u64 {
        let (cap, width) = self.capacity();
        let slot = (ctrl.last() + cap - ctrl.first()) % cap;
        let mut offset = ctrl.base + u64::from(slot * width);
        if self.model == Model::SparseOptimal {
            let rank = read_le(&buf[self.patch(ctrl.last())]);
            offset += (table.partition_point(|&v| v <= rank) - 1) as u64;
        }
        offset
    }

    pub(super) fn find_ring(
        &self,
        ctrl: &Control,
        buf: &[u8],
        table: &[u64],
        lower: u64,
    ) -> Option<u64> {
        let (cap, width) = self.capacity();
        let first = ctrl.first();
        let used = (ctrl.last() + cap - first) % cap + 1;
        let delta = lower.saturating_sub(ctrl.base);
        if delta >= u64::from(used * width) {
            return None;
        }
        let mut slot = delta as u32 / width;
        let mut skip = delta as u32 % width;
        while slot < used {
            let pos = (first + slot) % cap;
            let end = cap.min(pos + used - slot);
            let Some(index) = Bits::new(cap).unwrap().first(buf, pos..end) else {
                slot += end - pos;
                skip = 0;
                continue;
            };
            if index != pos {
                slot += index - pos;
                skip = 0;
            }
            let offset = ctrl.base + u64::from(slot * width);
            if self.model == Model::Ring {
                return Some(offset);
            }
            // Decode the highest set position, subtract its contribution
            // and recurse on the smaller prefix. Stop at the lower bound.
            let mut rank = read_le(&buf[self.patch(index)]);
            let mut hi = table.len();
            let mut found = None;
            while rank != 0 {
                let i = table[..hi].partition_point(|&v| v <= rank) - 1;
                if i < skip as usize {
                    break;
                }
                found = Some(offset + i as u64);
                if i == skip as usize {
                    break;
                }
                rank -= table[i];
                hi = i;
            }
            if found.is_some() {
                return found;
            }
            slot += 1;
            skip = 0;
        }
        None
    }
}
