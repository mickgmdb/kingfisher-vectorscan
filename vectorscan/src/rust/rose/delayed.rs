// Copyright (c) 2015-2020, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Rose's delayed literal queue, from rose_internal.h, program_runtime.c
//! and match.c. An HWLM hit at 'key=' may mature after other, later hits
//! with shorter suffixes. Each ring entry holds the roles due at one
//! offset. The ready mask lets us jump to the next nonempty entry.

use super::{BTreeMap, Matcher, Role};
use std::mem::size_of_val;

const SLOTS: usize = 32;
const MASK: usize = SLOTS - 1;
pub(super) const ROLES: usize = u64::BITS as usize;

#[derive(Clone, Debug)]
pub(super) struct Delayed {
    matcher: Matcher,
    groups: Box<[u64]>,
    delays: Box<[u8]>,
}

impl Delayed {
    pub(super) fn build(
        literals: &BTreeMap<Box<[u8]>, Vec<usize>>,
        delays: &[usize],
    ) -> Option<Box<Self>> {
        if delays.len() > ROLES || delays.iter().any(|&d| d >= SLOTS) {
            return None;
        }
        let needles: Vec<&[u8]> = literals.keys().map(AsRef::as_ref).collect();
        Some(Box::new(Self {
            matcher: Matcher::new(&needles),
            groups: literals
                .values()
                .map(|group| group.iter().fold(0, |bits, &i| bits | 1u64 << i))
                .collect(),
            delays: delays.iter().map(|&d| d as u8).collect(),
        }))
    }

    pub(super) fn heap_bytes(&self) -> usize {
        size_of_val(self)
            + self.matcher.heap_bytes()
            + size_of_val(&*self.groups)
            + self.delays.len()
    }

    pub(super) fn scan(
        &self,
        roles: &[Role],
        data: &[u8],
        mut confirm: impl FnMut(usize, usize) -> bool,
    ) -> bool {
        let mut queue = Queue::new();
        let stopped = self.matcher.scan(data, |key, at| {
            if queue.flush(at, &mut confirm) {
                return true;
            }
            let mut group = self.groups[key];
            while group != 0 {
                let i = group.trailing_zeros() as usize;
                let end = at + self.delays[i] as usize;
                if roles[i].width <= end && end <= data.len() {
                    if end == at {
                        if confirm(i, end) {
                            return true;
                        }
                    } else {
                        queue.schedule(i, end);
                    }
                }
                group &= group - 1;
            }
            false
        });
        stopped || queue.flush(data.len(), &mut confirm)
    }
}

struct Queue {
    slots: [u64; SLOTS],
    occupied: u32,
    next: usize,
}

impl Queue {
    fn new() -> Self {
        Self {
            slots: [0; SLOTS],
            occupied: 0,
            next: usize::MAX,
        }
    }

    #[inline]
    fn schedule(&mut self, i: usize, end: usize) {
        let slot = end & MASK;
        self.slots[slot] |= 1 << i;
        self.occupied |= 1 << slot;
        self.next = self.next.min(end);
    }

    #[inline]
    fn flush(&mut self, until: usize, confirm: &mut impl FnMut(usize, usize) -> bool) -> bool {
        while self.next <= until {
            let end = self.next;
            let slot = end & MASK;
            let mut due = std::mem::take(&mut self.slots[slot]);
            while due != 0 {
                if confirm(due.trailing_zeros() as usize, end) {
                    return true;
                }
                due &= due - 1;
            }
            self.occupied &= !(1 << slot);
            if self.occupied == 0 {
                self.next = usize::MAX;
                break;
            }
            // Pending offsets span at most 31 positions. Rotating by
            // the slot just drained puts later offsets in time order.
            self.next += self.occupied.rotate_right(slot as u32).trailing_zeros() as usize;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::Queue;

    #[test]
    fn every_slot_and_early_stop() {
        let mut pending = Queue::new();
        let mut seen = vec![];
        for offset in 23..54 {
            pending.schedule(63, offset);
            pending.schedule(0, offset);
        }
        assert!(!pending.flush(39, &mut |i, end| {
            seen.push((end, i));
            false
        }));
        for offset in 54..71 {
            pending.schedule(63, offset);
            pending.schedule(0, offset);
        }
        assert!(pending.flush(70, &mut |i, end| {
            seen.push((end, i));
            end == 69 && i == 63
        }));
        assert_eq!(
            seen,
            (23..=69)
                .flat_map(|end| [(end, 0), (end, 63)])
                .collect::<Vec<_>>()
        );
    }
}
