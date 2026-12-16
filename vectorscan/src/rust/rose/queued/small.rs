// Copyright (c) 2015-2020, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Decide whether a short block uses one combined automaton. In
//! smallwrite_build.cpp the compiler first prunes each graph to depth
//! 70, then attempts to merge the DFAs with an 8,000-state cap. The
//! smaller runtime cutoff is selected *after* the merge succeeds.
//! Only the decision survives compilation. The block scanner can
//! reconstruct the same accepting masks from verified literal hits.

use super::Role;
use std::{
    collections::{HashSet, VecDeque},
    rc::Rc,
};

pub(super) const LIMIT: usize = 35;
const DEPTH: usize = 70;
// determinise reserves state zero for dead. The live unanchored
// starting state can still start a literal on any following byte.
const MAX_STATES: usize = 8000 - 1;

// Bit d means a delimiter can report after d more class bytes.
// The highest bit is at most 70 - 3 - 2 + 30. Keep partial literal
// matches and the current report bit above that interval.
const PREFIX: u32 = 104;
const RUN: u128 = (1 << PREFIX) - 1;
const REPORT: u128 = 1 << (PREFIX + 8);

struct Suffix {
    min: u32,
    max: u32,
    last: u8,
    initial: u128,
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct Column {
    literal: u8,
    class: bool,
    delimiter: bool,
    newline: bool,
}

fn interval(min: u32, max: u32) -> u128 {
    ((2u128 << max) - 1) & (u128::MAX << min)
}

impl Suffix {
    fn step(&self, state: u128, byte: Column) -> u128 {
        let run = state & RUN;
        let prefix = ((((state >> PREFIX) as u8) << 1) | 1) & byte.literal;
        let mut next = if byte.class {
            run >> 1
        } else if !byte.newline && run >> (self.max + 1) != 0 {
            // A wildcard can still consume this byte. Every earlier
            // start in the class fails, so restore the mandatory run.
            let last = u128::BITS - 1 - run.leading_zeros();
            interval(self.min, last - 1)
        } else {
            0
        };
        if byte.delimiter && run & 1 != 0 {
            next |= REPORT;
        }
        if prefix & self.last != 0 {
            next |= self.initial;
        }
        next | (u128::from(prefix & !self.last) << PREFIX)
    }
}

pub(super) fn fits(words: &[&[u8]], roles: &[Role]) -> bool {
    // With no tied reports both execution orders are equivalent.
    // Literals cannot overlap. The earlier role must be able to
    // consume the second word in its gap and mandatory run, then
    // share at least the final class byte and the delimiter.
    let tie = roles.iter().enumerate().any(|(i, a)| {
        roles.iter().enumerate().any(|(j, b)| {
            let word = words[j];
            if i == j || a.delimiter != b.delimiter || word.contains(&b'\n') {
                return false;
            }
            let gap = word
                .iter()
                .rposition(|&c| !a.class.contains(c))
                .map_or(0, |k| k + 1);
            let shortest = (gap + usize::from(a.min)).max(word.len() + usize::from(b.min));
            gap <= usize::from(a.gap)
                && words[i].len() + shortest + 1 < LIMIT
                && (0..=u8::MAX).any(|c| a.class.contains(c) && b.class.contains(c))
        })
    });
    if !tie {
        // The mask path is also valid when no two roles can tie,
        // even if the native engine chose its queue implementation.
        return true;
    }

    // A prefix projection of the product can only collapse states.
    // Stop at the first overflow without allocating a full row per
    // state for banks that exceed the limit in just a few roles.
    for n in [4, 16] {
        if n < roles.len() && !merge(&words[..n], &roles[..n]) {
            return false;
        }
    }
    merge(words, roles)
}

fn merge(words: &[&[u8]], roles: &[Role]) -> bool {
    let mut machines = Vec::with_capacity(roles.len());
    let mut alphabet = vec![Vec::new(); 256];
    for (word, role) in words.iter().zip(roles) {
        // pruneOverlong sums both edge distances, including the
        // delimiter and its edge to accept. Optional gap vertices
        // can take the shortest run and vice versa.
        let budget = (DEPTH - word.len() - 2) as u32;
        let max = u32::from(role.max).min(budget);
        let min = u32::from(role.min);
        let gap = u32::from(role.gap).min(budget - min);
        machines.push(Suffix {
            min,
            max,
            last: 1 << (word.len() - 1),
            initial: interval(min, max + gap),
        });
        let mut mask = [0u8; 256];
        for (i, &b) in word.iter().enumerate() {
            mask[usize::from(b)] |= 1 << i;
        }
        for (b, column) in (0..=u8::MAX).zip(&mut alphabet) {
            column.push(Column {
                literal: mask[usize::from(b)],
                class: role.class.contains(b),
                delimiter: b == role.delimiter,
                newline: b == b'\n',
            });
        }
    }
    let columns = alphabet.into_iter().collect::<HashSet<_>>();
    let mut dest = vec![0u128; machines.len()];
    let initial = Rc::<[u128]>::from(dest.as_slice());
    let mut pending = VecDeque::from([Rc::clone(&initial)]);
    let mut seen = HashSet::from([initial]);
    while let Some(state) = pending.pop_front() {
        for column in &columns {
            for (i, machine) in machines.iter().enumerate() {
                dest[i] = machine.step(state[i], column[i]);
            }
            if !seen.contains(dest.as_slice()) {
                if seen.len() == MAX_STATES {
                    return false;
                }
                let next = Rc::<[u128]>::from(dest.as_slice());
                pending.push_back(Rc::clone(&next));
                seen.insert(next);
            }
        }
    }
    true
}
