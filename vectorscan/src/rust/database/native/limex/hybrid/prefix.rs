// Copyright (c) 2015-2021 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Two prefix queues. The first must accept A{p} B{q}. The second
//! must accept exactly that chain followed by a newline. They report
//! their queue index internally, never the external expression ID.

use super::super::{history, line::mask, u32_at, unrolled};
use crate::rust::repeat::Model;

#[derive(PartialEq)]
pub(super) struct Chain {
    pub(super) prefix: usize,
    pub(super) repeat: usize,
    pub(super) classes: [u8; 256],
}

pub(super) fn read(n: &[u8], block: bool, slot: usize) -> Option<Chain> {
    let m = n.get(64..)?;
    let (d, first, rows, table, accel, accept, exceptions) = if block {
        (16, 336, 896, 960, 992, 1184, 1216)
    } else {
        (4, 332, 640, 656, 672, 864, 896)
    };
    let states = u32_at(n, 20)? as usize;
    if !(if block { 68..=111 } else { 4..=31 }).contains(&states) {
        return None;
    }
    let last = 1u128 << (states - 1);
    let all = (last << 1) - 1;
    let read = |at| Some(u32_at(m, at)? as usize);
    let field = |i| mask(m, first + i * d, d);
    let shifts = first + 20 * d;
    let count = if block { 1 } else { 1 + slot };
    let list = exceptions + if block { 48 } else { 20 * count };
    let bytes = states.div_ceil(8);
    let width = u32_at(n, 36)? as usize;
    if u32_at(n, 0)? != 0
        || u32_at(n, 4)? as usize != n.len()
        || n[8] != if block { 2 } else { 0 }
        || n[9..16] != [0; 7]
        || u32_at(n, 16)? as usize != slot
        || u32_at(n, 24)? != if block { 16 } else { 24 }
        || u32_at(n, 32)? as usize != width
        || u32_at(n, 40)? != 0
        || read(256)? != 4
        || read(260)? != 2
        || read(264)? != table
        || read(268)? != 2
        || read(272)? != accel
        || m.get(table..table + 2)? != [0, 1]
        || read(276)? != 1
        || read(280)? != accept
        || read(284)? != 0
        || read(288)? != accept + 12
        || read(292)? != count
        || read(296)? != exceptions
        || read(300)? != usize::from(!block)
        || read(304)? != list
        || read(308)? != exceptions
        || read(312)? != 0
        || read(316)? != 0
        || read(320)? != table
        || read(324)? != bytes
        || field(0)? != 1
        || field(1)? != 1
        || field(2)? != last
        || field(3)? != 0
        || field(4)? != 1
        || field(7)? != 1
        || field(8)?
            != if block {
                u128::MAX
            } else {
                u128::from(u32::MAX)
            }
        || field(11)? != 0
        || read(shifts)? != 2
        || m.get(shifts + 4..shifts + 6)? != [0, 1]
        || *m.get(accept)? != 1
        || read(accept + 4)? != slot
        || read(accept + 8)? != exceptions - d
    {
        return None;
    }

    let mut reach = [0u128; 256];
    let mut used = 0u8;
    for (b, r) in reach.iter_mut().enumerate() {
        let i = usize::from(m[b]);
        if i >= 4 {
            return None;
        }
        used |= 1 << i;
        *r = mask(m, rows + i * d, d)?;
    }
    // LF is in B and outside A. Its first set consuming position
    // determines the split, independently in each queue.
    let prefix = ((reach[10] & !1).trailing_zeros() as usize).checked_sub(1)?;
    let repeat = width.checked_sub(prefix + slot)?;
    if used != 15
        || !(1..=26).contains(&prefix)
        || repeat < 67
        || width > 109 + slot
        || states
            != if block {
                width + 1
            } else {
                prefix + 3 + 2 * slot
            }
    {
        return None;
    }
    let a = (1u128 << (prefix + 1)) - 2;
    let lf = if slot == 1 { last } else { 0 };
    let b = all & !(1 | a | lf);
    let mut classes = [0u8; 256];
    for (i, row) in reach.iter().copied().enumerate() {
        let left = row & a != 0;
        let right = row & b != 0;
        let want = 1
            | (if left { a } else { 0 })
            | (if right { b } else { 0 })
            | (if i == 10 { lf } else { 0 });
        if row != want {
            return None;
        }
        classes[i] = u8::from(left) | (u8::from(right) << 1);
    }
    if !(0..4).all(|v| classes.contains(&v))
        || classes[10] != 2
        || classes.iter().filter(|&&v| v & 2 != 0).count() != 2
    {
        return None;
    }

    if block {
        // A fully unrolled chain with only the lane bridge at bit 63.
        let bridge = 1u128 << 63;
        match read(328)? {
            4 => {}
            12 if unrolled::extraction_tables(m.get(rows - 192..rows)?, std::iter::once(63)) => {}
            _ => return None,
        }
        if field(9)? != bridge
            || field(10)? != 0
            || field(12)? != 1
            || field(13)? != all ^ last ^ bridge
            || mask(m, exceptions, d)? != all
            || mask(m, exceptions + d, d)? != bridge << 1
            || u32_at(m, exceptions + 32)? != u32::MAX
            || u32_at(m, exceptions + 36)? != u32::MAX
            || m.get(exceptions + 40..exceptions + 42)? != [0, 0]
            || u32_at(n, 28)? as usize != bytes
            || m.len() != list.next_multiple_of(64)
        {
            return None;
        }
    } else {
        // The ordinary queue accepts on the cyclic position itself.
        // The delayed queue exits its ring one byte earlier so the TUG
        // position and the terminal LF can be checked separately.
        let pos = 1u128 << (prefix + 1);
        let cyclic = pos << 1;
        let tug = if slot == 1 { cyclic << 1 } else { 0 };
        let ring = (list + 4).next_multiple_of(64);
        let desc = m.get(ring..)?;
        if read(328)? != 4
            || field(9)? != pos | tug
            || field(10)? != cyclic | tug
            || field(12)? != 1 | cyclic
            || field(13)? != (cyclic << slot) - 1
            || read(list)? != ring
            || u32_at(desc, 24)? != Model::Ring as u32
            || u32_at(desc, 28)? as usize != repeat - slot
        {
            return None;
        }
        let at = history::check(desc, d, &reach.map(|v| v as u64), prefix + 1, false)?;
        if mask(desc, at, d)? != tug
            || u32_at(n, 28)? as usize != bytes + u32_at(desc, 16)? as usize
        {
            return None;
        }
        for i in 0..count {
            let offset = exceptions + 20 * i;
            let (keep, add, kind) = if i == 0 {
                (all, 0, [0, 1])
            } else {
                (all ^ cyclic, last, [2, 2])
            };
            if mask(m, offset, d)? != keep
                || mask(m, offset + 4, d)? != add
                || u32_at(m, offset + 8)? != u32::MAX
                || read(offset + 12)? != ring
                || m.get(offset + 16..offset + 18)? != kind
            {
                return None;
            }
        }
    }
    Some(Chain {
        prefix,
        repeat,
        classes,
    })
}
