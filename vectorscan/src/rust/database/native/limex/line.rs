// Copyright (c) 2015-2020 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Floating A{p} B{r} B B $ with a single untagged report. LimEx32
//! compresses both runs into repeat histories. LimEx128 can unroll
//! the same expression into a single lane-crossing shift chain.

use super::{class, history, u32_at, unrolled, REPORT};
use crate::rust::repeat::Model;

pub(super) fn mask(m: &[u8], at: usize, width: usize) -> Option<u128> {
    match width {
        4 => Some(u128::from(u32_at(m, at)?)),
        16 => Some(u128::from_le_bytes(
            m.get(at..)?.get(..16)?.try_into().ok()?,
        )),
        _ => None,
    }
}

pub(super) fn decode(n: &[u8], width: usize, once: bool, second: usize) -> Option<String> {
    let m = n.get(64..)?;
    let read = |at| Some(u32_at(m, at)? as usize);
    let dual = width == 4;
    let states = u32_at(n, 20)? as usize;
    let (first, rows) = match width {
        4 if states == 10 => (332, 640),
        16 if (70..=128).contains(&states) => (336, 896),
        _ => return None,
    };
    let field = |i| mask(m, first + i * width, width);
    let reaches = read(256)?;
    if !(1..=8).contains(&reaches) {
        return None;
    }
    let all = u128::MAX >> (128 - states);
    let lf = 1u128 << (states - 1);
    let bridge = 1u128 << 63;
    let accel = field(4)?;
    let indices = match accel {
        0 => &[][..],
        1 => &[0, 1][..],
        0x41 if dual => &[0, 1, 2, 3][..],
        _ => return None,
    };
    let table = rows + reaches * width;
    let aux = (table + indices.len()).next_multiple_of(32);
    let ends = aux + 96 * indices.len();
    let squash = (ends + 24).next_multiple_of(64);
    let count = 2 * usize::from(once);
    let exceptions = (squash + count * width).next_multiple_of(64);
    let list = exceptions + if dual { 4 * 20 } else { 48 };
    let shifts = first + 20 * width;
    if u32_at(n, 0)? != 1
        || n[9..20] != [0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        || u32_at(n, 24)? != if dual { 40 } else { 16 }
        || u32_at(n, 40)? != 0
        || read(260)? != indices.len()
        || read(264)? != table
        || read(268)? != indices.len()
        || read(272)? != aux
        || m.get(table..table + indices.len())? != indices
        || read(276)? != 0
        || read(280)? != ends
        || read(284)? != 2
        || read(288)? != ends
        || read(292)? != if dual { 4 } else { 1 }
        || read(296)? != exceptions
        || read(300)? != if dual { 2 } else { 0 }
        || read(304)? != list
        || read(308)? != squash
        || read(312)? != count
        || read(316)? != 0
        || read(320)? != table
        || read(324)? != states.div_ceil(8)
        || read(shifts)? != 2
        || m.get(shifts + 4..shifts + 6)? != [0, 1]
        || field(0)? != 1
        || field(1)? != 1
        || field(2)? != 0
        || field(3)? != lf | (lf >> 1)
        || field(8)?
            != if dual {
                u128::from(u32::MAX)
            } else {
                u128::MAX
            }
        || field(11)? != 0
    {
        return None;
    }
    // The two EOD states share one exhaustion key. Their order must
    // be current end, then preceding end, with exactly the respective
    // squash masks. Without exhaustion no mask is dereferenced.
    for (i, program) in [REPORT, second].into_iter().enumerate() {
        let at = ends + 12 * i;
        let target = if once {
            squash + i * width
        } else {
            squash - width
        };
        if *m.get(at)? != 1
            || read(at + 4)? != program
            || read(at + 8)? != target
            || (once && mask(m, target, width)? != if i == 0 { all } else { all ^ lf })
        {
            return None;
        }
    }

    let mut reach = [0u128; 256];
    let mut used = 0u16;
    for (b, row) in reach.iter_mut().enumerate() {
        let idx = usize::from(m[b]);
        if idx >= reaches {
            return None;
        }
        used |= 1 << idx;
        *row = mask(m, rows + idx * width, width)?;
        if *row & 1 == 0 || *row & !all != 0 || (*row & lf != 0) != (b == 10) {
            return None;
        }
    }
    if used != (1 << reaches) - 1 {
        return None;
    }

    let (split, prefix, repeat) = if dual {
        // Positions 1..4 consume A and 5..8 consume B. Positions 3
        // and 6 loop. Only the two TUG exceptions may advance across
        // 4->5 and 7->8. Neither may clear the other history.
        if read(328)? != 4
            || field(9)? != 0xb4
            || field(10)? != 0xd8
            || field(12)? != 0x49
            || field(13)? != 0x16f
        {
            return None;
        }
        let (p, r) = histories(n, m, exceptions, list, &reach)?;
        (4, p, r)
    } else {
        // The only exception is the bridge from bit 63 to bit 64.
        match read(328)? {
            4 => {}
            12 if unrolled::extraction_tables(m.get(rows - 192..rows)?, std::iter::once(63)) => {}
            _ => return None,
        }
        if field(9)? != bridge
            || field(10)? != 0
            || field(12)? != 1
            || field(13)? != all ^ lf ^ bridge
            || mask(m, exceptions, width)? != all
            || mask(m, exceptions + width, width)? != bridge << 1
            || u32_at(m, exceptions + 32)? != u32::MAX
            || u32_at(m, exceptions + 36)? != u32::MAX
            || m.get(exceptions + 40..exceptions + 42)? != [0, 0]
            || u32_at(n, 28)? as usize != states.div_ceil(8)
            || m.len() != list.next_multiple_of(64)
        {
            return None;
        }
        // Find the last position whose reach differs from the final
        // consuming class. Identical classes permit any valid split.
        let split = (1..states - 2)
            .rev()
            .find(|&q| {
                reach
                    .iter()
                    .any(|row| (row >> q ^ row >> (states - 2)) & 1 != 0)
            })
            .unwrap_or(1);
        (split, split, states.checked_sub(split + 4)?)
    };
    let lhs = (1u128 << (split + 1)) - 2;
    let rhs = all & !(1 | lhs | lf);
    // A one-byte prefix can be included as an acceleration friend of
    // the floating start. The recovered expression uses no native skip.
    let friends = field(7)?;
    if (friends != accel && (dual || prefix != 1 || accel != 1 || friends != 3))
        || !(1..=58).contains(&prefix)
        || !(65..=4096).contains(&repeat)
        || u32_at(n, 36)? as usize != prefix + repeat + 2
        || u32_at(n, 32)? as usize != prefix + repeat + 3
        || reach.iter().any(|&row| {
            [lhs, rhs]
                .into_iter()
                .any(|group| row & group != 0 && row & group != group)
        })
    {
        return None;
    }
    // Floating, untagged matches let an A run longer than the minimum
    // use its last p bytes. Retain the two final B positions explicitly
    // so the compiler can check final-LF order on each reload.
    let mut a = String::new();
    class(&mut a, |b| reach[b] & lhs != 0)?;
    let mut b = String::new();
    class(&mut b, |i| reach[i] & rhs != 0)?;
    let suffix = format!("{b}{{{repeat}}}{b}{b}$");
    (a.len() * prefix + suffix.len() <= crate::rust::database::MAX_LENGTH)
        .then(|| a.repeat(prefix) + &suffix)
}

fn histories(
    n: &[u8],
    m: &[u8],
    exceptions: usize,
    list: usize,
    reach: &[u128; 256],
) -> Option<(usize, usize)> {
    let ring = (list + 8).next_multiple_of(64);
    let first = ring + 128;
    if u32_at(m, list)? as usize != ring
        || u32_at(m, list + 4)? as usize != first
        || m.len() != first + 128
    {
        return None;
    }
    let exact = m.get(ring..first)?;
    if u32_at(exact, 24)? != Model::Ring as u32 {
        return None;
    }
    let tug = history::check(exact, 4, &reach.map(|v| v as u64), 5, false)?;
    if u32_at(exact, tug)? != 1 << 7 {
        return None;
    }
    let size = u32_at(exact, 16)?;
    let repeat = u32_at(exact, 28)?;
    let entry = m.get(first..)?;
    let min = u32_at(entry, 28)?;
    // FIRST stores one saturated age. For this bounded minimum it
    // occupies one byte immediately following the exact ring.
    let expected = [
        3,
        1,
        size,
        size + 1,
        1,
        80,
        Model::First as u32,
        min,
        65535,
        min,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        56,
        0,
        1 << 4,
    ];
    // The path from POS(A) through its cyclic state to TUG(A) takes two bytes.
    if !(2..=56).contains(&min)
        || u32_at(n, 28)? != 2 + size + 1
        || expected
            .iter()
            .enumerate()
            .any(|(i, &v)| u32_at(entry, i * 4) != Some(v))
    {
        return None;
    }
    // The repeat array lists the ring first, while exceptions follow
    // the ascending positions POS(A), TUG(A), POS(B), TUG(B).
    for (i, (history, cyclic)) in [(first, 3), (ring, 6)].into_iter().enumerate() {
        for step in 0..2 {
            let at = exceptions + (2 * i + step) * 20;
            let (keep, dst, trigger) = if step == 0 {
                (0x3ff, 0, [0, 1])
            } else {
                (0x3ff ^ (1 << cyclic), 1 << (cyclic + 2), [2, 2])
            };
            if u32_at(m, at)? != keep
                || u32_at(m, at + 4)? != dst
                || u32_at(m, at + 8)? != u32::MAX
                || u32_at(m, at + 12)? as usize != history
                || m.get(at + 16..at + 18)? != trigger
            {
                return None;
            }
        }
    }
    Some((min as usize + 2, repeat as usize))
}
