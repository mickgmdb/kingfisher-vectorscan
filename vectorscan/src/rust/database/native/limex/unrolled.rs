// Copyright (c) 2015-2020 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Unrolled floating class chains in LimEx128 through LimEx512.
//! A native shift advances one position within a 64-bit lane. The
//! exception for its final bit must transfer to the next lane.

use super::{u32_at, REPORT};

fn set(mask: &[u8], q: usize) -> bool {
    mask[q / 8] & (1 << (q % 8)) != 0
}

fn matches(mask: &[u8], expected: impl Fn(usize) -> bool) -> bool {
    (0..8 * mask.len()).all(|q| set(mask, q) == expected(q))
}

// AVX-512 VBMI archives can select the exceptional bits with a byte
// shuffle followed by a masked comparison. Verify that this gives the
// same ordered list as enumerating the exceptional states. Unrolled
// chains have at most eight lane ends, one fork and two accepts.
pub(super) fn extraction_tables(tables: &[u8], states: impl Iterator<Item = usize>) -> bool {
    let (shuffle, rest) = tables.split_at(64);
    let (bits, and) = rest.split_at(64);
    let mut count = 0;
    for q in states {
        let bit = 1 << (q % 8);
        if shuffle[count] != (q / 8) as u8 || bits[count] != bit || and[count] != bit {
            return false;
        }
        count += 1;
    }
    // Inactive bytes must never compare equal.
    bits[count..].iter().all(|&b| b == 0xff) && and[count..].iter().all(|&b| b == 0)
}

pub(super) fn decode(
    n: &[u8],
    width: usize,
    once: bool,
    word: bool,
    second: usize,
) -> Option<String> {
    let m = n.get(64..)?;
    let read = |at| Some(u32_at(m, at)? as usize);
    let slice = |at| m.get(at..)?.get(..width);
    // m384 has three 128-bit components and 16-byte alignment.
    let (first, reach, stride) = match width {
        16 => (336, 896, 48),
        32 => (352, 1216, 96),
        48 => (336, 1536, 112),
        64 => (384, 1920, 192),
        _ => return None,
    };
    let field = |i: usize| slice(first + i * width);
    let states = u32_at(n, 20)? as usize;
    let reaches = read(256)?;
    if !(65..=width * 8).contains(&states) || !(1..=256).contains(&reaches) || (once && !word) {
        return None;
    }
    let min = states - if word { 4 } else { 1 };
    let last = states - 1;
    let accepted = |q| q == last || (word && q == last - 2);
    let bridge = |q: usize| (q + 1).is_multiple_of(64) && !accepted(q);
    let fork = |q| word && q == last - 4;
    let exceptional = |q| q < states && (bridge(q) || accepted(q) || fork(q));
    let count = (0..states).filter(|&q| exceptional(q)).count();
    let shifts = first + 20 * width;
    let table = reach + reaches * width;
    let aux = (table + 2).next_multiple_of(32);
    let accepts = aux + 2 * 96;
    let ends = accepts + if word { 24 } else { 12 };
    let squash = (ends + 12 * usize::from(word)).next_multiple_of(64);
    let exceptions = (squash + 2 * width * usize::from(once)).next_multiple_of(64);
    let list = exceptions + stride * count;
    let report = if word { second } else { REPORT };
    match read(328)? {
        4 => {}
        12 if extraction_tables(
            m.get(reach - 192..reach)?,
            (0..states).filter(|&q| exceptional(q)),
        ) => {}
        _ => return None,
    }
    // One always-active start state and a two-entry acceleration
    // table. The only optional lookaround is a final ASCII boundary.
    if u32_at(n, 0)? != u32::from(word)
        || n[9..20] != [0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        || u32_at(n, 24)? as usize != width
        || u32_at(n, 28)? as usize != states.div_ceil(8)
        || u32_at(n, 32)? as usize != min + usize::from(word)
        || u32_at(n, 36)? as usize != min
        || u32_at(n, 40)? != 0
        || read(260)? != 2
        || read(264)? != table
        || read(268)? != 2
        || read(272)? != aux
        || m.get(table..table + 2)? != [0, 1]
        || read(276)? != 1 + usize::from(word)
        || read(280)? != accepts
        || read(284)? != usize::from(word)
        || read(288)? != ends
        || read(292)? != count
        || read(296)? != exceptions
        || read(300)? != 0
        || read(304)? != list + 8
        || read(308)? != squash
        || read(312)? != 2 * usize::from(once)
        || read(316)? != 0
        || read(320)? != table
        || read(324)? != states.div_ceil(8)
        || read(shifts)? != 2
        || m.get(shifts + 4..shifts + 6)? != [0, 1]
        || !matches(field(2)?, accepted)
        || !matches(field(3)?, |q| word && q == last - 1)
        || !matches(field(8)?, |_| true)
        || !matches(field(9)?, exceptional)
        || !matches(field(10)?, |_| false)
        || !matches(field(11)?, |_| false)
        || !matches(field(13)?, |q| q < states && !accepted(q) && !bridge(q))
        || read(list)? != report
        || u32_at(m, list + 4)? != u32::MAX
        || m.len() != (list + 8).next_multiple_of(64)
    {
        return None;
    }
    for i in [0, 1, 4, 7, 12] {
        if !matches(field(i)?, |q| q == 0) {
            return None;
        }
    }
    let keep = |q| q < states && !accepted(q) && q != last - 3;
    if once && (!matches(slice(squash)?, keep) || !matches(slice(squash + width)?, |q| q < states))
    {
        return None;
    }
    for at in (accepts..ends + 12 * usize::from(word)).step_by(12) {
        if *m.get(at)? != 1
            || read(at + 4)? != if at == ends { REPORT } else { report }
            || read(at + 8)?
                != if once {
                    squash + width * usize::from(at == ends)
                } else {
                    squash - width
                }
        {
            return None;
        }
    }
    for (i, q) in (0..states).filter(|&q| exceptional(q)).enumerate() {
        let at = exceptions + i * stride;
        let meta = at + 2 * width;
        let drop = once && accepted(q);
        if !matches(slice(at)?, |p| if drop { keep(p) } else { p < states })
            || !matches(slice(at + width)?, |p| {
                (bridge(q) && p == q + 1) || (fork(q) && p == q + 3)
            })
            || u32_at(m, meta)? != if accepted(q) { list as u32 } else { u32::MAX }
            || u32_at(m, meta + 4)? != u32::MAX
            || m.get(meta + 8..meta + 10)? != [if drop { 3 } else { 0 }, 0]
        {
            return None;
        }
    }

    // Transpose the reach masks for adjacent-class comparison and
    // combine equal neighbours into a single bounded repetition.
    let mut classes = vec![[0u64; 4]; min];
    let mut used = [false; 256];
    for (b, &index) in m[..256].iter().enumerate() {
        let index = usize::from(index);
        if index >= reaches {
            return None;
        }
        used[index] = true;
        let row = slice(reach + index * width)?;
        if !set(row, 0) || (states..width * 8).any(|q| set(row, q)) {
            return None;
        }
        if word {
            let yes = (b as u8).is_ascii_alphanumeric() || b == 95;
            if set(row, last - 2) != yes
                || set(row, last) == yes
                || set(row, if yes { last - 3 } else { last - 1 })
            {
                return None;
            }
        }
        for (i, class) in classes.iter_mut().enumerate() {
            if set(row, i + 1) || (word && i + 1 == min && set(row, last - 1)) {
                class[b / 64] |= 1 << (b % 64);
            }
        }
    }
    if used[..reaches].contains(&false) {
        return None;
    }
    let mut out = super::class_sequence(&classes)?;
    if word {
        out.push_str(r"\b");
    }
    Some(out)
}
