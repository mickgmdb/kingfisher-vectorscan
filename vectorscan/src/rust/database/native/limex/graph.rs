// Copyright (c) 2015-2020 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! LimEx32 and LimEx64 from nfa/limex_internal.h. All offsets in
//! this file are relative to the start of the LimEx implementation.

use super::{history, u32_at, REPORT};
use std::fmt::Write;

#[derive(Clone, Copy)]
enum Tail {
    Linear,
    Branch(usize),
    Word,
    Line,
}

struct Graph {
    reach: [u64; 256],
    states: usize,
    cyclic: usize,
    loops: u64,
    tail: Tail,
}

fn bit(q: usize) -> u64 {
    1u64 << q
}

pub(super) fn decode(
    n: &[u8],
    width: usize,
    once: bool,
    eod: bool,
    dedupe: bool,
    second: usize,
) -> Option<(String, bool)> {
    let m = n.get(64..)?;
    let read = |at| Some(u32_at(m, at)? as usize);
    let mask = |at| -> Option<u64> {
        if width == 4 {
            Some(u64::from(u32_at(m, at)?))
        } else {
            Some(u64::from_le_bytes(m.get(at..)?.get(..8)?.try_into().ok()?))
        }
    };
    let first = if width == 4 { 332 } else { 336 };
    let field = |i: usize| mask(first + i * width);
    let states = u32_at(n, 20)? as usize;
    if !(6..=width * 8).contains(&states)
        || u32_at(n, 0)? != u32::from(eod)
        || n[9..20] != [0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        || u32_at(n, 24)? != if width == 4 { 24 } else { 32 }
        || u32_at(n, 40)? != 0
    {
        return None;
    }
    let all = u64::MAX >> (64 - states);
    let last = states - 1;
    let accept = field(2)?;
    let at_end = field(3)?;
    let init = field(1)?;
    let flags = read(328)?;
    let reaches = read(256)?;
    let start = if width == 4 { 640 } else { 704 };
    let accel = field(4)?;
    let ac = read(260)?;
    let aux = read(268)?;
    let table = start + width * reaches.min(256);
    if field(0)? != 1
        || init > 1
        || field(11)? != 0
        || !matches!(flags, 4 | 5 | 7)
        || !(1..=256).contains(&reaches)
        || read(316)? != 0
        || read(320)? != table
        || accel & !all != 0
        || accel & !field(7)? != 0
        || accel.count_ones() > 8
        || ac
            != if accel == 0 {
                0
            } else {
                1 << accel.count_ones()
            }
        || aux > ac
        || read(264)? != table
        || read(272)? != (table + ac).next_multiple_of(32)
        || m.get(table..table + ac)?
            .iter()
            .any(|&v| usize::from(v) >= aux)
        || read(300)? != 1
    {
        return None;
    }
    let mut reach = [0u64; 256];
    let mut union = 0;
    let mut used = [false; 256];
    for (entry, &id) in reach.iter_mut().zip(m.get(..256)?) {
        let i = usize::from(id);
        if i >= reaches {
            return None;
        }
        used[i] = true;
        *entry = mask(start + width * i)?;
        if *entry & 1 == 0 {
            return None;
        }
        union |= *entry;
    }
    let full = u64::MAX >> (64 - 8 * width);
    let compress = field(8)?;
    let packed = if flags & 1 == 0 {
        states
    } else {
        reach
            .iter()
            .map(|&row| (row & compress).count_ones() as usize)
            .max()?
    };
    if union != all
        || used[..reaches].contains(&false)
        || compress != if flags == 7 { full & !accept } else { full }
        || read(324)? != packed.div_ceil(8)
    {
        return None;
    }

    // The NFA has only adjacent forward transitions and self loops.
    // The sole exception leading into a second chain is checked below.
    let shifts = first + 20 * width;
    let a = usize::from(*m.get(shifts + 4)?);
    if read(shifts)? != 2 || a > 1 || usize::from(*m.get(shifts + 5)?) != 1 - a {
        return None;
    }
    let loops = field(12 + a)?;
    let forward = field(13 - a)?;
    let pos = read(304)?;
    let repeat = read(pos)?;
    let data = m.get(repeat..)?;
    let cyclic = u32_at(data, 0)? as usize;
    if !(3..=states - 3).contains(&cyclic) {
        return None;
    }
    let top = cyclic - 1;
    let tug = cyclic + 1;
    let tail = match (eod, accept.count_ones()) {
        (false, 1) if accept == bit(last) && at_end == 0 => Tail::Linear,
        (false, 2) if dedupe && accept & bit(last) != 0 && at_end == 0 => {
            let split = accept.trailing_zeros() as usize + 1;
            if split < tug + 2 || split >= last {
                return None;
            }
            Tail::Branch(split)
        }
        (true, 0) if states == cyclic + 4 && at_end == bit(last) | bit(last - 1) => Tail::Line,
        (true, 2)
            if states == cyclic + 6
                && accept == bit(last) | bit(last - 2)
                && at_end == bit(last - 1) =>
        {
            Tail::Word
        }
        _ => return None,
    };
    let branch = if let Tail::Branch(split) = tail {
        bit(split)
    } else {
        0
    };
    let tugs = bit(tug) | branch;
    let allowed = init
        | bit(cyclic)
        | if init == 0 { bit(1) } else { 0 }
        | if matches!(tail, Tail::Linear) {
            bit(last)
        } else {
            0
        };
    if loops & !allowed != 0
        || loops & 1 != init
        || loops & bit(cyclic) == 0
        || (flags == 7 && loops & accept != 0)
        || forward != all & !(bit(last) | accept | tugs)
        || field(10)? != bit(cyclic) | tugs
        || reach.iter().any(|&v| (v >> top ^ v >> cyclic) & 1 != 0)
    {
        return None;
    }
    let tug_at = history::check(data, width, &reach, top, loops & bit(1) != 0)?;
    if mask(repeat + tug_at)? != tugs
        || u32_at(n, 28)? != u32_at(m, 324)?.checked_add(u32_at(data, 16)?)?
    {
        return None;
    }

    // Check all table boundaries by recomputing the layout from
    // bounded counts. The native offset for an absent squash is the
    // address one mask before the table (the index is UINT32_MAX).
    let accepts = read(272)? + 96 * aux;
    let ends = accepts + 12 * accept.count_ones() as usize;
    let squash = (ends + 12 * at_end.count_ones() as usize).next_multiple_of(64);
    let count = usize::from(once) * (1 + usize::from(eod));
    let exceptions = (squash + width * count).next_multiple_of(64);
    let exceptional = bit(top) | tugs | accept | if branch != 0 { bit(cyclic) } else { 0 };
    let size = if width == 4 { 20 } else { 32 };
    let list = exceptions + size * exceptional.count_ones() as usize;
    let list_end = list + if accept == 0 { 0 } else { 8 };
    let adjusted = matches!(tail, Tail::Word);
    let pc = if adjusted { second } else { REPORT };
    if u32_at(m, 276)? != accept.count_ones()
        || read(280)? != accepts
        || u32_at(m, 284)? != at_end.count_ones()
        || read(288)? != ends
        || u32_at(m, 292)? != exceptional.count_ones()
        || read(296)? != exceptions
        || field(9)? != exceptional
        || read(308)? != squash
        || read(312)? != count
        || pos != list_end
        || repeat != (pos + 4).next_multiple_of(64)
        || (accept != 0 && (read(list)? != pc || u32_at(m, list + 4)? != u32::MAX))
    {
        return None;
    }
    let drop_mask = match tail {
        Tail::Word => all & !(accept | bit(tug + 1)),
        Tail::Line => all,
        _ => 0,
    };
    if once
        && (mask(squash)? != drop_mask
            || (eod && mask(squash + width)? != if adjusted { all } else { all ^ bit(last) }))
    {
        return None;
    }
    for i in (accepts..ends)
        .step_by(12)
        .chain((ends..ends + 12 * at_end.count_ones() as usize).step_by(12))
    {
        let eod_record = i >= ends;
        let report = if eod_record {
            if i == ends {
                REPORT
            } else {
                second
            }
        } else {
            pc
        };
        let drop = if !once {
            squash - width
        } else if eod_record && (adjusted || i != ends) {
            squash + width
        } else {
            squash
        };
        if *m.get(i)? != 1 || read(i + 4)? != report || read(i + 8)? != drop {
            return None;
        }
    }

    // Exceptions are emitted in increasing state order. POS records
    // a top. TUG activates its successors only at the specified age.
    // A stale TUG may clear only this repeat's cyclic state.
    let mut next = exceptions;
    for q in 0..states {
        let node = bit(q);
        if exceptional & node == 0 {
            continue;
        }
        let (keep, dst, reports, rep, how, trigger) = if q == top {
            (all, 0, u32::MAX, repeat as u32, 0, 1)
        } else if q == cyclic {
            (all, branch, u32::MAX, u32::MAX, 0, 0)
        } else if tugs & node != 0 {
            let dst = bit(q + 1) | if adjusted { bit(q + 3) } else { 0 };
            (all ^ bit(cyclic), dst, u32::MAX, repeat as u32, 2, 2)
        } else {
            (
                if once { drop_mask } else { all },
                0,
                list as u32,
                u32::MAX,
                if once { 3 } else { 0 },
                0,
            )
        };
        let meta = next + 2 * width;
        if mask(next)? != keep
            || mask(next + width)? != dst
            || u32_at(m, meta)? != reports
            || u32_at(m, meta + 4)? != rep
            || m.get(meta + 8..meta + 10)? != [how, trigger]
        {
            return None;
        }
        next += size;
    }
    let graph = Graph {
        reach,
        states,
        cyclic,
        loops,
        tail,
    };
    graph.expression(
        u32_at(data, 28)? as usize,
        u32_at(n, 36)? as usize,
        u32_at(n, 32)? as usize,
    )
}

impl Graph {
    fn class(&self, out: &mut String, mask: u64) -> Option<()> {
        super::class(out, |b| self.reach[b] & mask != 0)
    }

    fn expression(&self, count: usize, min: usize, max: usize) -> Option<(String, bool)> {
        let mut paired = false;
        let mut out = String::new();
        if self.loops & 1 == 0 {
            out.push('^');
        }
        let chain = |out: &mut String, start: usize, end: usize| -> Option<()> {
            for q in start..end {
                self.class(out, bit(q))?;
                if self.loops & bit(q) != 0 {
                    out.push('+');
                }
            }
            Some(())
        };
        let top = self.cyclic - 1;
        let tug = self.cyclic + 1;
        chain(&mut out, 1, top)?;
        // The top byte and count-1 cyclic bytes share a reach class.
        // The TUG consumes the byte at distance count from that top.
        self.class(&mut out, bit(top))?;
        write!(out, "{{{count}}}").ok()?;
        let (short, long) = match self.tail {
            Tail::Linear => {
                chain(&mut out, tug, self.states)?;
                (self.states - tug, self.states - tug)
            }
            Tail::Branch(split) => {
                out.push_str("(?:");
                chain(&mut out, tug, split)?;
                out.push('|');
                chain(&mut out, split, self.states)?;
                out.push(')');
                let a = split - tug;
                let b = self.states - split;
                (a.min(b), a.max(b))
            }
            Tail::Line => {
                if self
                    .reach
                    .iter()
                    .enumerate()
                    .any(|(b, &v)| (v & bit(tug + 2) != 0) != (b == 10))
                {
                    return None;
                }
                // At EOD native LimEx reports the current end before
                // the one preceding a final LF. If both can coincide,
                // require the same scheduler after compilation and on
                // portable reload. Adjacent matches need every
                // adjacent pair of classes to intersect.
                let fixed_start = self.loops & (1 | bit(1)) == 0;
                paired = !fixed_start
                    && self.reach[10] & bit(tug + 1) != 0
                    && (1..=tug).all(|q| {
                        let pair = bit(q) | bit(q + 1);
                        self.reach.iter().any(|v| v & pair == pair)
                    });
                chain(&mut out, tug, tug + 2)?;
                out.push('$');
                (2, 3)
            }
            Tail::Word => {
                for (b, &v) in self.reach.iter().enumerate() {
                    let word = (b as u8).is_ascii_alphanumeric() || b == 95;
                    let after = v >> (tug + 1);
                    if (after & 2 != 0) != word
                        || (after & 8 != 0) == word
                        || after & if word { 1 } else { 4 } != 0
                    {
                        return None;
                    }
                }
                self.class(&mut out, bit(tug))?;
                self.class(&mut out, bit(tug + 1) | bit(tug + 3))?;
                out.push_str(r"\b");
                (2, 3)
            }
        };
        let base = top - 1 + count;
        let unbounded = self.loops & !(1 | bit(self.cyclic)) != 0;
        (min == base + short
            && max == if unbounded { 0 } else { base + long }
            && out.len() <= 16 * 1024)
            .then_some((out, paired))
    }
}
