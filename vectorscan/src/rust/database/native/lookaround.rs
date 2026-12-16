// Copyright (c) 2015-2020 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Recover a fixed window from literal confirmations and Rose's
//! specialized lookaround instructions. All active checks must be in
//! history or in the current write, never after the end of the match.

use super::{
    direct, limex, report, u32_at, Ext, Flag, Fragment, Pattern, ScanMode, CHECK_BOUNDS,
    CHECK_EXHAUSTED, CHECK_LIT_EARLY, FINAL_REPORT, REPORT, ROSE_HEADER, SOM_FROM_REPORT,
    SQUASH_GROUPS,
};

type Class = [u64; 4];

fn filter(class: &mut Class, keep: impl Fn(u8) -> bool) {
    for b in 0..=255u8 {
        if !keep(b) {
            class[usize::from(b / 64)] &= !(1 << (b % 64));
        }
    }
}

// validate_mask.h compares every active byte independently. Padding
// lanes must be unconditional, even if more input follows this match.
fn mask(classes: &mut [Class], i: usize, and: u8, cmp: u8, neg: bool) -> Option<()> {
    if and == 0 {
        return (cmp == 0 && !neg).then_some(());
    }
    if cmp & !and != 0 {
        return None;
    }
    filter(classes.get_mut(i)?, |b| (b & and == cmp) != neg);
    Some(())
}

// Intersect with one 256-bit reach set in native byte order.
fn intersect(class: &mut Class, reach: &[u8]) {
    for (bits, mask) in class.iter_mut().zip(reach.as_chunks::<8>().0) {
        *bits &= u64::from_le_bytes(*mask);
    }
}

// Return the aligned instruction size, relative failure jump and the
// first free pool position after any shared character sets.
fn guard(
    p: &[u8],
    pool: &[u8],
    start: usize,
    classes: &mut [Class],
) -> Option<(usize, usize, usize)> {
    const SINGLE_LOOKAROUND: u8 = 7;
    const LOOKAROUND: u8 = 8;
    const MASK: u8 = 9;
    const MASK_32: u8 = 10;
    const BYTE: u8 = 11;
    const SHUFTI_16X8: u8 = 12;
    const SHUFTI_32X8: u8 = 13;
    const SHUFTI_16X16: u8 = 14;
    const SHUFTI_32X16: u8 = 15;
    let offset = -(classes.len() as i32);
    let (size, pos) = match *p.first()? {
        SINGLE_LOOKAROUND => {
            let at = u32_at(p, 4)? as usize;
            if at < start || i32::from(p[1] as i8) != offset {
                return None;
            }
            let reach = pool.get(at..)?.get(..32)?;
            intersect(classes.first_mut()?, reach);
            return Some((16, u32_at(p, 8)? as usize, at + 32));
        }
        LOOKAROUND => {
            let at = u32_at(p, 4)? as usize;
            let reach = u32_at(p, 8)? as usize;
            let count = u32_at(p, 12)? as usize;
            if at < start || !(2..=classes.len()).contains(&count) {
                return None;
            }
            // roseCheckLookaround visits increasing signed offsets,
            // reading one 32-byte reach set for each checked position.
            let offsets = pool.get(at..reach)?.get(..count)?;
            let sets = pool.get(reach..)?.get(..count * 32)?;
            if i32::from(offsets[0] as i8) != offset {
                return None;
            }
            let mut previous = offset - 1;
            for (&delta, set) in offsets.iter().zip(sets.as_chunks::<32>().0) {
                let delta = i32::from(delta as i8);
                if delta <= previous || delta >= 0 {
                    return None;
                }
                intersect(classes.get_mut((delta - offset) as usize)?, set);
                previous = delta;
            }
            return Some((24, u32_at(p, 16)? as usize, reach + sets.len()));
        }
        BYTE => {
            let p = p.get(..12)?;
            if p[3] > 1 {
                return None;
            }
            mask(classes, 0, p[1], p[2], p[3] != 0)?;
            (16, 4)
        }
        MASK => {
            let p = p.get(..40)?;
            for i in 0..8 {
                if !matches!(p[24 + i], 0 | 255) {
                    return None;
                }
                mask(classes, i, p[8 + i], p[16 + i], p[24 + i] != 0)?;
            }
            (40, 32)
        }
        MASK_32 => {
            let neg = u32_at(p, 68)?;
            for i in 0..32 {
                mask(classes, i, p[1 + i], p[33 + i], neg & (1 << i) != 0)?;
            }
            (80, 72)
        }
        op @ (SHUFTI_16X8 | SHUFTI_32X8 | SHUFTI_16X16 | SHUFTI_32X16) => {
            // The two 16-bucket layouts store the high nibble table
            // first, but reverse the order of the two selector arrays.
            let (lanes, lo, hi, low_select, high_select, neg_at) = match op {
                SHUFTI_16X8 => (16, 1, 17, 33, None, 52),
                SHUFTI_32X8 => (32, 17, 1, 33, None, 68),
                SHUFTI_16X16 => (16, 33, 1, 65, Some(81), 100),
                _ => (32, 33, 1, 97, Some(65), 132),
            };
            let neg = u32_at(p, neg_at)?;
            if lanes == 16 && neg >> 16 != 0 {
                return None;
            }
            for i in 0..lanes {
                let low = p[low_select + i];
                let high = high_select.map_or(0, |at| p[at + i]);
                let inverted = neg & (1 << i) != 0;
                if low == 0 && high == 0 && inverted {
                    continue;
                }
                filter(classes.get_mut(i)?, |b| {
                    let l = lo + usize::from(b & 15);
                    let h = hi + usize::from(b >> 4);
                    let mut hit = p[l] & p[h] & low;
                    if high != 0 {
                        hit |= p[l + 16] & p[h + 16] & high;
                    }
                    (hit != 0) != inverted
                });
            }
            (neg_at + 12, neg_at + 4)
        }
        _ => return None,
    };
    (u32_at(p, pos)? == offset as u32).then_some((size, u32_at(p, pos + 4)? as usize, start))
}

// The literal compiler can enumerate the byte immediately before a
// common suffix. A LitInfo may check additional bytes before that key.
// Only union disjoint choices at a single position, so a correlated
// alternative such as ab|cd cannot turn into [ac][bd].
fn alternatives(table: &[u8], rows: &[Fragment<'_>], classes: &mut [Class]) -> Option<()> {
    let first = rows.first()?;
    let key = u32_at(table, 8)? as usize;
    if rows.len() < 2 || !(2..=classes.len()).contains(&key) {
        return None;
    }
    let pos = classes.len() - key;
    let mut seen = [false; 256];
    for row in rows {
        if row.entry != first.entry
            || row.no_repeat
            || row.mask != first.mask
            || row.value[..pos] != first.value[..pos]
            || row.value[pos + 1..] != first.value[pos + 1..]
        {
            return None;
        }
        let b = row.value[pos];
        if !matches!(row.mask[pos], 0xff | 0xdf)
            || (row.mask[pos] == 0xdf && !b.is_ascii_uppercase())
            || std::mem::replace(&mut seen[usize::from(b)], true)
        {
            return None;
        }
    }
    for (i, (&b, &and)) in first.value.iter().zip(first.mask).enumerate() {
        if i == pos {
            filter(&mut classes[i], |c| seen[usize::from(c & and)]);
        } else {
            if i > pos && and != 0xff && !(and == 0xdf && b.is_ascii_uppercase()) {
                return None;
            }
            mask(classes, i, and, b, false)?;
        }
    }
    Some(())
}

// A longer common suffix uses one Noodle key and a sequence of
// CHECK_MED_LIT programs. The first branch was decoded in full. Require
// the same guard, jumps and report in every remaining branch, allowing
// only a new string pointer and the final ordinary REPORT opcode change.
fn medium_choices(
    code: &[u8],
    f: &Fragment<'_>,
    first: &[u8],
    mut pool: usize,
    size: usize,
    squash: bool,
    class: &mut Class,
) -> Option<()> {
    const CLEAR_WORK_DONE: u8 = 55;
    let fold = f.nocase?;
    let once = code[6] != 0;
    let ordinary = !once && code[7] == 0;
    let (template, mut rest) = code.get(f.entry..)?.split_at_checked(size)?;
    let mut seen = [false; 256];
    seen[usize::from(first[0])] = true;
    for left in (1..u32_at(code, 388)?).rev() {
        if squash {
            if *rest.first()? != CLEAR_WORK_DONE {
                return None;
            }
            rest = rest.get(8..)?;
        }
        let (branch, next) = rest.split_at_checked(size)?;
        if branch[0] != template[0] {
            return None;
        }
        if ordinary && left == 1 {
            let op = size - 16;
            if branch[8..op] != template[8..op]
                || branch[op] != FINAL_REPORT
                || branch[op + 1..] != template[op + 1..]
            {
                return None;
            }
        } else if branch[8..] != template[8..] {
            return None;
        }
        let at = u32_at(branch, 4)? as usize;
        if at < pool {
            return None;
        }
        let full = f.confirmation(code, at, first.len(), fold)?;
        if full[1..] != first[1..] || std::mem::replace(&mut seen[usize::from(full[0])], true) {
            return None;
        }
        pool = at + full.len();
        rest = next;
    }
    if *rest.first()? != 0 {
        return None;
    }
    filter(class, |b| {
        seen[usize::from(if fold { b.to_ascii_uppercase() } else { b })]
    });
    Some(())
}

// CHECK_BOUNDS can precede the guard or apply to the report itself.
// Either failure must reach the instruction immediately after the report.
fn bounds(p: &[u8], width: usize, jump: usize) -> Option<Ext> {
    let min_offset = u64::from_le_bytes(p.get(8..16)?.try_into().ok()?);
    let max = u64::from_le_bytes(p.get(16..24)?.try_into().ok()?);
    if max < min_offset.max(width as u64) || u32_at(p, 24)? as usize != jump {
        return None;
    }
    Some(Ext {
        min_offset,
        max_offset: (max != u64::MAX).then_some(max),
        ..Ext::default()
    })
}

pub(super) fn pattern(
    code: &[u8],
    rows: &[Fragment<'_>],
    table: &[u8],
    mode: ScanMode,
) -> Option<(Pattern, Option<Ext>)> {
    let f = rows.first()?;
    // A lower bound on the end can exceed the actual match width.
    // History and the guard still describe the original fixed window.
    let minimum = u32_at(code, 116)?;
    let width = (u32_at(code, 16)? as usize).checked_add(1)?;
    if !(2..=128).contains(&width)
        || f.entry < ROSE_HEADER
        || !f.entry.is_multiple_of(8)
        || (minimum as usize) < width
        || ![200, 204, 232]
            .iter()
            .all(|&at| u32_at(code, at) == Some(minimum))
        || u32_at(code, 208)? != u32::MAX
        || code[212..220] != [0; 8]
        || u32_at(code, 280)? != 0
        || f.value.len() < 2
    {
        return None;
    }
    let program = code.get(f.entry..)?;
    let medium = matches!(*program.first()?, 53 | 54);
    let early = program.get(if medium { 16 } else { 0 }..)?;
    if *early.first()? != CHECK_LIT_EARLY || u32_at(early, 4)? != minimum {
        return None;
    }
    // A block program may also materialize a direct report for
    // small writes. Its ID and exhaustion key must agree with Rose.
    let mut start = ROSE_HEADER;
    let small = mode == ScanMode::BLOCK && code[7] == 0;
    let index = u32_at(code, 132)? as usize;
    let block = if small && index != 0 {
        let pc = u32_at(code.get(..f.entry)?, index)? as usize;
        if u32_at(code, 136)? != 1
            || !index.is_multiple_of(4)
            || pc < ROSE_HEADER
            || !pc.is_multiple_of(8)
        {
            return None;
        }
        start = index.checked_add(4)?;
        Some(code.get(pc..index)?)
    } else {
        if code[132..140] != [0; 8] {
            return None;
        }
        None
    };
    let mut classes = vec![[u64::MAX; 4]; width];
    let suffix = width.checked_sub(f.value.len())?;
    if let Some(nocase) = f.nocase {
        let key = f.value.len().checked_sub(usize::from(table[25]))?;
        for (i, (&b, &and)) in f.value.iter().zip(f.mask).enumerate() {
            if (key..key + 2).contains(&i) {
                let fold = nocase && b.is_ascii_alphabetic();
                if and != if fold { 0xdf } else { 0xff } {
                    return None;
                }
            }
            mask(&mut classes, suffix + i, and, b, false)?;
        }
    } else {
        if medium {
            return None;
        }
        alternatives(table, rows, &mut classes[suffix..])?;
    }
    let shift = (u32_at(code, 224)? as usize).checked_sub(minimum as usize - width)?;
    let mut choices = None;
    if medium {
        let at = u32_at(program, 4)? as usize;
        let len = u32_at(program, 8)? as usize;
        let fold = program[0] == 54;
        if at < start || len <= 8 || f.value.len() != 8 || width.checked_sub(len)? != shift {
            return None;
        }
        let full = f.confirmation(code, at, len, fold)?;
        f.check_mask(fold)?;
        if u32_at(code, 388)? > 1 {
            choices = Some(full);
        }
        // The leading byte can vary across confirmations. Restrict it
        // after validating the complete program and its failure targets.
        let skip = usize::from(choices.is_some());
        for (class, &b) in classes[shift..].iter_mut().zip(full).skip(skip) {
            filter(class, |c| c == b || (fold && c.eq_ignore_ascii_case(&b)));
        }
        start = at + len;
    } else if suffix != shift || u32_at(code, 388)? as usize != rows.len() {
        return None;
    }
    let first = early.get(16..)?;
    let before = *first.first()? == CHECK_BOUNDS;
    let checks = first.get(if before { 32 } else { 0 }..)?;
    let (size, jump, after) = guard(checks, code.get(..f.entry)?, start, &mut classes)?;
    let next = checks.get(size..)?;
    let at_report = *next.first()? == CHECK_BOUNDS;
    let tail = next.get(if at_report { 32 } else { 0 }..)?;
    let ordinary = if choices.is_some() {
        REPORT
    } else {
        FINAL_REPORT
    };
    if *tail.first()? != ordinary && !matches!(tail[0], CHECK_EXHAUSTED | SOM_FROM_REPORT) {
        return None;
    }
    let r = report(tail, width as u32)?;
    let once = r.exhaustion.is_some();
    if code[6] != u8::from(once)
        || code[7] != u8::from(r.flags.contains(Flag::SOM_LEFTMOST))
        || r.exhaustion != once.then_some(0)
        || u32_at(code, 20)? != u32::from(once)
        || jump != size + r.bytes + if at_report { 32 } else { 0 }
    {
        return None;
    }
    let limit = u32_at(code, 220)?;
    let ext = if before {
        let e = bounds(first, width, 32 + jump)?;
        if at_report
            || limit == u32::MAX
            || e.min_offset != u64::from(minimum)
            || e.max_offset != Some(u64::from(limit))
            || u32_at(code, 228)? != limit.min(32)
        {
            return None;
        }
        Some(e)
    } else {
        if minimum as usize != width || limit != u32::MAX {
            return None;
        }
        if at_report {
            Some(bounds(next, width, 32 + r.bytes)?)
        } else {
            None
        }
    };
    if let Some(mut block) = block {
        // The small-write report repeats a report-level bounds check.
        if at_report {
            if block.get(..32)? != next.get(..32)? {
                return None;
            }
            block = block.get(32..)?;
        }
        if direct(block, once)?.0 != r.id {
            return None;
        }
    } else if small && ext.is_none_or(|e| e.min_offset < 70) {
        // grey.cpp limits the small-write matcher to 70 bytes.
        return None;
    }
    // An early report-level failure must leave later matches eligible.
    // CHECK_LIT_EARLY skips group exhaustion for the other layout.
    let squash = once && ext.is_none_or(|e| e.min_offset <= u64::from(minimum));
    let mut end = 16 + jump + if before { 32 } else { 0 };
    if squash {
        let groups = early.get(end..)?;
        if *groups.first()? != SQUASH_GROUPS || groups.get(8..16)? != (u64::MAX - 1).to_le_bytes() {
            return None;
        }
        end += 16;
    }
    if u32_at(early, 8)? as usize != end || (medium && u32_at(program, 12)? as usize != end + 16) {
        return None;
    }
    if let Some(first) = choices {
        medium_choices(code, f, first, after, end + 16, squash, &mut classes[shift])?;
    } else if *early.get(end)? != 0 {
        return None;
    }
    let expr = limex::class_sequence(&classes)?;
    Some((Pattern::new(expr.into_bytes(), r.flags, Some(r.id)), ext))
}
