// Copyright (c) 2015-2020 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Anchored roles ending at EOD or just before a final LF. In block
//! mode CHECK_ONLY_EOD guards a report. Stream programs set one role
//! bit for each report program. For variable widths, require the
//! lastByteHistory iterator to cover every such bit. roseFlushLastByteHistory
//! in rose/match.h clears those bits on each nonempty write before
//! recording its last byte. Thus the current DFA state suffices at close.
//! A persistent role is safe only at a single checked offset.

use super::{
    end,
    suffix::{self, ReportPrograms},
    u32_at, ROSE_HEADER,
};

const CHECK_ONLY_EOD: u8 = 4;
const CHECK_BOUNDS: u8 = 5;
const SET_STATE: u8 = 41;
const CHECK_STATE: u8 = 44;
const SPARSE_ITER_BEGIN: u8 = 45;
const SPARSE_ITER_NEXT: u8 = 46;

// Instruction sizes exclude END or the next sparse-iterator instruction.
fn report_size(code: &[u8], pair: bool) -> usize {
    match (code[7] == 1, pair, code[6] == 1) {
        (true, _, _) => 56,
        (false, false, false) => 16,
        (false, false, true) => 32,
        (false, true, false) => 24,
        (false, true, true) => 48,
    }
}

fn report(code: &[u8], pc: usize, adjust: usize, next: u8) -> Option<u32> {
    if code[7] == 1 {
        return super::anchored::absolute_som(code, pc, adjust, next);
    }
    let p = code.get(pc..)?;
    let once = code[6] == 1;
    if u32_at(code, 44)? == 1 {
        let (id, delta) = end::before(p, once, next)?;
        return (delta == adjust).then_some(id);
    }
    if adjust != 0 || next != 0 {
        return None;
    }
    Some(super::direct(p, once)?.0)
}

pub(super) fn reports(code: &[u8], pc: usize) -> Option<ReportPrograms> {
    let pair = u32_at(code, 44)? == 1;
    let roles = u32_at(code, 64)?;
    let eod = u32_at(code, 184)? as usize;
    let key = u32_at(code, 52)? as usize;
    let min = u32_at(code, 112)?;
    let (id, second) = if roles == 0 {
        let mut id = if code[7] == 1 {
            None
        } else {
            Some(suffix::small_reports(code.get(..pc)?)?.id)
        };
        let size = report_size(code, pair);
        if pair && key != pc + 2 * (size + 16) - 4 {
            return None;
        }
        for adjust in 0..=usize::from(pair) {
            let start = pc + adjust * (size + 16);
            let p = code.get(start..)?;
            if *p.first()? != CHECK_ONLY_EOD || u32_at(p, 4)? as usize != 8 + size {
                return None;
            }
            let found = report(code, start + 8, adjust, 0)?;
            if id.replace(found).is_some_and(|old| old != found) {
                return None;
            }
        }
        (id?, if pair { pc + size + 16 } else { 0 })
    } else {
        if roles != 1 + u32::from(pair) {
            return None;
        }
        for i in 0..roles {
            let q = pc + 24 * i as usize;
            let p = code.get(q..)?;
            if *p.first()? != CHECK_ONLY_EOD
                || u32_at(p, 4)? != 16
                || *p.get(8)? != SET_STATE
                || u32_at(p, 12)? != i
                || *p.get(16)? != 0
            {
                return None;
            }
        }
        if eod < pc + 24 * roles as usize || !eod.is_multiple_of(8) {
            return None;
        }
        if pair {
            (paired(code, eod, min)?, pc + 24)
        } else {
            (single(code, eod, min)?, 0)
        }
    };
    if pair && (key < ROSE_HEADER || !key.is_multiple_of(4) || u32_at(code, key)? != id) {
        return None;
    }
    Some(ReportPrograms {
        id,
        pcs: [pc, second],
    })
}

fn bounds(p: &[u8], width: u32, fail: usize) -> Option<()> {
    (*p.first()? == CHECK_BOUNDS
        && p.get(8..16)? == u64::from(width).to_le_bytes()
        && p.get(16..24)? == u64::from(width).to_le_bytes()
        && u32_at(p, 24)? as usize == fail)
        .then_some(())
}

fn single(code: &[u8], eod: usize, width: u32) -> Option<u32> {
    let iter = u32_at(code, 196)? as usize;
    let p = code.get(eod..)?;
    if *p.first()? != CHECK_STATE || u32_at(p, 4)? != 0 {
        return None;
    }
    let offset = if iter == 0 { 48 } else { 16 };
    let id = report(code, eod + offset, 0, 0)?;
    let len = report_size(code, false);
    if u32_at(p, 8)? as usize != offset + len {
        return None;
    }
    if iter == 0 {
        if u32_at(code, 212)? != width {
            return None;
        }
        bounds(p.get(16..)?, width, 32 + len)?;
    } else if iter < eod + offset + len + 1
        || !iter.is_multiple_of(8)
        || code.get(iter..)?.get(..16)? != 1u128.to_le_bytes()
    {
        return None;
    }
    Some(id)
}

// The two-role sparse iterator covers bits 0 and 1. Its jump table
// uses offsets relative to the start of the entire EOD program.
fn paired(code: &[u8], eod: usize, width: u32) -> Option<u32> {
    let p = code.get(eod..)?;
    let iter = u32_at(p, 4)? as usize;
    let table = u32_at(p, 8)? as usize;
    // The two EOD roles may share their iterator with the last-byte
    // reset. In that layout neither report needs a CHECK_BOUNDS guard.
    let guard = match u32_at(code, 196)? as usize {
        0 if u32_at(code, 212)? == width + 1 => 32,
        reset if reset == iter => 0,
        _ => return None,
    };
    let branch = guard + report_size(code, true);
    let next = 16 + branch;
    let second = next + 24;
    let finish = second + branch;
    if u32_at(code, 52)? as usize != eod + finish + 4
        || *p.first()? != SPARSE_ITER_BEGIN
        || u32_at(p, 12)? as usize != finish
        || iter < ROSE_HEADER
        || !iter.is_multiple_of(8)
        || code.get(iter..table)? != 3u128.to_le_bytes()
        || table + 8 != eod
        || u32_at(code, table)? != 16
        || u32_at(code, table + 4)? as usize != second
        || *p.get(next)? != SPARSE_ITER_NEXT
        || u32_at(p, next + 4)? as usize != iter
        || u32_at(p, next + 8)? as usize != table
        || u32_at(p, next + 12)? != 0
        || u32_at(p, next + 16)? as usize != finish - next
    {
        return None;
    }
    if guard != 0 {
        bounds(p.get(16..)?, width, branch)?;
        bounds(p.get(second..)?, width + 1, branch)?;
    }
    let id = report(code, eod + 16 + guard, 0, SPARSE_ITER_NEXT)?;
    if report(code, eod + second + guard, 1, 0)? != id {
        return None;
    }
    Some(id)
}
