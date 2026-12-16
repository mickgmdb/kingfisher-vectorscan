// Copyright (c) 2016-2020 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Single-outfix Rose end programs. For paired assertions the same
//! external ID has two programs. Only the offset adjustment differs.
//! Restrict this decoder to one queue, one deduplication key and one
//! optional exhaustion key shared by the two programs.

use super::super::outfix::ending::{CURRENT, LINE, PREVIOUS};
use super::{u32_at, CHECK_EXHAUSTED, DEDUPE_AND_REPORT, ROSE_HEADER};

const ENGINES_EOD: u8 = 48;
const DEDUPE: u8 = 28;
const REPORT_EXHAUST: u8 = 34;

// Validate complete straight-line programs, including the fail jumps
// to END. The adjusted program reports immediately before the lookahead byte.
pub(super) fn program(p: &[u8], once: bool) -> Option<(u32, usize)> {
    before(p, once, 0)
}

// The next instruction is usually END. An EOD role may instead
// continue at SPARSE_ITER_NEXT after reporting or skipping a duplicate.
pub(super) fn before(p: &[u8], once: bool, next: u8) -> Option<(u32, usize)> {
    let (id, adjust) = if once {
        if *p.first()? != CHECK_EXHAUSTED
            || u32_at(p, 4)? != 0
            || u32_at(p, 8)? != 48
            || *p.get(16)? != DEDUPE
            || u32_at(p, 20)? != 0
            || u32_at(p, 28)? != 32
            || *p.get(32)? != REPORT_EXHAUST
            || u32_at(p, 40)? != u32_at(p, 24)?
            || u32_at(p, 44)? != 0
            || *p.get(48)? != next
        {
            return None;
        }
        (u32_at(p, 36)?, u32_at(p, 24)?)
    } else {
        if *p.first()? != DEDUPE_AND_REPORT
            || *p.get(1)? != 0
            || u32_at(p, 4)? != 0
            || u32_at(p, 16)? != 24
            || *p.get(24)? != next
        {
            return None;
        }
        (u32_at(p, 8)?, u32_at(p, 12)?)
    };
    match adjust {
        0 => Some((id, 0)),
        u32::MAX => Some((id, 1)),
        _ => None,
    }
}

pub(super) struct Programs {
    pub(super) once: bool,
    pub(super) id: u32,
    pub(super) pcs: [usize; 2],
    pub(super) states: Vec<u8>,
}

/// Both auxiliary layouts begin with the ordinary and EOD list offsets.
pub(super) fn decode(
    code: &[u8],
    nfa: &[u8],
    offset: usize,
    aux: usize,
    lists: usize,
    accel: usize,
) -> Option<Programs> {
    let once = code[6] == 1;
    let eod = u32_at(code, 184)? as usize;
    let info = u32_at(code, 236)? as usize;
    let key = u32_at(code, 52)? as usize;
    if code[6] > 1
        || u32_at(code, 20)? != u32::from(once)
        || u32_at(code, 136)? != 2
        || eod < offset + nfa.len()
        || !eod.is_multiple_of(8)
        || !key.is_multiple_of(4)
    {
        return None;
    }
    let end = code.get(eod..info)?;
    let iter = u32_at(end, 4)? as usize;
    if end[0] != ENGINES_EOD
        || *end.get(8)? != 0
        || key < eod + 9
        || key >= info
        || !iter.is_multiple_of(8)
        || iter < offset + nfa.len()
        || code.get(iter..eod)?.get(..8)? != 1u64.to_le_bytes()
    {
        return None;
    }
    let id = u32_at(code, key)?;
    let mut states = Vec::new();
    let mut seen = [None; 2];
    for record in nfa.get(aux..lists)?.as_chunks::<16>().0 {
        let mut flags = 0;
        for at in [0, 4] {
            let pos = u32_at(record, at)? as usize;
            if pos == 0 {
                continue;
            }
            if pos < lists || !pos.is_multiple_of(4) {
                return None;
            }
            let list = nfa.get(pos..accel)?;
            let count = u32_at(list, 0)?;
            // A consuming LF can complete this match and also terminate
            // the previous one. The runtime runs both EOD programs in list
            // order. Require the unadjusted report before the adjusted one.
            if count != 1 && !(count == 2 && at == 4) {
                return None;
            }
            for i in 0..count as usize {
                let pc = u32_at(list, 4 + i * 4)? as usize;
                if pc < ROSE_HEADER || !pc.is_multiple_of(8) {
                    return None;
                }
                let (external, adjust) = program(code.get(pc..offset)?, once)?;
                if external != id
                    || *seen[adjust].get_or_insert(pc) != pc
                    || (count == 2 && i != adjust)
                {
                    return None;
                }
                flags |= match (at, adjust) {
                    (0, 1) => LINE,
                    (4, 0) => CURRENT,
                    (4, 1) => PREVIOUS,
                    _ => return None,
                };
            }
        }
        states.push(flags);
    }
    Some(Programs {
        once,
        id,
        states,
        pcs: [seen[0]?, seen[1]?],
    })
}
