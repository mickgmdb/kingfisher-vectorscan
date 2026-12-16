// Copyright (c) 2015-2020 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! A single McClellan in the anchored table from rose_build_anchored.cpp.
//! A block database may also have a second DFA in SmallWriteEngine. Require
//! both tables to produce the same reports on every input that uses the
//! small-write engine before keeping just the primary table.

use super::super::{
    outfix::{
        ending::{CURRENT, PREVIOUS},
        word::WordTable,
    },
    Engine, Outfix,
};
use super::{mcsheng, u32_at, CompiledDatabase, ScanMode, ROSE_HEADER};
use crate::rust::limex::McClellan8;

const MAX_DISTANCE: u32 = 63; // grey.cpp: maxAnchoredRegion
const MAX_STATES: usize = 512; // Bound the per-depth reachability and pairing maps.
const HEADER: usize = 64; // anchored_matcher_info and SmallWriteEngine

pub(super) fn decode(code: &[u8], mode: ScanMode) -> Option<CompiledDatabase> {
    let h = code.get(..ROSE_HEADER)?;
    let small = u32_at(h, 84)? as usize;
    let offset = u32_at(h, 88)? as usize;
    let size = u32_at(h, 392)? as usize;
    let min = u32_at(h, 112)?;
    let max = u32_at(h, 212)?;
    let end = h[2] == 1;
    let roles = end && mode != ScanMode::BLOCK;
    let pair = u32_at(h, 44)?;
    // The width bound includes the final LF consumed by the second
    // program. Validate adjusted match offsets on every DFA path.
    if end && (min.checked_add(pair)? > max || u32_at(h, 124)? != max) {
        return None;
    }
    // Absolute SOM programs require neither stored starts nor a second
    // small-write machine. Validate the precision for the original mode.
    if h[7] == 1 {
        let precision = if mode == ScanMode::BLOCK {
            h[8] == 0
        } else if mode == ScanMode::VECTORED {
            h[8] == 8
        } else {
            matches!(h[8], 2 | 4 | 8)
        };
        if !precision || h[6] != 0 || small != 0 || h[132..140] != [0; 8] {
            return None;
        }
    }
    // No other queues, literal engines, boundary or delayed programs.
    if h[..6] != [0, 1, u8::from(end), 0, 0, 0]
        || h[6] > 1
        || h[7] > 1
        || u32_at(h, 16)? != 0
        || u32_at(h, 20)? != u32::from(h[6])
        || h[24..44] != [0; 20]
        || !matches!((pair, u32_at(h, 52)?), (0, 0) | (1, 1..))
        || u32_at(h, 56)? != 0
        || u32_at(h, 64)? != if roles { 1 + pair } else { 0 }
        || u32_at(h, 68)? != u32::from(roles)
        || h[76..84] != [0; 8]
        || offset < 512
        || !offset.is_multiple_of(64)
        || h[92..112] != [0; 20]
        || h[140..160] != [0; 20]
        || h[176..184] != [0; 8]
        || h[188..196] != [0; 8]
        || (!roles && (u32_at(h, 184)? != 0 || u32_at(h, 196)? != 0))
        || !(1..=MAX_DISTANCE).contains(&max)
        || !(1..=max).contains(&min)
        || u32_at(h, 200)? != min
        || u32_at(h, 204)? != min
        || u32_at(h, 208)? != if end { max } else { u32::MAX }
        || u32_at(h, 216)? != 0
        || u32_at(h, 236)? != 0
        || u32_at(h, 256)? as usize != code.len()
        || u32_at(h, 260)? != 0
        || u32_at(h, 268)? != 0
        || h[376..388] != [0; 12]
        || !(1..=code.len() / 16).contains(&(u32_at(h, 388)? as usize))
        || h[396..408] != [0; 12]
        || u32_at(h, 408)? != u32::MAX
        || h[412..436] != [0; 24]
    {
        return None;
    }
    let region = code.get(offset..)?.get(..size)?;
    // rose_build_anchored removes a fixed number of leading arbitrary
    // bytes. At least one byte must remain for the anchored DFA.
    let skip = u32_at(region, 8)?;
    if region.get(..8)? != [0; 8] || skip >= min {
        return None;
    }
    let nfa = region.get(HEADER..)?;
    let len = u32_at(nfa, 4)? as usize;
    let nfa = nfa.get(..len)?;
    if len.next_multiple_of(64) != size - HEADER || u32_at(nfa, 0)? != 0 {
        return None;
    }
    // A dense McClellan16 stores one 16-bit state. Keep the one-byte
    // path's end guards and restored leading dots separate.
    let words = *nfa.get(8)? == 7;
    let state_size = if words { 2 } else { 1 };
    if u32_at(h, 72)? != state_size || (words && (end || skip != 0)) {
        return None;
    }
    let pc = report_pc(nfa, words)?;
    let db = mcsheng::anchored(code, offset, nfa, mode, skip as usize)?;
    let table = dfa(&db)?;
    let final_lf = end && pair == 1;
    // A block compiler can retain the direct report index even when
    // the minimum width rules out the entire small-write path.
    let index = u32_at(h, 132)? as usize;
    let indexed = small != 0 || (!end && h[132..140] != [0; 8]);
    if indexed
        && (mode != ScanMode::BLOCK
            || u32_at(h, 136)? != if end { 1 + pair } else { 1 }
            || index < ROSE_HEADER
            || !index.is_multiple_of(4)
            || (!end && u32_at(&code[..offset], index)? != pc))
    {
        return None;
    }
    if small == 0 {
        let tail = code.get(offset + size..)?;
        if (roles && tail != 1u64.to_le_bytes())
            || (!roles && !tail.is_empty())
            || (roles && h[132..140] != [0; 8])
        {
            return None;
        }
    } else {
        let info = code.get(small..)?;
        let cutoff = u32_at(info, 0)?;
        if small != offset + size
            || cutoff == 0
            || u32_at(info, 4)? != skip
            || u32_at(info, 8)? as usize != info.len()
        {
            return None;
        }
        let other = info.get(HEADER..)?;
        if u32_at(other, 0)? != u32::from(end)
            || report_pc(other, words)? != u32_at(&code[..offset], index)?
        {
            return None;
        }
        let short = mcsheng::anchored(code, offset, other, mode, skip as usize)?;
        // SINGLEMATCH exhausts this ID on the first consuming report.
        // An end-of-data accept is still conditional on the block ending.
        let first_only = h[6] == 1 && !end;
        check_small_write(table, dfa(&short)?, max, cutoff, first_only)?;
    }
    check_width(table, min, max, final_lf)?;
    Some(db)
}

// SOM_EXTERNAL_CALLBACK_ABS(0) always reports from zero, just like an
// ordinary standalone DFA. The anchored distance fits every SOM horizon.
// Each state has one report and the only possible dedupe key names its ID.
pub(super) fn absolute_som(code: &[u8], pc: usize, adjust: usize, next: u8) -> Option<u32> {
    let keyed = u32_at(code, 44)? == 1;
    let key = if keyed { 0 } else { u32::MAX };
    let delta = match adjust {
        0 => 0,
        1 if keyed => u32::MAX,
        _ => return None,
    };
    let p = code.get(pc..)?;
    let report = super::fixed_som_adjusted(p, 12, 0, key, delta)?;
    if *p.get(report.bytes)? != next {
        return None;
    }
    if keyed {
        let at = u32_at(code, 52)? as usize;
        if at < pc + report.bytes + 4 || !at.is_multiple_of(4) || u32_at(code, at)? != report.id {
            return None;
        }
    }
    Some(report.id)
}

fn report_pc(nfa: &[u8], allow_words: bool) -> Option<u32> {
    // No floating start or reverse acceleration. A small-write table
    // can still use byte states if the primary needs words.
    if u32_at(nfa, 4)? as usize != nfa.len()
        || nfa.get(9..16)? != [0; 7]
        || nfa.get(74..76)? != [0; 2]
    {
        return None;
    }
    match nfa[8] {
        6 => {}
        7 if allow_words => {
            let count = u32_at(nfa, 20)?;
            let m = nfa.get(64..)?;
            // No byte-state thresholds, Sherman rows or wide chains.
            // mcsheng::read also validates the edge flags, report lists
            // and both state sizes before constructing a WordTable.
            if !(257..=MAX_STATES as u32).contains(&count)
                || u32_at(m, 24)? != 0
                || u32_at(m, 28)? != (count | (count << 16))
                || *m.get(35)? != 0
            {
                return None;
            }
        }
        _ => return None,
    }
    u32_at(nfa, 64 + 292).filter(|&pc| pc >= 512)
}

#[derive(Clone, Copy)]
enum Table<'a> {
    Byte(&'a McClellan8, &'a [u8]),
    Word(&'a WordTable),
}
impl Table<'_> {
    fn start(self) -> u16 {
        match self {
            Self::Byte(dfa, _) => dfa.start.into(),
            Self::Word(dfa) => dfa.start,
        }
    }

    fn edge(self, q: usize, byte: u8) -> (usize, u8) {
        match self {
            Self::Byte(dfa, ends) => {
                let (to, hit) = dfa.imported_edge(q, byte);
                (to, ends.get(to).copied().unwrap_or(u8::from(hit)))
            }
            Self::Word(dfa) => {
                let (to, hit) = dfa.imported_edge(q, byte);
                (to, u8::from(hit))
            }
        }
    }
}
fn dfa(db: &CompiledDatabase) -> Option<Table<'_>> {
    let Engine::Outfix(engine, _) = &db.0.engine else {
        return None;
    };
    if engine.states() > MAX_STATES {
        return None;
    }
    match &**engine {
        Outfix::McClellan(table, r) => Some(Table::Byte(table, &r.endings)),
        Outfix::McClellan16(table, r) if r.endings.is_empty() => Some(Table::Word(table)),
        _ => None,
    }
}

// The native engine stops after anchoredDistance bytes. The standalone
// scanner can consume arbitrary buffers, so require all paths to die on
// the following byte. Check the entire primary DFA independently of
// small-write pruning and exhaustion.
fn check_width(a: Table<'_>, min: u32, max: u32, final_lf: bool) -> Option<()> {
    let offsets = min..=max - u32::from(final_lf);
    let at_end = matches!(a, Table::Byte(_, ends) if !ends.is_empty());
    let mut live = [false; MAX_STATES];
    live[a.start() as usize] = true;
    let mut first = None;
    let mut last = 0;
    for depth in 1..=max + 1 {
        let mut next = [false; MAX_STATES];
        for (q, &active) in live.iter().enumerate() {
            if !active {
                continue;
            }
            for byte in 0..=255 {
                let (to, accept) = a.edge(q, byte);
                next[to] = to != 0;
                if accept != 0 {
                    if at_end {
                        let offset = match accept {
                            CURRENT => depth,
                            PREVIOUS if final_lf => depth - 1,
                            _ => return None,
                        };
                        if !offsets.contains(&offset) {
                            return None;
                        }
                    }
                    first.get_or_insert(depth);
                    last = depth;
                }
            }
        }
        live = next;
    }
    (first == Some(min) && last == max && live == [false; MAX_STATES]).then_some(())
}

// runtime.c selects SmallWriteEngine only for length < largestBuffer.
// smallwrite_build.cpp can therefore trim long paths. Compare through
// the last observable byte, or through the primary DFA's proven death
// at max + 1 if the cutoff is larger.
fn check_small_write(
    primary: Table<'_>,
    short: Table<'_>,
    max: u32,
    cutoff: u32,
    first_only: bool,
) -> Option<()> {
    let mut live = [None; MAX_STATES];
    live[primary.start() as usize] = Some(short.start());
    for _ in 1..cutoff.min(max + 2) {
        let mut next = [None; MAX_STATES];
        for (q, &other) in live.iter().enumerate() {
            let Some(other) = other else { continue };
            for byte in 0..=255 {
                let (to, accept) = primary.edge(q, byte);
                let (partner, hit) = short.edge(other as usize, byte);
                if accept != hit || (to == 0 && partner != 0) {
                    return None;
                }
                if to == 0 || (first_only && accept != 0) {
                    continue;
                }
                // Some(0) keeps comparing against a dead short state.
                // A trimmed prefix may still be live in the primary DFA.
                // Keep at most one partner per primary state and depth.
                if next[to]
                    .replace(partner as u16)
                    .is_some_and(|old| old as usize != partner)
                {
                    return None;
                }
            }
        }
        live = next;
    }
    Some(())
}
