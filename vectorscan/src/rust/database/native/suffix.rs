// Copyright (c) 2015-2020 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! A literal in the EOD-anchored HWLM table, guarded by CHECK_ONLY_EOD.
//! The MATCHER_EOD instruction runs once over the retained tail. Keep
//! the longest matching prefix across writes instead of storing that tail.

use super::super::{outfix, Engine, Outfix};
use super::{
    direct, end, fdr, mcsheng, noodle, u32_at, CompiledDatabase, Fragment, ScanMode, ROSE_HEADER,
};
use crate::rust::limex::McClellan8;
use outfix::ending::{CURRENT, PREVIOUS};

const CHECK_ONLY_EOD: u8 = 4;
const MATCHER_EOD: u8 = 50;
const MEDIUM: u8 = 53;
const MEDIUM_NOCASE: u8 = 54;
const MAX_HISTORY: usize = 110; // grey.cpp: DEFAULT_MAX_HISTORY

pub(super) fn decode(code: &[u8], mode: ScanMode) -> Option<CompiledDatabase> {
    let h = code.get(..ROSE_HEADER)?;
    let history = u32_at(h, 16)?;
    let pair = u32_at(h, 44)?;
    let width = history.checked_sub(pair)?;
    let key = u32_at(h, 52)? as usize;
    let once = h[6] == 1;
    let small = u32_at(h, 84)? as usize;
    let offset = u32_at(h, 92)? as usize;
    let eod = u32_at(h, 184)? as usize;
    // No other literal engines, queues, keys or sources of reports.
    if h[..6] != [0, 1, 1, 0, 0, 0]
        || h[6] > 1
        || h[7] != 0
        || pair > 1
        || width == 0
        || history as usize > MAX_HISTORY
        || u32_at(h, 20)? != u32::from(once)
        || h[24..44] != [0; 20]
        || u32_at(h, 56)? != 0
        || h[64..84] != [0; 20]
        || u32_at(h, 88)? != 0
        || offset < 512
        || !offset.is_multiple_of(64)
        || h[96..112] != [0; 16]
        || h[112..120] != [0xff; 8]
        || u32_at(h, 128)? != u32::MAX
        || h[140..160] != [0; 20]
        || h[176..184] != [0; 8]
        || h[188..200] != [0; 12]
        || u32_at(h, 208)? != u32::MAX
        || h[212..224] != [0; 12]
        || u32_at(h, 236)? != 0
        || u32_at(h, 240)? != 1
        || h[244..256] != [0; 12]
        || u32_at(h, 256)? as usize != code.len()
        || u32_at(h, 260)? != 0
        || u32_at(h, 268)? != 0
        || h[376..388] != [0; 12]
        || u32_at(h, 388)? != 1 + pair
        || h[392..408] != [0; 16]
        || u32_at(h, 408)? != u32::MAX
        || h[412..420] != [0; 8]
        || h[424..436] != [0; 12]
        || u32_at(h, 420)? != history
        || ![120, 200, 204, 232]
            .iter()
            .all(|&at| u32_at(h, at) == Some(width))
        || eod < ROSE_HEADER
        || !eod.is_multiple_of(8)
    {
        return None;
    }
    let matcher = code.get(offset..)?;
    let end = code.get(eod..offset)?;
    if *end.first()? != MATCHER_EOD || *end.get(8)? != 0 {
        return None;
    }
    let table = matcher.get(256..)?;
    let prefix = code.get(..eod)?;
    let (literal, matcher_size) = match (pair, matcher[0]) {
        (0, 16) if key == 0 => {
            let f = noodle(table)?;
            let (word, adjust) = terminal(prefix, &f, false)?;
            if adjust != 0 {
                return None;
            }
            (word, 320)
        }
        (1, 12) if key == eod + 12 => {
            let entries = fdr::fragments(table, 2)?;
            let len = u32_at(table, 4)? as usize;
            table.get(..len.next_multiple_of(64))?;
            let word = pair_words(prefix, &entries)?;
            if u32_at(code.get(..offset)?, key)? != word.id {
                return None;
            }
            (word, 256 + len.next_multiple_of(64))
        }
        _ => return None,
    };
    if literal.bytes.len() != history as usize {
        return None;
    }
    let id = literal.id;
    let table = suffix_table(literal.bytes, literal.nocase)?;
    let mut endings = vec![0; table.states()];
    endings[width as usize + 1] = CURRENT;
    if pair != 0 {
        endings[history as usize + 1] = PREVIOUS;
    }
    if mode == ScanMode::BLOCK && u32_at(h, 136)? != 0 {
        if small_reports(code.get(..literal.pc)?)?.id != id {
            return None;
        }
    } else if small != 0 || h[132..140] != [0; 8] {
        return None;
    }
    if small != 0 {
        let info = code.get(small..)?;
        let nfa = info.get(64..)?;
        if small != offset + matcher_size
            || u32_at(info, 0)? == 0
            || u32_at(info, 4)? != 0
            || u32_at(info, 8)? as usize != info.len()
            || u32_at(nfa, 4)? as usize != nfa.len()
            || nfa.get(8..16)? != [6, 0, 0, 0, 0, 0, 0, 0]
        {
            return None;
        }
        let short = mcsheng::decode(code, literal.pc, nfa, mode)?;
        equivalent(&table, &endings, &short)?;
    } else if offset + matcher_size != code.len() {
        return None;
    }
    outfix::standalone_mc(mode, table, id, once, endings)
}

struct Literal<'a> {
    bytes: &'a [u8],
    id: u32,
    pc: usize,
    nocase: bool,
}

// A non-multiline dollar can produce two conditional EOD programs for
// one ID. Exactly one can match if the longer word does not also end
// in the shorter one. The longer entry must add just a final LF.
fn pair_words<'a>(prefix: &'a [u8], entries: &[Fragment<'a>]) -> Option<Literal<'a>> {
    let [a, b] = entries else { return None };
    let (plain, mut newline) = match (terminal(prefix, a, true)?, terminal(prefix, b, true)?) {
        ((x, 0), (y, 1)) | ((y, 1), (x, 0)) => (x, y),
        _ => return None,
    };
    if plain.id != newline.id
        || plain.nocase != newline.nocase
        || newline.bytes.strip_suffix(b"\n")? != plain.bytes
        || newline.bytes.ends_with(plain.bytes)
    {
        return None;
    }
    newline.pc = newline.pc.min(plain.pc);
    Some(newline)
}

// Validate the optional complete literal comparison, both failure
// jumps to END, and the entire report program at the fragment offset.
fn terminal<'a>(prefix: &'a [u8], f: &Fragment<'a>, paired: bool) -> Option<(Literal<'a>, usize)> {
    let once = prefix[6] == 1;
    let pc = f.entry;
    if pc < ROSE_HEADER || !pc.is_multiple_of(8) || f.no_repeat {
        return None;
    }
    let p = prefix.get(pc..)?;
    let (bytes, nocase, skip) = match *p.first()? {
        op @ (MEDIUM | MEDIUM_NOCASE) => {
            let start = u32_at(p, 4)? as usize;
            let len = u32_at(p, 8)? as usize;
            if start < ROSE_HEADER || !(9..=MAX_HISTORY).contains(&len) || f.value.len() != 8 {
                return None;
            }
            let full = prefix.get(start..pc)?.get(..len)?;
            if !full.ends_with(f.value) {
                return None;
            }
            (full, op == MEDIUM_NOCASE, 16)
        }
        _ => (
            f.value,
            f.nocase.unwrap_or_else(|| f.mask.contains(&0xdf)),
            0,
        ),
    };
    f.check_mask(nocase)?;
    let body = p.get(skip..)?;
    let report = body.get(8..)?;
    let (id, adjust, size) = if paired {
        let (id, adjust) = end::program(report, once)?;
        (id, adjust, if once { 48 } else { 24 })
    } else {
        let (id, len) = direct(report, once)?;
        (id, 0, len)
    };
    if (!paired && body.len() != 8 + size + 8)
        || body[0] != CHECK_ONLY_EOD
        || u32_at(body, 4)? as usize != 8 + size
        || (skip != 0 && u32_at(p, 12)? as usize != skip + 8 + size)
    {
        return None;
    }
    Some((
        Literal {
            bytes,
            id,
            pc,
            nocase,
        },
        adjust,
    ))
}

pub(super) struct ReportPrograms {
    pub(super) id: u32,
    pub(super) pcs: [usize; 2],
}

pub(super) fn small_reports(prefix: &[u8]) -> Option<ReportPrograms> {
    let index = u32_at(prefix, 132)? as usize;
    let once = prefix[6] == 1;
    let pair = u32_at(prefix, 44)?;
    let pc = u32_at(prefix, index)? as usize;
    if index < ROSE_HEADER
        || !index.is_multiple_of(4)
        || pc < ROSE_HEADER
        || !pc.is_multiple_of(8)
        || pair > 1
        || u32_at(prefix, 136)? != 1 + pair
    {
        return None;
    }
    let p = prefix.get(pc..index)?;
    if pair == 0 {
        let (id, size) = direct(p, once)?;
        return (p.len() == size + 4).then_some(ReportPrograms { id, pcs: [pc, 0] });
    }
    let next = u32_at(prefix, index + 4)? as usize;
    let len = if once { 56 } else { 32 };
    if next != pc + len || index != next + len - 4 {
        return None;
    }
    let (id, adjust) = end::program(p, once)?;
    if adjust != 0 || end::program(p.get(len..)?, once)? != (id, 1) {
        return None;
    }
    Some(ReportPrograms {
        id,
        pcs: [pc, next],
    })
}

// State 0 is dead and state 1 has no prefix. Following a successful
// byte, use the row for the longest shorter suffix as the new default.
// This is the single-word construction of the Knuth-Morris-Pratt DFA.
fn suffix_table(literal: &[u8], nocase: bool) -> Option<McClellan8> {
    let mut remap = [0u8; 256];
    let mut columns = 1;
    for &b in literal {
        if nocase && b.is_ascii_lowercase() {
            return None;
        }
        if remap[b as usize] == 0 {
            remap[b as usize] = columns;
            if nocase {
                remap[b.to_ascii_lowercase() as usize] = columns;
            }
            columns += 1;
        }
    }
    let states = literal.len() + 2;
    let stride = usize::from(columns).next_power_of_two();
    let mut rows = vec![0; states * stride];
    rows[stride..2 * stride].fill(1);
    for (i, &b) in literal.iter().enumerate() {
        let edge = (i + 1) * stride + usize::from(remap[b as usize]);
        let fallback = usize::from(rows[edge]) * stride;
        rows[edge] = (i + 2) as u8;
        rows.copy_within(fallback..fallback + stride, (i + 2) * stride);
    }
    McClellan8::standalone(
        &remap,
        stride.trailing_zeros() as u8,
        &rows,
        1,
        states,
        true,
    )
}

// The competing block matcher must have the same transition for each
// prefix and byte. The rows of the reference DFA can be visited in order
// because each proper prefix leads to the next one on some input.
fn equivalent(a: &McClellan8, expected: &[u8], db: &CompiledDatabase) -> Option<()> {
    let Engine::Outfix(engine, _) = &db.0.engine else {
        return None;
    };
    let Outfix::McClellan(b, r) = &**engine else {
        return None;
    };
    if a.states() != b.states() {
        return None;
    }
    let mut map = [0u8; MAX_HISTORY + 2];
    map[1] = b.start;
    for q in 1..a.states() {
        let other = usize::from(map[q]);
        if other == 0 || r.endings.get(other)? != &expected[q] {
            return None;
        }
        for byte in 0..=255 {
            let (to, _) = a.imported_edge(q, byte);
            let (partner, _) = b.imported_edge(other, byte);
            if partner == 0 || (map[to] != 0 && map[to] as usize != partner) {
                return None;
            }
            map[to] = partner as u8;
        }
    }
    Some(())
}
