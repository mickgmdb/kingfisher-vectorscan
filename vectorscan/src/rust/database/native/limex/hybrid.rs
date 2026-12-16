// Copyright (c) 2015-2021 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Full Rose EOD matcher with two complete LimEx prefix predicates.
//! A four-byte trigger runs the ordinary program and schedules the
//! second one a byte later. The delayed program requires a final LF
//! and reports the preceding end before the ordinary program.

use super::super::{fdr, PUSH_DELAYED};
use super::{class, end, u32_at, CompiledDatabase, Flag, Pattern, ScanMode, ROSE_HEADER};
mod prefix;
use prefix::Chain;

const HISTORY_LIMIT: usize = 110;
const EOD_MATCHER: u8 = 50;
const CHECK_PREFIX: u32 = 17;
const CHECK_EOD: u32 = 4;

fn words(bytes: &[u8], expected: &[u32]) -> bool {
    expected
        .iter()
        .enumerate()
        .all(|(i, &v)| u32_at(bytes, i * 4) == Some(v))
}

pub(in crate::rust::database::native) fn decode(
    code: &[u8],
    mode: ScanMode,
) -> Option<CompiledDatabase> {
    let h = code.get(..ROSE_HEADER)?;
    let block = mode == ScanMode::BLOCK;
    if !matches!(
        mode,
        ScanMode::BLOCK | ScanMode::STREAM | ScanMode::VECTORED
    ) || u32_at(h, 156)? != 2
        || u32_at(h, 180)? != 2
    {
        return None;
    }
    let size = if block { 1344 } else { 1152 };
    let a = code.get(512..512 + size)?;
    let b = code.get(512 + size..512 + 2 * size)?;
    let chain = prefix::read(a, block, 0)?;
    if chain != prefix::read(b, block, 1)? {
        return None;
    }
    let total = chain.prefix + chain.repeat;
    let width = total as u32;
    let history = width + 1;
    let once = h[6] == 1;
    let keys = u32::from(once);
    let state = 3 + history + keys;
    let offsets = [
        3,
        3 + history,
        keys,
        state,
        0,
        state,
        0,
        1,
        0,
        1,
        1,
        2,
        2,
        2,
        1,
        2,
        0,
        0,
        0,
        0,
        0,
        state,
        state,
    ];
    let matcher = u32_at(h, 92)? as usize;
    let index = u32_at(h, 140)? as usize;
    let left = u32_at(h, 176)? as usize;
    let eod = u32_at(h, 184)? as usize;
    let info = u32_at(h, 236)? as usize;
    let init = u32_at(h, 464)? as usize;
    let scratch = u32_at(a, 24)?;
    let stored = u32_at(a, 28)?;
    // Both prefix queues are transient. Apart from one group byte,
    // only the bounded EOD history and optional exhaustion bit persist.
    if history as usize > HISTORY_LIMIT
        || h[..8] != [0, 1, 1, 0, 0, 0, u8::from(once), 0]
        || u32_at(h, 8)? != if mode == ScanMode::VECTORED { 8 } else { 0 }
        || h[24..44] != [0; 20]
        || !words(&h[16..], &[history, keys])
        || !words(&h[44..], &[1, 32])
        || h[56..60] != [0; 4]
        || u32_at(h, 60)? != 32
        || h[64..76] != [0; 12]
        || u32_at(h, 76)? != stored + u32_at(b, 28)?
        || u32_at(h, 80)? != 2 * scratch
        || h[84..92] != [0; 8]
        || h[96..112] != [0; 16]
        || !words(&h[112..], &[u32::MAX, u32::MAX, width, 0, u32::MAX, 0, 0])
        || h[144..152] != [0; 8]
        || !words(&h[152..], &[2, 2, 32, 0, 0, 32])
        || h[188..200] != [0; 12]
        || !words(
            &h[200..],
            &[width, width, u32::MAX, 0, 0, 0, u32::MAX, 0, width],
        )
        || !words(
            &h[240..284],
            &[1, 0, 0, 0, code.len() as u32, 1, 32, 0, 32, 0, 0],
        )
        || !words(&h[284..], &offsets)
        || h[376..388] != [0; 12]
        || !words(&h[388..], &[32, 0, 0, 0, 0, u32::MAX, 2, 0, history])
        || h[424..460] != [0; 36]
        || u32_at(h, 460)? != 1
        || u32_at(h, 468)? != 0
    {
        return None;
    }
    let q = code.get(info..init)?;
    let scatter = code.get(init..)?;
    if q.len() != 96
        || scatter.len() != 8
        || !words(scatter, &[1, 3])
        || !words(
            q,
            &[512, 0, 0, 0, 0, 512 + size as u32, stored, scratch, 0, 0],
        )
        || q[40..] != [0; 56]
        || !init.is_multiple_of(64)
    {
        return None;
    }
    let area = code.get(eod..matcher)?;
    if area.first() != Some(&EOD_MATCHER)
        || *area.get(8)? != 0
        || left != eod + 16
        || matcher != (left + 64).next_multiple_of(64)
        || u32_at(h, 52)? as usize != eod + 12
    {
        return None;
    }
    let id = u32_at(area, 12)?;
    let start = 512 + 2 * size;
    for slot in 0..2 {
        let stop = start + 256 * slot;
        let mask = 0xffu32.checked_shl(chain.prefix as u32)? as u8;
        if !words(
            area.get(16 + 32 * slot..)?,
            &[
                u32::MAX,
                0,
                u32::MAX,
                stop as u32,
                width + slot as u32,
                0,
                1,
                0,
            ],
        ) || chain.classes.iter().enumerate().any(|(i, &class)| {
            code.get(stop + i).copied()
                != Some(match class {
                    0 => 255,
                    1 => mask,
                    _ => 0,
                })
        }) {
            return None;
        }
    }
    // A single delay index separates the two programs. Failure jumps
    // from every check must lead to that program's own END.
    let previous = u32_at(code, index)? as usize;
    let delayed = code.get(previous..index)?;
    let entry = index + 4;
    let current = code.get(entry..eod)?;
    let tables = code.get(start + 512..previous)?;
    let report = 24 + 24 * usize::from(once);
    let look = match tables.len() {
        1056 if lookaround(tables, &chain) => 24,
        0 if delayed.get(24)? == &69 => 152,
        0 => 216,
        _ => return None,
    };
    let check = 24 + look;
    let end = check + 24 + report;
    if delayed.len() != end + 4
        || !words(delayed, &[3, 0, 1, 0, CHECK_EOD, (end - 16) as u32])
        || !checked_report(&delayed[check..], report, id, once, 1)
    {
        return None;
    }
    let predicate = &delayed[24..check];
    if look == 24 {
        let at = (start + 512) as u32;
        if !words(predicate, &[8, at, at + 32, 32, (end - 24) as u32]) {
            return None;
        }
    } else if !filter(predicate, &chain, end - 24, true) {
        return None;
    }
    let end = 120 + report;
    let push = u32::from(PUSH_DELAYED) | 256;
    if current.len() != end + 8 + 16 * usize::from(!block)
        || !words(current, &[push, 0, CHECK_EOD, (end - 8) as u32])
        || !filter(&current[16..96], &chain, end - 16, false)
        || !checked_report(&current[96..], report, id, once, 0)
        || (!block && !words(&current[end + 8..], &[push, 0, 0, 0]))
    {
        return None;
    }

    let engine = code.get(matcher..info)?;
    if !words(engine, &[12, 0, 1, 0]) {
        return None;
    }
    let table = engine.get(256..)?;
    if !matches!((u32_at(table, 0)?, table.len()), (16, 5600) | (7, 3936))
        || u32_at(table, 4)? as usize != table.len()
    {
        return None;
    }
    let other = (0..256).find(|&i| i != 10 && chain.classes[i] & 2 != 0)?;
    fdr::binary_suffix(table, entry, other as u8)?;

    // A two-byte class cannot select the broad-class FinalPair plan.
    // Keep the ordinary dollar order, including when exhaustion shares
    // the report ID. The existing portable source carries all semantics.
    let mut a = String::new();
    class(&mut a, |i| chain.classes[i] & 1 != 0)?;
    let mut b = String::new();
    class(&mut b, |i| chain.classes[i] & 2 != 0)?;
    let suffix = format!("{b}{{{}}}{b}{b}$", chain.repeat - 2);
    if a.len() * chain.prefix + suffix.len() > crate::rust::database::MAX_LENGTH {
        return None;
    }
    let expr = a.repeat(chain.prefix) + &suffix;
    let flags = if once {
        Flag::SINGLEMATCH
    } else {
        Flag::empty()
    };
    let pat = Pattern::new(expr.into_bytes(), flags, Some(id));
    CompiledDatabase::compile(vec![pat], Vec::new(), mode, false).ok()
}

fn checked_report(p: &[u8], size: usize, id: u32, once: bool, slot: u32) -> bool {
    let Some(tail) = p.get(24..) else {
        return false;
    };
    words(p, &[CHECK_PREFIX, slot, 0, slot, (24 + size) as u32])
        && end::program(tail, once) == Some((id, slot as usize))
}

// Prove that the extra lookarounds cannot reject a legitimate prefix.
// The delayed guard tests 31 body bytes and the terminal newline.
fn lookaround(tables: &[u8], chain: &Chain) -> bool {
    for i in 0..32 {
        if tables[i] != if i == 31 { 255 } else { 220 + i as u8 } {
            return false;
        }
        let reach = &tables[32 + 32 * i..];
        for (b, &class) in chain.classes.iter().enumerate() {
            let set = reach[b / 8] & (1 << (b % 8)) != 0;
            if set != if i == 31 { b == 10 } else { class & 2 != 0 } {
                return false;
            }
        }
    }
    true
}

// Expand each mask or shufti to its complete byte predicate. The
// AVX-512 delay checks the same positions as the lookaround table,
// leaving all the other lanes unconstrained.
fn filter(p: &[u8], chain: &Chain, jump: usize, delayed: bool) -> bool {
    let (span, nibbles, neg) = match (delayed, p.first(), p.len()) {
        (false, Some(13), 80) => (32, 16, 68),
        (false, Some(10), 80) => (32, 0, 68),
        (true, Some(67), 216) => (64, 64, 200),
        (true, Some(69), 152) => (64, 0, 136),
        _ => return false,
    };
    if !words(&p[p.len() - 8..], &[(-36i32) as u32, jump as u32]) {
        return false;
    }
    for i in 0..span {
        let base = if delayed { i / 16 * 16 } else { 0 };
        let invert = p[neg + i / 8] & (1 << (i % 8)) != 0;
        for (b, &class) in chain.classes.iter().enumerate() {
            let raw = if nibbles == 0 {
                b as u8 & p[1 + i] == p[1 + span + i]
            } else {
                let hi = p[1 + base + b / 16];
                let lo = p[1 + nibbles + base + b % 16];
                let selected = p[1 + 2 * nibbles + i];
                hi & lo & selected != 0
            };
            let expected = if !delayed || i < 31 {
                class & 2 != 0
            } else {
                i != 35 || b == 10
            };
            if raw ^ invert != expected {
                return false;
            }
        }
    }
    true
}
