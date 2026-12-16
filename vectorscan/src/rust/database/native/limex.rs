// Copyright (c) 2015-2020 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! One standalone LimEx outfix with a single external report. Recover
//! a byte expression only after checking every transition and report.
//! The native compressed state, accelerators and counters are discarded.

use super::{direct, end, u32_at, CompiledDatabase, Flag, Pattern, ScanMode, ROSE_HEADER};

mod graph;
mod history;
mod hybrid;
pub(super) use hybrid::decode as guarded_end;
mod line;
mod unrolled;

const REPORT: usize = 512;
const ENGINES_EOD: u8 = 48;

pub(super) fn decode(code: &[u8], mode: ScanMode) -> Option<CompiledDatabase> {
    let h = code.get(..ROSE_HEADER)?;
    let info = u32_at(h, 236)? as usize;
    let init = u32_at(h, 464)? as usize;
    let q = code.get(info..init)?.get(..20)?;
    let offset = u32_at(q, 0)? as usize;
    let region = code.get(offset..info)?;
    let len = u32_at(region, 4)? as usize;
    let n = region.get(..len)?;
    let width = match *n.get(8)? {
        0 => 4,
        1 => 8,
        kind @ 2..=5 => 16 * usize::from(kind - 1),
        _ => return None,
    };
    let eod = h[2] == 1;
    let once = h[6] == 1;
    let dedupe = u32_at(h, 44)? == 1;
    let keys = u32::from(once);
    let state = 3 + keys;
    let index = u32_at(h, 132)? as usize;
    let programs = 1 + usize::from(eod);
    let scatter = code.get(init..)?;
    // A one-byte history precedes the optional exhaustion bit. Streaming
    // and vectored modes start the outfix in the initial scatter.
    let offsets = [
        2, 3, keys, state, 0, state, 0, 1, 1, 2, 0, 2, 2, 2, 0, 2, 0, 0, 0, 0, 0, state,
    ];
    if h[..8] != [0, 1, u8::from(eod), 1, 2, 0, u8::from(once), 0]
        || u32_at(h, 16)? != 1
        || u32_at(h, 20)? != keys
        || h[24..44] != [0; 20]
        || u32_at(h, 44)? != u32::from(dedupe)
        || (eod && !dedupe)
        || h[56..60] != [0; 4]
        || h[64..80] != [0; 16]
        || u32_at(h, 80)? != u32_at(n, 24)?
        || h[84..112] != [0; 28]
        || h[112..124] != [255; 12]
        || h[124..132] != [0; 8]
        || u32_at(h, 136)? as usize != programs
        || h[140..148] != [0; 8]
        || u32_at(h, 148)? != 1
        || u32_at(h, 152)? != 0
        || u32_at(h, 156)? != 1
        || h[164..172] != [0; 8]
        || h[176..184] != [0; 8]
        || h[188..200] != [0; 12]
        || u32_at(h, 200)? != u32_at(n, 36)?
        || u32_at(h, 204)? != u32_at(n, 36)?
        || u32_at(h, 208)? != u32::MAX
        || h[212..224] != [0; 12]
        || u32_at(h, 224)? != u32::MAX
        || u32_at(h, 228)? != 0
        || u32_at(h, 232)? != u32::MAX
        || h[240..256] != [0; 16]
        || u32_at(h, 256)? as usize != code.len()
        || u32_at(h, 260)? != 0
        || u32_at(h, 268)? != 0
        || h[276..284] != [0; 8]
        || offsets
            .iter()
            .enumerate()
            .any(|(i, &v)| u32_at(h, 284 + 4 * i) != Some(v))
        || u32_at(h, 372)? != state.checked_add(u32_at(n, 28)?)?
        || h[376..400] != [0; 24]
        || u32_at(h, 400)? != 1
        || u32_at(h, 404)? != 1
        || u32_at(h, 408)? != u32::MAX
        || h[412..460] != [0; 48]
        || u32_at(h, 460)? != 1
        || init != (info + 20).next_multiple_of(64)
        || scatter.len() != 8
        || u32_at(scatter, 0)? != 1
        || u32_at(scatter, 4)? != u32::from(mode != ScanMode::BLOCK)
        || u32_at(q, 4)? != state
        || u32_at(q, 8)? != 0
        || q[16..19] != [0; 3]
    {
        return None;
    }

    // Plain reports use FINAL_REPORT or CHECK_EXHAUSTED. A dedupe
    // program can be paired with one report adjusted back by one byte.
    let p = code.get(REPORT..index)?;
    let (id, bytes) = if dedupe {
        let (id, adjust) = end::program(p, once)?;
        if adjust != 0 {
            return None;
        }
        (id, if once { 48 } else { 24 })
    } else {
        direct(p, once)?
    };
    let second = REPORT + bytes + 8;
    if p.len() != bytes + 4 + usize::from(eod) * (bytes + 8)
        || u32_at(code, index)? as usize != REPORT
        || offset != (index + 4 * programs).next_multiple_of(64)
        || !len.is_multiple_of(64)
    {
        return None;
    }
    let mut key = offset + len;
    if eod {
        // Sparse iterator for just queue zero, ENGINES_EOD, END.
        let end = code.get(key..info)?.get(..28)?;
        if end[..16] != 1u128.to_le_bytes()
            || end[16] != ENGINES_EOD
            || u32_at(end, 20)? as usize != key
            || end[24] != 0
            || u32_at(h, 184)? as usize != key + 16
            || u32_at(code, index + 4)? as usize != second
            || end::program(code.get(second..index)?, once)? != (id, 1)
        {
            return None;
        }
        key += 28;
    } else if u32_at(h, 184)? != 0 {
        return None;
    }
    if dedupe {
        if u32_at(h, 52)? as usize != key || u32_at(code, key)? != id {
            return None;
        }
        key += 4;
    } else if u32_at(h, 52)? != 0 {
        return None;
    }
    if u32_at(q, 12)? as usize != if once { key } else { 0 }
        || code.get(key..info)?
            != if once {
                &[0, 0, 0, 0, 255, 255, 255, 255][..]
            } else {
                &[]
            }
    {
        return None;
    }

    // Two histories on LimEx32 and a fully unrolled LimEx128 chain
    // can share the same two EOD-only reports. Both require the
    // compiler to prove the native order on portable reload.
    let line = eod
        && ((width == 4 && u32_at(n, 64 + 300)? == 2)
            || (width == 16 && u32_at(n, 64 + 284)? == 2));
    let (expr, paired) = if line {
        (line::decode(n, width, once, second)?, true)
    } else if width <= 8 {
        graph::decode(n, width, once, eod, dedupe, second)?
    } else {
        if !dedupe {
            return None;
        }
        (unrolled::decode(n, width, once, eod, second)?, false)
    };
    let flags = if once {
        Flag::SINGLEMATCH
    } else {
        Flag::empty()
    };
    let pattern = Pattern::new(expr.into_bytes(), flags, Some(id));
    let db = CompiledDatabase::compile(vec![pattern], Vec::new(), mode, false).ok()?;
    (!paired || matches!(db.0.reports, crate::rust::report::Plan::FinalPair)).then_some(db)
}

// Each position is a byte. Keep runs of identical masks compact before
// applying the expression budget. A single CHECK_MASK_32 can describe
// more than 16 KiB of individual escaped byte classes.
pub(super) fn class_sequence(classes: &[[u64; 4]]) -> Option<String> {
    use std::fmt::Write;
    let mut out = String::new();
    for run in classes.chunk_by(|a, b| a == b) {
        class(&mut out, |b| run[0][b / 64] & (1 << (b % 64)) != 0)?;
        if run.len() > 1 {
            write!(out, "{{{}}}", run.len()).ok()?;
        }
    }
    Some(out)
}

// Each recovered class is a union of byte ranges, with every endpoint
// escaped. This representation is independent of the original flags.
pub(super) fn class(out: &mut String, member: impl Fn(usize) -> bool) -> Option<()> {
    use std::fmt::Write;
    let mut bytes = (0..256).filter(|&b| member(b)).peekable();
    bytes.peek()?;
    out.push('[');
    while let Some(b) = bytes.next() {
        write!(out, r"\x{b:02x}").ok()?;
        let mut end = b;
        while bytes.next_if_eq(&(end + 1)).is_some() {
            end += 1;
        }
        if end != b {
            write!(out, r"-\x{end:02x}").ok()?;
        }
    }
    out.push(']');
    (out.len() <= 16 * 1024).then_some(())
}
