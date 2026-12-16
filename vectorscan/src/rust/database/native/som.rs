// Copyright (c) 2015-2020 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! One standalone outfix with a constant start or a constant distance
//! back from the reported end. Neither operation needs stored starts.

use super::{
    fixed_som, mcsheng, mpv, sheng, u32_at, CompiledDatabase, Flag, Pattern, ScanMode, ROSE_HEADER,
};

const REPORT: usize = 512;
const INDEX: usize = REPORT + 60;
const ENGINE: usize = INDEX + 4;

pub(super) fn decode(code: &[u8], mode: ScanMode) -> Option<CompiledDatabase> {
    let h = code.get(..ROSE_HEADER)?;
    let precision = if mode == ScanMode::BLOCK {
        h[8] == 0
    } else if mode == ScanMode::VECTORED {
        h[8] == 8
    } else {
        matches!(h[8], 2 | 4 | 8)
    };
    let info = u32_at(h, 236)? as usize;
    let init = u32_at(h, 464)? as usize;
    let q = code.get(info..init)?.get(..20)?;
    let scatter = code.get(init..)?;
    let n = code.get(ENGINE..info)?;
    let mpv = *n.get(8)? == 10;
    let width = u32_at(h, 200)?;
    // No other engines, history, EOD actions, keys, reverse scans or
    // SOM slots. Only a non-MPV queue starts active in a stream.
    let offsets = [
        2, 2, 0, 2, 0, 2, 0, 1, 1, 2, 0, 2, 2, 2, 0, 2, 0, 0, 0, 0, 0, 2,
    ];
    if h[..8] != [0, 1, 0, 1, 2, 0, 0, 1]
        || !precision
        || h[16..48] != [0; 32]
        || h[52..60] != [0; 8]
        || h[64..80] != [0; 16]
        || u32_at(h, 80)? != u32_at(n, 24)?
        || h[84..112] != [0; 28]
        || h[112..124] != [255; 12]
        || h[124..132] != [0; 8]
        || u32_at(h, 132)? as usize != INDEX
        || u32_at(h, 136)? != 1
        || h[140..148] != [0; 8]
        || u32_at(h, 148)? != 1
        || u32_at(h, 152)? != 0
        || u32_at(h, 156)? != 1
        || h[164..172] != [0; 8]
        || h[176..200] != [0; 24]
        || u32_at(h, 204)? != width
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
        || u32_at(h, 372)? != u32_at(n, 28)?.checked_add(2)?
        || h[376..396] != [0; 20]
        || u32_at(h, 396)? != u32::from(mpv)
        || u32_at(h, 400)? != 1
        || u32_at(h, 404)? != 1
        || u32_at(h, 408)? != if mpv { 0 } else { u32::MAX }
        || h[412..460] != [0; 48]
        || u32_at(h, 460)? != 1
        || init != (info + 20).next_multiple_of(64)
        || scatter.len() != 8
        || u32_at(scatter, 0)? != 1
        || u32_at(scatter, 4)? != u32::from(!mpv && mode != ScanMode::BLOCK)
        || u32_at(q, 0)? as usize != ENGINE
        || u32_at(q, 4)? != 2
        || q[8..19] != [0; 11]
        || u32_at(n, 4)? as usize != n.len()
        || u32_at(n, 36)? != width
        || u32_at(code, INDEX)? as usize != REPORT
    {
        return None;
    }
    let p = code.get(REPORT..INDEX)?;
    let relative = u32_at(p, 8)? == 1;
    let (r, flags) = if relative {
        // The longest recovered distance is 32767, within every horizon.
        (fixed_som(p, 1, width)?, Flag::SOM_LEFTMOST)
    } else {
        // A non-restarting puff is anchored. Plain reports preserve the
        // explicit ABS(0) even after the stream passes its SOM horizon.
        (fixed_som(p, 12, 0)?, Flag::empty())
    };
    if p.len() != r.bytes + 4 || *p.get(r.bytes)? != 0 {
        return None;
    }
    let expr = if mpv {
        mpv::som(n, REPORT, width, relative)?
    } else if relative {
        sequence(code, n, width)?
    } else {
        return None;
    };
    let pattern = Pattern::new(expr.into_bytes(), flags, Some(r.id));
    CompiledDatabase::compile(vec![pattern], Vec::new(), mode, false).ok()
}

// A relative SOM distance alone does not prove that a DFA recognizes
// a sequence of independent byte classes. Recover a candidate, then
// check it against every reachable transition, including overlaps.
fn sequence(code: &[u8], nfa: &[u8], width: u32) -> Option<String> {
    if !(1..=63).contains(&width)
        || !(1..=64).contains(&u32_at(nfa, 20)?)
        || nfa.get(9..16)? != [0, 1, 0, 0, 0, 0, 0]
        || u32_at(nfa, 32)? != width
        || u32_at(nfa, 40)? != 0
    {
        return None;
    }
    if matches!(nfa[8], 6 | 19) {
        let dfa = mcsheng::som(code, ENGINE, nfa, REPORT)?;
        classes(usize::from(dfa.start), width, |q, b| {
            dfa.imported_edge(q, b)
        })
    } else {
        let table = sheng::single_table(nfa, REPORT, 0)?;
        classes(table.start, width, |q, b| table.edge(q, b))
    }
}

// Both table decoders check the start and all destinations against
// the same state count before we use them as bit indices.
fn classes(start: usize, width: u32, edge: impl Fn(usize, u8) -> (usize, bool)) -> Option<String> {
    let mut frontier = 1u64 << start;
    let mut seen = frontier;
    let mut masks = [0u64; 256];
    let mut classes = Vec::with_capacity(width as usize);
    // Group bytes on edges that increase the shortest distance from
    // the start. Each of the at most 64 states is visited once.
    for pos in 0..width {
        let mut class = [0u64; 4];
        let mut next = 0u64;
        while frontier != 0 {
            let q = frontier.trailing_zeros() as usize;
            frontier &= frontier - 1;
            for b in 0..=u8::MAX {
                let (dst, _) = edge(q, b);
                if seen & (1 << dst) == 0 {
                    next |= 1 << dst;
                    let i = usize::from(b);
                    masks[i] |= 1 << pos;
                    class[i / 64] |= 1 << (i % 64);
                }
            }
        }
        if next == 0 {
            return None;
        }
        classes.push(class);
        frontier = next;
        seen |= next;
    }

    // A Shift-And bit i means the prefix of length i+1 matches the
    // current suffix. Each reachable DFA state must have a unique
    // mask, and its last bit must agree with the native report.
    let mut prefixes = [None; 64];
    prefixes[start] = Some(0u64);
    let mut pending = 1u64 << start;
    while pending != 0 {
        let q = pending.trailing_zeros() as usize;
        pending &= pending - 1;
        let active = (prefixes[q]? << 1) | 1;
        for b in 0..=u8::MAX {
            let (dst, report) = edge(q, b);
            let after = active & masks[usize::from(b)];
            if report != (after & (1 << (width - 1)) != 0) {
                return None;
            }
            match prefixes[dst] {
                Some(previous) if previous != after => return None,
                None => {
                    prefixes[dst] = Some(after);
                    pending |= 1 << dst;
                }
                _ => {}
            }
        }
    }
    super::limex::class_sequence(&classes)
}
