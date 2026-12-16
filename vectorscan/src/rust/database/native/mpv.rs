// Copyright (c) 2015-2017 Intel Corporation
// Copyright (c) 2021 Arm Limited
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! The single-puff layouts of nfa/mpvcompile.cpp. Recover
//! the byte class from its escape mask and translate the threshold to
//! ClassRepeat. No native scratch offsets or counters survive import.

use super::{direct, u32_at, CompiledDatabase, Flag, Pattern, ScanMode, ROSE_HEADER};
use std::fmt::Write;

pub(super) mod chain;

const MPV_NFA: u8 = 10;
const NFA_LEN: usize = 252;
const SENTINEL: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255];

pub(super) fn decode(code: &[u8], mode: ScanMode) -> Option<CompiledDatabase> {
    let h = code.get(..ROSE_HEADER)?;
    let once = h[6] == 1;
    let info = u32_at(h, 236)? as usize;
    let index = u32_at(h, 132)? as usize;
    let init = u32_at(h, 464)? as usize;
    // Queue zero only. No other engines, roles, conditions or reports.
    if h[..6] != [0, 1, 0, 1, 2, 0]
        || h[6] > 1
        || h[7] != 0
        || u32_at(h, 16)? != 0
        || u32_at(h, 20)? != u32::from(once)
        || h[24..48] != [0; 24]
        || h[52..60] != [0; 8]
        || h[64..80] != [0; 16]
        || h[84..112] != [0; 28]
        || u32_at(h, 136)? != 1
        || h[140..148] != [0; 8]
        || u32_at(h, 148)? != 1
        || u32_at(h, 152)? != 0
        || u32_at(h, 156)? != 1
        || h[164..172] != [0; 8]
        || h[176..200] != [0; 24]
        || u32_at(h, 208)? != u32::MAX
        || h[212..224] != [0; 12]
        || h[240..256] != [0; 16]
        || u32_at(h, 256)? as usize != code.len()
        || u32_at(h, 260)? != 0
        || u32_at(h, 268)? != 0
        || h[276..284] != [0; 8]
        || h[376..396] != [0; 20]
        || u32_at(h, 396)? != 1
        || u32_at(h, 400)? != 1
        || u32_at(h, 404)? != 1
        || h[408..460] != [0; 52]
        || u32_at(h, 460)? != 1
        || !info.is_multiple_of(4)
        || !index.is_multiple_of(4)
        || !init.is_multiple_of(4)
        || code.get(init..)? != 1u64.to_le_bytes()
    {
        return None;
    }
    let queue = code.get(info..init)?.get(..20)?;
    let offset = u32_at(queue, 0)? as usize;
    let ekeys = u32_at(queue, 12)? as usize;
    let region = code.get(offset..info)?;
    if offset < 512
        || !offset.is_multiple_of(64)
        || u32_at(queue, 4)? != 2 + u32::from(once)
        || u32_at(queue, 8)? != 0
        || queue[16..19] != [0; 3]
        || region.len() != NFA_LEN + usize::from(once) * 8
        || (once
            && (ekeys != offset + NFA_LEN || region[NFA_LEN..] != [0, 0, 0, 0, 255, 255, 255, 255]))
        || (!once && ekeys != 0)
    {
        return None;
    }
    let nfa = &region[..NFA_LEN];
    let puff = read(nfa, once, false)?;
    let (pc, count) = (puff.pc, puff.count);
    if u32_at(nfa, 24)? != u32_at(h, 80)? || u32_at(h, 200)? != count || u32_at(h, 204)? != count {
        return None;
    }
    if pc < ROSE_HEADER
        || !pc.is_multiple_of(8)
        || u32_at(code.get(..offset)?, index)? as usize != pc
    {
        return None;
    }
    let p = code.get(pc..index)?;
    let (id, bytes) = direct(p, once)?;
    if p.len() != bytes + 4 {
        return None;
    }
    let flags = if once {
        Flag::SINGLEMATCH
    } else {
        Flag::empty()
    };
    let expr = puff.expression(false)?;
    let pattern = Pattern::new(expr.into_bytes(), flags, Some(id));
    CompiledDatabase::compile(vec![pattern], Vec::new(), mode, false).ok()
}

struct Puff {
    pc: usize,
    count: u32,
    restart: bool,
    unbounded: bool,
    class: [bool; 256],
}

impl Puff {
    fn expression(&self, relative: bool) -> Option<String> {
        let mut expr = String::from(if self.restart || relative { "" } else { "^" });
        super::limex::class(&mut expr, |b| self.class[b])?;
        // Native restartable puffs report every run end after the
        // threshold. A relative SOM report names exactly the last
        // count bytes, even though the counter itself is unbounded.
        let comma = if self.unbounded && !relative { "," } else { "" };
        write!(expr, "{{{}{comma}}}", self.count).ok()?;
        Some(expr)
    }
}

pub(super) fn som(nfa: &[u8], pc: usize, width: u32, relative: bool) -> Option<String> {
    let p = read(nfa, false, false)?;
    if p.pc != pc || p.count != width {
        return None;
    }
    // A DOT that accepts every byte can never escape. The compiler
    // omits the restart bit even for a sliding window over that run.
    let sliding = p.unbounded && (p.restart || !p.class.contains(&false));
    if (relative && !sliding) || (!relative && p.restart) {
        return None;
    }
    p.expression(relative)
}

// With REPORT_CHAIN the external report handles exhaustion, so the
// puff itself must be finite, non-restarting and non-exhausting.
pub(super) fn triggered(nfa: &[u8], pc: usize, width: u32) -> Option<[bool; 256]> {
    let p = read(nfa, false, true)?;
    (p.pc == pc && p.count == width && !p.restart && !p.unbounded).then_some(p.class)
}

fn read(nfa: &[u8], once: bool, chained: bool) -> Option<Puff> {
    if nfa.len() != NFA_LEN {
        return None;
    }
    let m = &nfa[64..];
    let kilo = &m[64..128];
    let counter = &m[128..152];
    let puff = &m[164..176];
    let count = u32_at(puff, 0)?;
    if !(1..=32767).contains(&count)
        || puff[4] > 1
        || puff[5] != u8::from(once)
        || kilo[24] > 1
        || (kilo[24] == 1 && puff[4] != 1)
    {
        return None;
    }
    let unbounded = puff[4] == 1;
    let restart = kilo[24] == 1;
    let max = count + 1;
    let size = if max < 256 { 1 } else { 2 };
    let dead = if unbounded { u64::MAX } else { u64::from(max) };
    // A chained puff has an empty ordinary top range.
    // Check the sentinel records and the counter bounds used for
    // stopping and for packing an incomplete run between writes.
    if u32_at(nfa, 0)? != 0
        || u32_at(nfa, 4)? as usize != NFA_LEN
        || nfa[8] != MPV_NFA
        || nfa[9..20] != [0; 11]
        || u32_at(nfa, 20)? != count
        || u32_at(nfa, 24)? != 61
        || u32_at(nfa, 28)? != size + 1
        || u32_at(nfa, 32)? != 0
        || u32_at(nfa, 36)? != count
        || u32_at(nfa, 40)? != 0
        || [1, 1, 1, 40, 60, 56, size, u32::from(chained), 1]
            .iter()
            .enumerate()
            .any(|(i, &v)| u32_at(m, 4 * i) != Some(v))
        || u32_at(kilo, 0)? != 32
        || u32_at(kilo, 4)? != 1
        || u32_at(kilo, 8)? != 164
        || kilo[16..24] != dead.to_le_bytes()
        || counter[..8] != u64::from(max).to_le_bytes()
        || u32_at(counter, 8)? != size
        || u32_at(counter, 12)? != 32
        || u32_at(counter, 16)? != 0
        || u32_at(counter, 20)? != 1
        || m[152..164] != SENTINEL
        || m[176..] != SENTINEL
    {
        return None;
    }
    Some(Puff {
        pc: u32_at(puff, 8)? as usize,
        count,
        restart,
        unbounded,
        class: reach(kilo)?,
    })
}

fn reach(kilo: &[u8]) -> Option<[bool; 256]> {
    let mask = &kilo[32..64];
    // mpvcompile.cpp builds Shufti and Truffle on the complement.
    // Both masks encode escapes, including for non-ASCII input.
    let class = match kilo[25] {
        0 => [true; 256],                                        // DOT
        1 => std::array::from_fn(|b| b != usize::from(mask[0])), // VERM
        2 => std::array::from_fn(|b| mask[b & 15] & mask[16 + (b >> 4)] == 0),
        3 => {
            std::array::from_fn(|b| mask[(b & 15) + ((b & 128) >> 3)] & (1 << ((b >> 4) & 7)) == 0)
        }
        4 => std::array::from_fn(|b| b == usize::from(mask[0])), // NVERM
        _ => return None,
    };
    class.contains(&true).then_some(class)
}
