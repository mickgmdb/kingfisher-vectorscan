// Copyright (c) 2015-2020 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Single-queue Rose with one floating literal group. Every confirmation
//! invokes the same MPV trigger, possibly across a stream write boundary.

use super::super::super::{fdr, noodle};
use super::{
    direct, outfix, read, trigger, u32_at, Chain, CompiledDatabase, ScanMode, CATCH_UP_MPV,
    NFA_LEN, REPORT, ROSE_HEADER,
};
use std::collections::{HashMap, HashSet};

// The report and single-entry index fit in one cache line. The NFA
// and trigger program each start on the following cache line boundary.
const NFA: usize = REPORT + 64;
const TRIGGER: usize = NFA + NFA_LEN.next_multiple_of(64);
const FLOATING: usize = TRIGGER + 64;

pub(super) fn decode(code: &[u8], mode: ScanMode) -> Option<CompiledDatabase> {
    let h = code.get(..ROSE_HEADER)?;
    let once = h[6] == 1;
    let keys = u32::from(once);
    let index = u32_at(h, 132)? as usize;
    let width = u32_at(h, 116)?;
    let count = u32_at(h, 388)? as usize;
    let info = u32_at(h, 236)? as usize;
    let init = u32_at(h, 464)? as usize;
    if !(1..=8).contains(&width) || !(1..=256).contains(&count) {
        return None;
    }
    let history = if mode == ScanMode::BLOCK {
        0
    } else {
        width - 1
    };
    let key = 3 + history;
    let state = key + keys;
    // No anchored, delayed, small-block, long literal, boundary or
    // EOD programs. Group zero stays enabled for the whole scan.
    if h[..6] != [0, 0, 0, 1, 0, 0]
        || h[6] > 1
        || h[7] != 0
        || u32_at(h, 16)? != history
        || u32_at(h, 20)? != keys
        || h[24..48] != [0; 24]
        || h[52..60] != [0; 8]
        || h[64..80] != [0; 16]
        || u32_at(h, 80)? != 61
        || h[84..96] != [0; 12]
        || u32_at(h, 96)? as usize != FLOATING
        || h[100..112] != [0; 12]
        || u32_at(h, 112)? != u32::MAX
        || u32_at(h, 120)? != u32::MAX
        || u32_at(h, 124)? != 0
        || u32_at(h, 128)? != u32::MAX
        || index != if once { 556 } else { 540 }
        || u32_at(h, 136)? != 1
        || h[140..148] != [0; 8]
        || u32_at(h, 148)? != 1
        || u32_at(h, 152)? != 0
        || u32_at(h, 156)? != 1
        || h[164..172] != [0; 8]
        || h[176..200] != [0; 24]
        || u32_at(h, 208)? != u32::MAX
        || h[212..220] != [0; 8]
        || u32_at(h, 220)? != u32::MAX
        || u32_at(h, 224)? != 0
        || u32_at(h, 232)? != width
        || h[240..248] != 1u64.to_le_bytes()
        || h[248..256] != 1u64.to_le_bytes()
        || u32_at(h, 256)? as usize != code.len()
        || u32_at(h, 260)? != 0
        || u32_at(h, 268)? != 0
        || h[276..284] != [0; 8]
        // RoseStateOffsets for history, group mask and optional key.
        || [3,key,keys,state,0,state,0,1,1,2,0,2,2,2,1,2,0,0,0,0,0,state]
            .iter().enumerate().any(|(i,&n)|u32_at(h,284+4*i)!=Some(n))
        || h[376..388] != [0; 12]
        || u32_at(h, 392)? != 0
        || u32_at(h, 396)? != 1
        || u32_at(h, 400)? != 1
        || u32_at(h, 404)? != 1
        || u32_at(h, 408)? != u32::MAX
        || h[412..460] != [0; 48]
        || u32_at(h, 460)? != 1
        || !info.is_multiple_of(8)
        || code.get(init..)? != 1u64.to_le_bytes()
    {
        return None;
    }
    let q = code.get(info..init)?.get(..20)?;
    let end = info.checked_sub(8 * usize::from(once))?;
    let nfa = code.get(NFA..NFA + NFA_LEN)?;
    let puff = read(nfa, false, true)?;
    let min = width + puff.count;
    let p = code.get(REPORT + 8..index)?;
    let (id, bytes) = direct(p, once)?;
    if init != (info + 20).next_multiple_of(64)
        || u32_at(q, 0)? as usize != NFA
        || u32_at(q, 4)? != state
        || u32_at(q, 8)? != 0
        || u32_at(q, 12)? as usize != if once { end } else { 0 }
        || (once && code.get(end..info)? != [0, 0, 0, 0, 255, 255, 255, 255])
        || q[16..19] != [0; 3]
        || u32_at(h, 372)? != state + u32_at(nfa, 28)?
        || u32_at(h, 200)? != min
        || u32_at(h, 204)? != min
        || puff.restart
        || puff.pc != REPORT
        || code[REPORT] != CATCH_UP_MPV
        || p.len() != bytes + 4
        || u32_at(code, index)? as usize != REPORT
    {
        return None;
    }
    let prefix = Prefix::read(code.get(FLOATING..end)?, count, width as usize)?;
    let chain = Chain {
        can_overlap: trigger(code, TRIGGER, &puff, once)?,
        once,
        states: prefix.states,
        puff,
        min,
    };
    // Only equality matters when remapping the at most 256 byte masks.
    let mut alphabet = HashMap::new();
    let columns = prefix.masks.map(|mask| {
        let next = alphabet.len() as u8;
        *alphabet.entry(mask).or_insert(next)
    });
    let table = chain.product(prefix.start, &columns, |q, b| prefix.edge(q, b))?;
    outfix::standalone_mc16(mode, table, id, once, Vec::new())
}

struct Prefix {
    masks: [usize; 256],
    states: usize,
    start: usize,
    last: usize,
}

impl Prefix {
    // Shift-And. Bit i in each word means its first i bytes matched
    // immediately before this byte. Start each word at every offset.
    fn edge(&self, q: usize, b: u8) -> (usize, bool) {
        let matched = q & self.masks[usize::from(b)];
        (
            self.start | ((matched << 1) & (self.states - 1)),
            matched & self.last != 0,
        )
    }

    fn read(hwlm: &[u8], count: usize, width: usize) -> Option<Self> {
        let table = hwlm.get(256..)?;
        let fragments = match hwlm[0] {
            16 if table.len() == 32 => vec![noodle(table)?],
            12 if u32_at(table, 4)? as usize == table.len() => fdr::fragments(table, count)?,
            _ => return None,
        };
        if fragments.len() != count {
            return None;
        }
        let mut words = HashSet::new();
        for f in &fragments {
            if f.entry != TRIGGER
                || f.no_repeat
                || f.value.len() != width
                || !words.insert((f.value, f.mask))
            {
                return None;
            }
            f.check_mask(f.nocase.unwrap_or_else(|| f.mask.contains(&0xdf)))?;
        }
        // Collapse the words into independent byte classes only if every
        // combination of their masked symbols occurs. Otherwise keep one
        // bit range per word, so ab|cd cannot trigger on ad or cb.
        let mut size = 1usize;
        for i in 0..width {
            let symbols: HashSet<_> = fragments.iter().map(|f| (f.value[i], f.mask[i])).collect();
            size = size.checked_mul(symbols.len())?;
        }
        let separate = size != count;
        let bits = if separate { count * width } else { width };
        // Use the same limit on all platforms. Both the subset mask and
        // the number of possible subsets must fit in a 32-bit usize.
        if bits > 31 {
            return None;
        }
        let mut masks = [0usize; 256];
        let mut start = 0;
        for (word, f) in fragments.iter().enumerate() {
            let base = if separate { word * width } else { 0 };
            start |= 1 << base;
            for (i, (&b, &mask)) in f.value.iter().zip(f.mask).enumerate() {
                let bit = 1 << (base + i);
                masks[usize::from(b)] |= bit;
                masks[usize::from(b | !mask)] |= bit;
            }
        }
        Some(Self {
            masks,
            states: 1 << bits,
            start,
            last: start << (width - 1),
        })
    }
}
