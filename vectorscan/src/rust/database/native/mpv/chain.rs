// Copyright (c) 2015-2020 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! A floating literal matcher or a DFA in outfix queue one sends
//! REPORT_CHAIN to a single MPV kilopuff in queue zero. Fold the two
//! into a bounded McClellan DFA at import time, so the runtime needs
//! neither native queues nor counters.

mod literal;

use super::super::super::outfix::{
    self,
    word::{WordTable, ACCEPT, MASK},
};
use super::super::{
    mcsheng::{self, Machine},
    sheng,
};
use super::{direct, read, u32_at, CompiledDatabase, Puff, ScanMode, NFA_LEN, ROSE_HEADER};
use std::collections::HashMap;

const REPORT: usize = 512;
const CATCH_UP_MPV: u8 = 21;
const REPORT_CHAIN: u8 = 30;
const MQE_TOP_FIRST: u32 = 4;

pub(in crate::rust::database::native) fn decode(
    code: &[u8],
    mode: ScanMode,
) -> Option<CompiledDatabase> {
    let h = code.get(..ROSE_HEADER)?;
    if h[5] == 0 {
        return literal::decode(code, mode);
    }
    let once = h[6] == 1;
    let keys = u32::from(once);
    let state = 2 + keys;
    let info = u32_at(h, 236)? as usize;
    let init = u32_at(h, 464)? as usize;
    let index = u32_at(h, 132)? as usize;
    // Full Rose with one leaf, no literal tables, no SOM, no history
    // or EOD actions and exactly two programs. Only the DFA is live
    // in the initial stream scatter; block mode starts it explicitly.
    let scatter = code.get(init..)?;
    if h[..6] != [0, 1, 0, 1, 0, 1]
        || h[6] > 1
        || h[7] != 0
        || u32_at(h, 16)? != 0
        || u32_at(h, 20)? != keys
        || h[24..48] != [0; 24]
        || h[52..60] != [0; 8]
        || h[64..80] != [0; 16]
        || h[84..112] != [0; 28]
        || h[112..124] != [255; 12]
        || h[124..132] != [0; 8]
        || index != if once { 580 } else { 564 }
        || u32_at(h, 136)? != 2
        || h[140..148] != [0; 8]
        || u32_at(h, 148)? != 2
        || u32_at(h, 152)? != 0
        || u32_at(h, 156)? != 2
        || h[164..172] != [0; 8]
        || h[176..200] != [0; 24]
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
        // RoseStateOffsets. The only stored bits are the active
        // leaf array and the optional exhaustion key.
        || [2,2,keys,state,0,state,0,1,1,2,0,2,2,2,0,2,0,0,0,0,0,state]
            .iter().enumerate().any(|(i,&n)|u32_at(h,284+4*i)!=Some(n))
        || h[376..396] != [0; 20]
        || u32_at(h, 396)? != 1
        || u32_at(h, 400)? != 2
        || u32_at(h, 404)? != 2
        || u32_at(h, 408)? != u32::MAX
        || h[412..460] != [0; 48]
        || u32_at(h, 460)? != 1
        || !info.is_multiple_of(8)
        || scatter.len() != 8
        || u32_at(scatter, 0)? != 1
        || u32_at(scatter, 4)? != if mode == ScanMode::BLOCK { 0 } else { 2 }
    {
        return None;
    }

    let q = code.get(info..init)?.get(..40)?;
    let offset = u32_at(q, 0)? as usize;
    let next = u32_at(q, 20)? as usize;
    let end = info.checked_sub(8 * usize::from(once))?;
    let region = code.get(offset..next)?;
    let nfa = code.get(next..end)?;
    let n = region.get(..NFA_LEN)?;
    let puff = read(n, false, true)?;
    let tail_state = state + u32_at(n, 28)?;
    let scratch = u32_at(nfa, 24)?;
    let aligned = if scratch == 1 { 61 } else { 62 };
    let prefix = u32_at(nfa, 36)?;
    let min = prefix.checked_add(puff.count)?;
    if init != (info + 40).next_multiple_of(64)
        || offset != (index + 8).next_multiple_of(64)
        || region.len() != NFA_LEN.next_multiple_of(64)
        || puff.restart
        || puff.pc != REPORT
        || u32_at(q, 4)? != state
        || u32_at(q, 8)? != 0
        || u32_at(q, 12)? as usize != if once { end } else { 0 }
        || (once && code.get(end..info)? != [0, 0, 0, 0, 255, 255, 255, 255])
        || q[16..19] != [0; 3]
        || u32_at(q, 24)? != tail_state
        || u32_at(q, 28)? != aligned
        || q[32..39] != [0; 7]
        || u32_at(nfa, 0)? != 0
        || u32_at(nfa, 4)? as usize != nfa.len()
        || nfa[9..16] != [0, 1, 0, 0, 0, 0, 0]
        || u32_at(nfa, 16)? != 1
        || u32_at(nfa, 40)? != 0
        || prefix == 0
        || (u32_at(nfa, 32)? != 0 && u32_at(nfa, 32)? < prefix)
        || u32_at(h, 80)? != scratch.checked_add(aligned)?
        || u32_at(h, 372)? != tail_state.checked_add(u32_at(nfa, 28)?)?
        || u32_at(h, 200)? != min
        || u32_at(h, 204)? != min
    {
        return None;
    }

    // CATCH_UP_MPV is a no-op here, since there is only one counter
    // and the translated table consumes its input in order.
    let pc = index - 20;
    let p = code.get(REPORT + 8..pc)?;
    let (id, bytes) = direct(p, once)?;
    if code[REPORT] != CATCH_UP_MPV
        || p.len() != bytes + 8
        || u32_at(code, index)? as usize != REPORT
        || u32_at(code, index + 4)? as usize != pc
    {
        return None;
    }
    let chain = Chain {
        can_overlap: trigger(code, pc, &puff, once)?,
        once,
        states: u32_at(nfa, 20)? as usize,
        puff,
        min,
    };
    let table = if matches!(nfa[8], 17 | 21 | 22) {
        let d = sheng::chained(nfa, pc)?;
        chain.product(d.start, &d.columns, |q, b| d.edge(q, b))?
    } else {
        let d = mcsheng::chained(code, next, nfa, pc)?;
        let remap = 64 + if matches!(nfa[8], 6 | 7) { 36 } else { 37 };
        let columns = nfa.get(remap..remap + 256)?.try_into().ok()?;
        match d {
            Machine::Byte(d) => {
                chain.product(d.start as usize, columns, |q, b| d.imported_edge(q, b))?
            }
            Machine::Word(d) => {
                chain.product(d.start as usize, columns, |q, b| d.imported_edge(q, b))?
            }
        }
    };
    outfix::standalone_mc16(mode, table, id, once, Vec::new())
}

// The only legal trigger targets the first kilopuff and immediately
// ends. Overlapping TOPs can keep the earliest start only when the
// queue never replaces it and later starts cannot add a new report.
fn trigger(code: &[u8], pc: usize, puff: &Puff, once: bool) -> Option<bool> {
    let p = code.get(pc..)?.get(..20)?;
    let squash = u32_at(p, 8)?;
    if p[0] != REPORT_CHAIN
        || u32_at(p, 4)? != MQE_TOP_FIRST
        || (squash != 0 && squash != puff.count)
        || u32_at(p, 12)? != 0
        || p[16] != 0
    {
        return None;
    }
    Some(squash == 0 && (puff.unbounded || once))
}

struct Chain {
    puff: Puff,
    can_overlap: bool,
    once: bool,
    states: usize,
    min: u32,
}

impl Chain {
    fn product(
        &self,
        start: usize,
        columns: &[u8; 256],
        edge: impl Fn(usize, u8) -> (usize, bool),
    ) -> Option<WordTable> {
        // Only bytes equivalent in both machines can share a column.
        let mut map = [None; 512];
        let mut bytes = Vec::new();
        let mut remap = [0; 256];
        for (b, col) in remap.iter_mut().enumerate() {
            let class = 2 * usize::from(columns[b]) + usize::from(self.puff.class[b]);
            *col = *map[class].get_or_insert_with(|| {
                let index = bytes.len() as u8;
                bytes.push(b as u8);
                index
            });
        }
        let stride = bytes.len().max(2).next_power_of_two();
        let shift = stride.ilog2() as u8;
        // State 0 is reserved for the dead row. Bound the number of
        // product states and the table size (at most 2 MiB) separately.
        let limit = (usize::from(MASK) + 1).min((1 << 20) / stride);
        // At least one idle state and every progress value must
        // be reachable for a complete run.
        if self.puff.count as usize + 3 > limit {
            return None;
        }
        // While a TOP is active we can forget the DFA state if all
        // escapes have the same effect from every live state. Prove
        // that a TOP and all in-class transitions keep the DFA live.
        // This avoids multiplying a large multiline DFA by the run
        // length. Without that proof, retain the full product.
        let merge = self.can_overlap
            && start != 0
            && self.states <= limit
            && (0..self.states).all(|q| {
                bytes.iter().all(|&b| {
                    let (dst, top) = edge(q, b);
                    let member = self.puff.class[usize::from(b)];
                    if dst == 0 && (top || (q != 0 && member)) {
                        return false;
                    }
                    q == 0 || member || (dst, top) == edge(start, b)
                })
            });
        let mut rows = vec![0; stride];
        let mut states = vec![(0, 0, 0), (start, 0, 0u32)];
        let mut ids = HashMap::from([((start, 0u16), 1u16)]);
        let threshold = self.puff.count as u16 + 1;
        // Breadth-first discovery also checks the minimum reported
        // width against the fields used to skip short native scans.
        let mut first = None;
        let mut q = 1;
        while q < states.len() {
            let (src, run, depth) = states[q];
            if self.once && run == threshold {
                // No state is observable after exhaustion.
                q += 1;
                rows.resize(q * stride, 0);
                continue;
            }
            for &b in &bytes {
                let (dst, top) = edge(src, b);
                // A run is idle (0) or one plus its length. A TOP
                // arrives *after* consumption of the triggering byte.
                let mut r = if run == 0 || !self.puff.class[usize::from(b)] {
                    0
                } else if run < threshold {
                    run + 1
                } else if self.puff.unbounded {
                    run
                } else {
                    0
                };
                if top {
                    if r == 0 {
                        r = 1;
                    } else if !self.can_overlap {
                        // roseHandleChainMatch can coalesce queued TOPs.
                        // Only allow that when every earlier TOP within
                        // the squash distance has already failed.
                        return None;
                    }
                    // Without squashing, handleTopN ignores a TOP for
                    // a live kilopuff. Keeping the earliest start is
                    // exact for unbounded and single-match reports.
                }
                if r == threshold {
                    first.get_or_insert(depth + 1);
                }
                let dst = if merge && r != 0 { start } else { dst };
                let id = if let Some(&v) = ids.get(&(dst, r)) {
                    v
                } else {
                    if states.len() >= limit {
                        return None;
                    }
                    let v = states.len() as u16;
                    ids.insert((dst, r), v);
                    states.push((dst, r, depth + 1));
                    v
                };
                rows.push(if r == threshold { id | ACCEPT } else { id });
            }
            q += 1;
            rows.resize(q * stride, 0);
        }
        if first != Some(self.min) {
            return None;
        }
        WordTable::new(remap, shift, 1, rows, Vec::new(), false)
    }
}
