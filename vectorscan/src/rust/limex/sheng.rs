// Copyright (c) 2015-2020, Intel Corporation
// Copyright (c) 2020-2023, VectorCamp PC
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Sheng 16-, 32- and 64-state DFAs (src/nfa/shengcompile.cpp, sheng_impl.h).
//! Each input byte selects one shuffle mask. Each lane in that mask is
//! the successor of one state, with the accept flag above the state ID.
//! Small Sheng16 machines only need the low eight lanes. Sheng32 and
//! Sheng64 store 64-byte rows for wide table lookups.

use super::{
    accel::{Accel, MIN_LEN},
    dfa::{outgoing, successor},
    Limex,
};
use regex_syntax::hir::{Hir, HirKind};
use std::mem::{size_of, size_of_val};

const WIDTH: usize = 16;
#[derive(Clone, Debug)]
pub struct Sheng {
    masks: Box<[u8]>,
    accept: u8,
    last: u8,
    reports: Box<[Box<[u32]>]>,
    start: u8,
    small_write: u8,
}

fn has_branches(hir: &Hir) -> bool {
    matches!(hir.kind(), HirKind::Alternation(_)) || hir.kind().subs().iter().any(has_branches)
}

impl Sheng {
    pub(super) fn order_step(&mut self, id: u8, b: u8, delayed: bool, short: u8) -> u8 {
        let pos = usize::from(b.min(self.last)) * usize::from(self.accept) + usize::from(id);
        let next = self.masks[pos] & (self.accept - 1);
        let row = &mut self.reports[usize::from(next)];
        if delayed && row.as_ref() == [0, 1] {
            row.swap(0, 1);
            self.small_write = short;
        }
        next
    }

    pub(in crate::rust) fn width(&self) -> u8 {
        self.accept
    }

    pub(in crate::rust) fn reports(&self) -> &[Box<[u32]>] {
        &self.reports
    }

    // Store destination IDs without ISA padding, accelerators or flag bits.
    pub(in crate::rust) fn write_rows(&self, out: &mut Vec<u8>) {
        let stride = self.masks.len() / (usize::from(self.last) + 1);
        for state in 0..self.states() {
            for byte in 0..=u8::MAX {
                let pos = usize::from(byte.min(self.last)) * stride + state;
                out.push(self.masks[pos] & (self.accept - 1));
            }
        }
    }

    pub(super) fn compile(nfa: &Limex, patterns: &[(&Hir, bool)], exact: bool) -> Option<Self> {
        if let Some(dfa) = Self::determinize(nfa, None) {
            return Some(dfa);
        }

        // Common suffixes can make a large alternation fit a shuffle
        // register. Only the assertion-free single-report case has a
        // direct mapping to structural NFAGraph. Keep all other graphs
        // on the original position machine.
        let [(hir, _)] = patterns else { return None };
        if !exact || !hir.properties().minimum_len().is_some_and(|n| n > 0) || !has_branches(hir) {
            return None;
        }
        let mut graph = crate::graph::build::from_hir(hir)?;
        if graph.vertex_count() > 68 || graph.edge_count() > 256 {
            return None;
        }
        graph.reduce_equivalences();
        graph.remove_redundancy();
        graph.remove_edge_redundancy();
        if graph.vertex_count() >= nfa.positions() + 4 {
            return None;
        }
        let (reduced, accepts) = super::queue::QueueProgram::compile(&graph, 64)?.floating()?;
        let dfa = Self::determinize(&reduced, Some(accepts))?;
        dfa.equivalent(nfa).then_some(dfa)
    }

    // Verify all reachable pairs, not just the sample strings that led
    // to a merge. Abandon reduction if the product exceeds our budget.
    fn equivalent(&self, nfa: &Limex) -> bool {
        // Only the 8- and 16-lane position machines use this check.
        let stride = usize::from(self.accept);
        let mut pairs = vec![(0u64, 0usize)];
        let mut hits = Vec::new();
        let mut i = 0;
        while i < pairs.len() {
            let (bits, id) = pairs[i];
            i += 1;
            hits.clear();
            let next = outgoing(nfa, bits, &mut hits);
            if hits.as_slice() != self.reports[id].as_ref() {
                return false;
            }
            for byte in 0..=255u8 {
                let row = &self.masks[usize::from(byte.min(self.last)) * stride..];
                let successor = successor(nfa, next, byte as usize);
                let pair = (successor, row[id] as usize & (stride - 1));
                if !pairs.contains(&pair) {
                    if pairs.len() == 128 {
                        return false;
                    }
                    pairs.push(pair);
                }
            }
        }
        true
    }

    fn determinize(nfa: &Limex, accepts: Option<u64>) -> Option<Self> {
        // One-word graphs already have exact byte classes. Determinize
        // once per distinct reach, then expand only the lanes we use.
        let mut columns = [[0u8; WIDTH]; 256];
        let roots = nfa
            .starts
            .iter()
            .flatten()
            .fold(nfa.first, |bits, &(_, r)| bits | r);
        let mut subsets = [0u64; WIDTH];
        let mut count = 1;
        let mut reports = Vec::new();
        while reports.len() < count {
            let state = reports.len();
            let bits = subsets[state];
            let mut hits = Vec::new();
            let next = if let Some(accepts) = accepts {
                // The queue uses bits 0 and 1 for start and startDs.
                let live = (bits << 2) | 2;
                if live & accepts != 0 {
                    hits.push(0);
                }
                outgoing(nfa, live, &mut hits)
            } else {
                outgoing(nfa, bits, &mut hits)
            };
            reports.push(hits.into_boxed_slice());
            for (mask, &reach) in columns.iter_mut().zip(&nfa.reach_table) {
                let dest = if accepts.is_some() {
                    (next & reach) >> 2
                } else {
                    (next | roots) & reach
                };
                let id = if let Some(i) = subsets[..count].iter().position(|&s| s == dest) {
                    i
                } else {
                    if count == WIDTH {
                        return None;
                    }
                    subsets[count] = dest;
                    count += 1;
                    count - 1
                };
                mask[state] = id as u8;
            }
        }
        let stride = if count <= 8 { 8 } else { WIDTH };
        let mut masks = vec![0; stride * 256].into_boxed_slice();
        for (row, &code) in masks
            .chunks_exact_mut(stride)
            .zip(&nfa.reach_maps[nfa.words[0].reach_map as usize])
        {
            row.copy_from_slice(&columns[code as usize][..stride]);
        }
        Some(Self::finish(masks, reports, 0, stride as u8))
    }

    fn finish(mut masks: Box<[u8]>, reports: Vec<Box<[u32]>>, start: u8, accept: u8) -> Self {
        let stride = masks.len() / 256;
        for mask in masks.chunks_exact_mut(stride) {
            for id in &mut mask[..reports.len()] {
                if !reports[*id as usize].is_empty() {
                    *id |= accept;
                }
            }
            if accept == 32 {
                mask.copy_within(..32, 32);
            }
        }
        // Many alphabets have a single transition row for every byte
        // above the last ASCII class. Retain just the first such row.
        let mut last = 255usize;
        while last > 0
            && masks[(last - 1) * stride..last * stride]
                == masks[last * stride..(last + 1) * stride]
        {
            last -= 1;
        }
        if last < 255 {
            let mut rows = masks.into_vec();
            rows.truncate((last + 1) * stride);
            masks = rows.into_boxed_slice();
        }
        Self {
            masks,
            last: last as u8,
            accept,
            reports: reports.into_boxed_slice(),
            start,
            small_write: 0,
        }
    }

    pub fn states(&self) -> usize {
        self.reports.len()
    }

    pub fn bytes(&self) -> usize {
        size_of::<Self>()
            + size_of_val(&*self.masks)
            + size_of_val(&*self.reports)
            + self
                .reports
                .iter()
                .map(|r| size_of_val(&**r))
                .sum::<usize>()
    }

    // Run a batch without callbacks. Retain the OR of accept bits, since
    // an intermediate state can accept even if the last state does not.
    // If there was any hit, replay these eight bytes with exact reporting.
    #[inline]
    fn batch<const STRIDE: usize, const SHENG_ACCEPT: u8>(&self, state: u8, buf: &[u8; 8]) -> u8 {
        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("neon") {
            // SAFETY: NEON is available and rows have STRIDE readable bytes. The
            // dispatch below pairs 8/16 lanes with stride 8/16, 32/64 with 64.
            unsafe {
                use std::arch::aarch64::*;
                let mut cur = vdupq_n_u8(state);
                let mut flags = vdupq_n_u8(0);
                for &b in buf {
                    let row = &self.masks[usize::from(b.min(self.last)) * STRIDE..][..STRIDE];
                    let table = row.as_ptr();
                    cur = match SHENG_ACCEPT {
                        8 => vqtbl1q_u8(vcombine_u8(vld1_u8(table), vdup_n_u8(0)), cur),
                        16 => vqtbl1q_u8(vld1q_u8(table), cur),
                        32 => {
                            vqtbl2q_u8(uint8x16x2_t(vld1q_u8(table), vld1q_u8(table.add(16))), cur)
                        }
                        _ => vqtbl4q_u8(
                            uint8x16x4_t(
                                vld1q_u8(table),
                                vld1q_u8(table.add(16)),
                                vld1q_u8(table.add(32)),
                                vld1q_u8(table.add(48)),
                            ),
                            cur,
                        ),
                    };
                    flags = vorrq_u8(flags, cur);
                }
                return vgetq_lane_u8::<0>(cur) | (vgetq_lane_u8::<0>(flags) & SHENG_ACCEPT);
            }
        }
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        if STRIDE <= 16 && std::arch::is_x86_feature_detected!("ssse3") {
            // SAFETY: SSSE3 is available. Each load reads exactly one row.
            unsafe {
                #[cfg(target_arch = "x86")]
                use std::arch::x86::*;
                #[cfg(target_arch = "x86_64")]
                use std::arch::x86_64::*;
                let mut cur = _mm_set1_epi8(state as i8);
                let mut flags = _mm_setzero_si128();
                for &b in buf {
                    let row = self.masks[usize::from(b.min(self.last)) * STRIDE..][..STRIDE]
                        .as_ptr()
                        .cast();
                    let mask = if STRIDE == 8 {
                        _mm_loadl_epi64(row)
                    } else {
                        _mm_loadu_si128(row)
                    };
                    cur = _mm_shuffle_epi8(mask, cur);
                    flags = _mm_or_si128(flags, cur);
                }
                return _mm_cvtsi128_si32(cur) as u8
                    | (_mm_cvtsi128_si32(flags) as u8 & SHENG_ACCEPT);
            }
        }
        let mut cur = state;
        for &b in buf {
            cur = self.masks[usize::from(b.min(self.last)) * STRIDE + cur as usize];
            if cur & SHENG_ACCEPT != 0 {
                break;
            }
        }
        cur
    }

    pub(super) fn execute(
        &self,
        id: &mut u8,
        data: &[u8],
        accel: Option<&Accel>,
        report: impl FnMut(u32, usize) -> bool,
    ) -> (usize, bool) {
        match self.accept {
            8 => self.execute_width::<8, 8>(id, data, accel, report),
            16 => self.execute_width::<16, 16>(id, data, accel, report),
            32 => self.execute_width::<64, 32>(id, data, accel, report),
            64 => self.execute_width::<64, 64>(id, data, accel, report),
            _ => unreachable!(),
        }
    }

    fn execute_width<const STRIDE: usize, const SHENG_ACCEPT: u8>(
        &self,
        id: &mut u8,
        data: &[u8],
        accel: Option<&Accel>,
        mut report: impl FnMut(u32, usize) -> bool,
    ) -> (usize, bool) {
        let mut i = 0;
        let mut accel_at = 0;
        let mut batch_at = 0;
        while i < data.len() {
            if i >= batch_at && data.len() - i >= 8 {
                if *id == self.start && i >= accel_at && data.len() - i >= MIN_LEN {
                    if let Some(accel) = accel {
                        let skipped = accel.skip(data, i, &mut accel_at);
                        if skipped != 0 {
                            i += skipped;
                            continue;
                        }
                    }
                }
                let buf: &[u8; 8] = data[i..i + 8].try_into().unwrap();
                let next = self.batch::<STRIDE, SHENG_ACCEPT>(*id, buf);
                if next & SHENG_ACCEPT == 0 {
                    i += 8;
                    if next == *id && data.len() - i >= 64 && data[i..i + 8] == *buf {
                        i += super::flood::span(&data[i..], *buf);
                    }
                    *id = next;
                    continue;
                }
                batch_at = i + 8;
            }
            let next = self.masks[usize::from(data[i].min(self.last)) * STRIDE + *id as usize];
            *id = next & (SHENG_ACCEPT - 1);
            i += 1;
            if next & SHENG_ACCEPT != 0 {
                // A batch with a hit needs a second pass to deliver reports
                // in order. Wait for one quiet batch before speculating again.
                batch_at = i + 8;
                let row = &self.reports[*id as usize];
                // A native short block uses the direct small-write DFA.
                // It always emits this pair in source order.
                let row: &[u32] = if data.len() < usize::from(self.small_write) && row.len() == 2 {
                    &[0, 1]
                } else {
                    row
                };
                for &r in row {
                    if report(r, i) {
                        return (i, true);
                    }
                }
            }
        }
        (i, false)
    }
}

// Shared by the native database reader and unit/internal/sheng.cpp.
impl Sheng {
    pub fn from_raw(
        remap: &[u8; 256],
        alpha: usize,
        rows: &[u8],
        reports: Vec<Box<[u32]>>,
        start: u8,
        width: u8,
    ) -> Option<Self> {
        let count = reports.len();
        if !matches!(width, 16 | 32 | 64)
            || !(1..=width as usize).contains(&count)
            || start as usize >= count
            || alpha.checked_mul(count)? != rows.len()
            || rows.iter().any(|&q| q as usize >= count)
        {
            return None;
        }
        let stride = if width == 16 { 16 } else { 64 };
        let mut masks = vec![0; stride * 256].into_boxed_slice();
        for (mask, &column) in masks.chunks_exact_mut(stride).zip(remap) {
            if column as usize >= alpha {
                return None;
            }
            for (q, dest) in mask[..count].iter_mut().enumerate() {
                *dest = rows[q * alpha + column as usize];
            }
        }
        Some(Self::finish(masks, reports, start, width))
    }
    pub fn start(&self) -> u8 {
        self.start
    }
    pub fn run(
        &self,
        state: &mut u8,
        data: &[u8],
        report: impl FnMut(u32, usize) -> bool,
    ) -> (usize, bool) {
        self.execute(state, data, None, report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dense_accepts_resume_at_the_right_state_after_a_quiet_span() {
        let mut remap = [0; 256];
        remap[b'a' as usize] = 1;
        let data = b"aaaaaaaaaa..................aaaaaa..............aaa";
        for width in [16, 32, 64] {
            let table = Sheng::from_raw(
                &remap,
                2,
                &[0, 1, 0, 2, 0, 1],
                vec![Box::new([]), Box::new([7]), Box::new([11, 13])],
                0,
                width,
            )
            .unwrap();
            let mut expected = Vec::new();
            for (start, len) in [(0, 10), (28, 6), (48, 3)] {
                for i in 1..=len {
                    if i % 2 == 1 {
                        expected.push((7, start + i));
                    } else {
                        expected.extend([(11, start + i), (13, start + i)]);
                    }
                }
            }
            for stop in 1..=expected.len() {
                let mut hits = Vec::new();
                let mut id = table.start();
                let result = table.run(&mut id, data, |report, end| {
                    hits.push((report, end));
                    hits.len() == stop
                });
                let (report, end) = expected[stop - 1];
                assert_eq!(result, (end, true));
                assert_eq!(id, if report == 7 { 1 } else { 2 });
                assert_eq!(hits, &expected[..stop]);
            }
        }
    }

    #[test]
    fn compressed_shuffle_rows_keep_all_byte_transitions() {
        for high in [0u8, 1, 7, 80, 128, 254, 255] {
            let mut masks = vec![0u8; 256 * 8];
            masks[high as usize * 8..][..8].fill(1);
            let sheng = Sheng::finish(
                masks.into_boxed_slice(),
                vec![Box::new([]), Box::new([5])],
                0,
                8,
            );
            assert_eq!(sheng.last, high.saturating_add(1));
            let data: Vec<_> = (0..=255u8).collect();
            let mut hits = Vec::new();
            let mut q = 0;
            assert_eq!(
                sheng.execute(&mut q, &data, None, |id, end| {
                    hits.push((id, end));
                    false
                }),
                (256, false)
            );
            assert_eq!(hits, [(5, high as usize + 1)]);
        }
    }
}
