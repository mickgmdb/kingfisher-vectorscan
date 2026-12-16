// Copyright (c) 2016-2020 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Read the single-outfix case from rose_internal.h, nfa_internal.h
//! and sheng_internal.h. No native memory is retained. The translated
//! transition matrix runs through the same Sheng scanner as a Rust DFA.

use super::{outfix_report, u32_at, CompiledDatabase, Flag, ScanMode, ROSE_HEADER};

pub(super) fn decode(code: &[u8], mode: ScanMode) -> Option<CompiledDatabase> {
    let h = code.get(..ROSE_HEADER)?;
    // One queue with straight-line reports and no other sources of matches.
    let programs = u32_at(h, 136)? as usize;
    let at_end = h[2] == 1;
    if h[4] != 2
        || h[2] > 1
        || h[5] != 0
        || h[7] != 0
        || h[24..44] != [0; 20]
        || u32_at(h, 44)? != u32::from(at_end)
        || h[88..112] != [0; 24]
        || !(1..=super::super::MAX_PATTERNS).contains(&programs)
        || programs > code.len() / 16
        || u32_at(h, 156)? != 1
        || h[176..184] != [0; 8]
        || (!at_end && u32_at(h, 184)? != 0)
        || h[188..200] != [0; 12]
        || u32_at(h, 256)? as usize != code.len()
        || h[376..400] != [0; 24]
        || u32_at(h, 400)? != 1
    {
        return None;
    }
    let info = u32_at(h, 236)? as usize;
    let entry = code.get(info..)?.get(..20)?;
    let offset = u32_at(entry, 0)? as usize;
    if !info.is_multiple_of(8) || offset < 512 || !offset.is_multiple_of(64) || entry[18] != 0 {
        return None;
    }
    let region = code.get(offset..info)?;
    let nfa = region.get(..u32_at(region, 4)? as usize)?;
    let body = nfa.get(64..)?;
    if (at_end || programs == 1) && matches!(nfa[8], 6 | 7 | 19 | 20 | 23 | 24) {
        return super::mcsheng::decode(code, offset, nfa, mode);
    }
    let Header {
        width,
        stride,
        count,
        start,
        aux,
        lists,
        accel,
        program,
        single,
        meta,
    } = header(nfa, at_end, programs, 0)?;
    if at_end {
        return decode_end(code, nfa, offset, mode, [width, count, start], meta);
    }
    // A list names Rose programs, not user IDs. Assign one dense
    // index per program and preserve the native ordering in each list.
    let mut indices = std::collections::HashMap::new();
    let mut exhaustion = std::collections::HashSet::new();
    let mut ids = Vec::new();
    let mut lists_by_state = Vec::with_capacity(count.into());
    let mut budget = code.len() / 4;
    let exhaustion_count = u32_at(h, 20)?;
    // Native mask lanes include destination flags. Use the auxiliary
    // entries as the authoritative set of accepting states and require
    // each edge to agree. Ignore acceleration hints after validation.
    let mut accepting = 0u64;
    let mut adjusted = false;
    for (q, record) in nfa.get(aux..lists)?.as_chunks::<16>().0.iter().enumerate() {
        let reports = u32_at(record, 0)? as usize;
        let hint = u32_at(record, 8)? as usize;
        if u32_at(record, 4)? != 0 || (hint != 0 && !(accel..nfa.len()).contains(&hint)) {
            return None;
        }
        if reports == 0 {
            lists_by_state.push(Box::<[u32]>::default());
            continue;
        }
        if reports < lists || !reports.is_multiple_of(4) {
            return None;
        }
        let list = nfa.get(reports..accel)?;
        let size = u32_at(list, 0)? as usize;
        if !(1..=programs).contains(&size) || size > (list.len() - 4) / 4 {
            return None;
        }
        budget = budget.checked_sub(size)?;
        let mut entries = Vec::with_capacity(size);
        for i in 0..size {
            let pc = u32_at(list, 4 + i * 4)?;
            if (single && pc != program) || (pc as usize) < ROSE_HEADER || pc % 8 != 0 {
                return None;
            }
            let index = *match indices.entry(pc) {
                std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::hash_map::Entry::Vacant(e) => {
                    let instructions = code.get(pc as usize..offset)?;
                    let (r, shift) = outfix_report(instructions, single)?;
                    adjusted |= shift;
                    let once = r.flags.contains(Flag::SINGLEMATCH);
                    if r.flags.contains(Flag::SOM_LEFTMOST)
                        || instructions.get(r.bytes)? != &0
                        || ids.len() >= programs
                    {
                        return None;
                    }
                    if let Some(key) = r.exhaustion {
                        if key >= exhaustion_count || !exhaustion.insert(key) {
                            return None;
                        }
                    }
                    let index = ids.len() as u32;
                    ids.push((r.id, once));
                    e.insert(index)
                }
            };
            entries.push(index);
        }
        lists_by_state.push(entries.into_boxed_slice());
        accepting |= 1 << q;
    }
    if ids.len() != programs
        || exhaustion.len() != exhaustion_count as usize
        || h[6] != u8::from(exhaustion.len() == programs)
    {
        return None;
    }
    let rows = rows(body, stride, width, count, accepting)?;
    if single {
        let (id, once) = ids[0];
        if adjusted {
            use super::super::outfix::{sheng_end, EndReports};
            let end = EndReports {
                id,
                line: accepting,
                current: 0,
                previous: 0,
            };
            return sheng_end(mode, [width, count, start], once, end, &rows);
        }
        super::super::standalone_sheng(mode, [width, count, start], once, id, accepting, &rows)
    } else {
        super::super::sheng_lists(mode, width, start, ids, lists_by_state, &rows)
    }
}

struct Header<'a> {
    width: u8,
    stride: usize,
    count: u8,
    start: u8,
    aux: usize,
    lists: usize,
    accel: usize,
    program: u32,
    single: bool,
    meta: &'a [u8],
}

fn header(nfa: &[u8], at_end: bool, programs: usize, queue: u32) -> Option<Header<'_>> {
    let body = nfa.get(64..)?;
    // Sheng32 repeats its low 32 lanes, Sheng64 uses all of them.
    let (width, stride) = match nfa[8] {
        17 => (16u8, 16usize),
        21 => (32, 64),
        22 => (64, 64),
        _ => return None,
    };
    let meta = body.get(256 * stride..)?.get(..24)?;
    let count = meta[16];
    let start = meta[17] & (width - 1);
    let aux = u32_at(meta, 4)? as usize;
    let lists = u32_at(meta, 8)? as usize;
    let accel = u32_at(meta, 12)? as usize;
    let program = u32_at(meta, 20)?;
    let single = meta[19] & 1 != 0;
    if u32_at(nfa, 0)? != u32::from(at_end)
        || u32_at(nfa, 16)? != queue
        || u32_at(nfa, 20)? != u32::from(count)
        || u32_at(nfa, 24)? != 1
        || u32_at(nfa, 28)? != 1
        || u32_at(meta, 0)? as usize != body.len()
        || !(1..=width).contains(&count)
        || (!at_end && single != (programs == 1))
        || meta[19] & !7 != 0
        || aux < 64 + 256 * stride + 24
        || aux > nfa.len()
        || aux + usize::from(count) * 16 != lists
        || lists > accel
        || accel > nfa.len()
        || (!single && program != 0)
    {
        return None;
    }
    Some(Header {
        width,
        stride,
        count,
        start,
        aux,
        lists,
        accel,
        program,
        single,
        meta,
    })
}

// The only internal report from this outfix is REPORT_CHAIN. As with
// direct reports, check each state's list against the tagged mask lanes.
pub(super) struct Trigger {
    pub(super) start: usize,
    pub(super) columns: [u8; 256],
    accepting: u64,
    rows: Vec<u8>,
}

impl Trigger {
    pub(super) fn edge(&self, state: usize, byte: u8) -> (usize, bool) {
        let next = self.rows[state * 256 + usize::from(byte)];
        (usize::from(next), self.accepting & (1 << next) != 0)
    }
}

pub(super) fn chained(nfa: &[u8], pc: usize) -> Option<Trigger> {
    single_table(nfa, pc, 1)
}

pub(super) fn single_table(nfa: &[u8], pc: usize, queue: u32) -> Option<Trigger> {
    let Header {
        width,
        stride,
        count,
        start,
        aux,
        lists,
        accel,
        program,
        single,
        meta,
    } = header(nfa, false, 1, queue)?;
    if queue == 0 && meta[17] != meta[18] {
        return None;
    }
    if !single || program as usize != pc || start >= count || (meta[18] & (width - 1)) >= count {
        return None;
    }
    let mut accepting = 0u64;
    let mut accelerated = 0u64;
    let mut tops = [0u8; 64];
    for (q, record) in nfa.get(aux..lists)?.as_chunks::<16>().0.iter().enumerate() {
        let reports = u32_at(record, 0)? as usize;
        let hint = u32_at(record, 8)? as usize;
        if u32_at(record, 4)? != 0 || (hint != 0 && !(accel..nfa.len()).contains(&hint)) {
            return None;
        }
        tops[q] = u8::try_from(u32_at(record, 12)?).ok()?;
        if hint != 0 {
            accelerated |= 1 << q;
        }
        if reports != 0 {
            let list = nfa.get(reports..accel)?;
            if reports < lists
                || !reports.is_multiple_of(4)
                || u32_at(list, 0)? != 1
                || u32_at(list, 4)? != program
            {
                return None;
            }
            accepting |= 1 << q;
        }
    }
    let dead = meta[19] & 2 != 0;
    // shengcompile.cpp::getShengState puts the same flags in
    // start states, TOP destinations and byte masks.
    let valid = |&lane: &u8| {
        let q = lane & (width - 1);
        let bit = 1u64 << q;
        q < count
            && (width != 16 || lane & 0x80 == 0)
            && (lane & width != 0) == (accepting & bit != 0)
            && (lane & (2 * width) != 0) == (dead && q == 0)
            && (width == 64 || (lane & (4 * width) != 0) == (accelerated & bit != 0))
    };
    if (meta[19] & 4 != 0) != (accelerated != 0)
        || !meta[17..19].iter().all(valid)
        || !tops[..usize::from(count)].iter().all(valid)
    {
        return None;
    }
    let body = nfa.get(64..)?;
    let rows = rows(body, stride, width, count, accepting)?;
    if accepting & (1 << start) != 0
        || dead && (start == 0 || accepting & 1 != 0 || rows[..256] != [0; 256])
    {
        return None;
    }
    let mut columns = [0; 256];
    let mut classes = std::collections::HashMap::new();
    for (col, mask) in columns.iter_mut().zip(body.chunks_exact(stride)) {
        let lanes = &mask[..usize::from(count)];
        if !lanes.iter().all(valid) || (width == 32 && mask[..32] != mask[32..]) {
            return None;
        }
        let index = classes.len() as u8;
        *col = *classes.entry(lanes).or_insert(index);
    }
    Some(Trigger {
        start: usize::from(start),
        columns,
        accepting,
        rows,
    })
}

fn rows(body: &[u8], stride: usize, width: u8, count: u8, accepting: u64) -> Option<Vec<u8>> {
    let mut rows = vec![0; usize::from(count) * 256];
    for (byte, mask) in body[..stride * 256].chunks_exact(stride).enumerate() {
        for (q, &lane) in mask[..usize::from(count)].iter().enumerate() {
            let dest = lane & (width - 1);
            if dest >= count
                || (lane & width != 0) != (accepting & (1 << dest) != 0)
                || (width == 16 && lane & 0x80 != 0)
                || (lane & (2 * width) != 0 && dest != 0)
            {
                return None;
            }
            rows[q * 256 + byte] = dest;
        }
    }
    Some(rows)
}

fn decode_end(
    code: &[u8],
    nfa: &[u8],
    offset: usize,
    mode: ScanMode,
    [width, count, start]: [u8; 3],
    meta: &[u8],
) -> Option<CompiledDatabase> {
    use super::super::outfix::{
        ending::{CURRENT, LINE, PREVIOUS},
        sheng_end, EndReports,
    };
    let aux = u32_at(meta, 4)? as usize;
    let lists = u32_at(meta, 8)? as usize;
    let accel = u32_at(meta, 12)? as usize;
    let end = super::end::decode(code, nfa, offset, aux, lists, accel)?;
    let mut reports = EndReports {
        id: end.id,
        line: 0,
        current: 0,
        previous: 0,
    };
    for (q, record) in nfa.get(aux..lists)?.as_chunks::<16>().0.iter().enumerate() {
        let hint = u32_at(record, 8)? as usize;
        if hint != 0 && !(accel..nfa.len()).contains(&hint) {
            return None;
        }
        let flags = end.states[q];
        if flags & LINE != 0 {
            reports.line |= 1 << q;
        }
        if flags & CURRENT != 0 {
            reports.current |= 1 << q;
        }
        if flags & PREVIOUS != 0 {
            reports.previous |= 1 << q;
        }
    }
    let single = meta[19] & 1 != 0;
    if single != (reports.line != 0) || (single && u32_at(meta, 20)? as usize != end.pcs[1]) {
        return None;
    }
    let stride = if width == 16 { 16 } else { 64 };
    let table = rows(&nfa[64..], stride, width, count, reports.line)?;
    sheng_end(mode, [width, count, start], end.once, reports, &table)
}
