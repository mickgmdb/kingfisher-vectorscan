//! V4 standalone DFAs. The first byte selects a compressed 8-/16-bit
//! McClellan table or a 16-, 32- or 64-lane Sheng machine.
use super::{CompiledDatabase, Engine, Flag, Pattern, Program, Reader, ScanMode, MAX_PATTERNS};
use crate::rust::{
    limex::{sheng::Sheng, McClellan8},
    report::Plan,
};
use std::{mem::size_of_val, sync::Arc};

pub(super) mod ending;
pub(super) mod word;
use ending::Reports;
use word::WordTable;

const MCCLELLAN: u8 = 8;
const MCCLELLAN16: u8 = 9;
const MCCLELLAN_END: u8 = 10;
const MCCLELLAN16_END: u8 = 11;

#[derive(Clone, Debug)]
pub(in crate::rust) enum Outfix {
    Sheng(Sheng),
    ShengEnd(Sheng, EndReports),
    McClellan(McClellan8, Reports),
    McClellan16(WordTable, Reports),
}

impl Outfix {
    pub(in crate::rust) fn state_bytes(&self) -> usize {
        // A full byte table uses 255 as a real state. Keep its rows
        // byte-sized and reserve a second stream byte for exhaustion.
        match self {
            Self::McClellan16(..) => 2,
            Self::McClellan(m, _) if m.states() == 256 => 2,
            _ => 1,
        }
    }

    pub(in crate::rust) fn exhausted(&self) -> [u8; 2] {
        if self.state_bytes() == 2 {
            [255, 255]
        } else {
            [255, 0]
        }
    }

    pub(in crate::rust) fn start(&self) -> [u8; 2] {
        match self {
            Self::Sheng(s) | Self::ShengEnd(s, _) => [s.start(), 0],
            Self::McClellan(m, _) => [m.start, 0],
            Self::McClellan16(m, _) => m.start.to_le_bytes(),
        }
    }

    pub(in crate::rust) fn states(&self) -> usize {
        match self {
            Self::Sheng(s) | Self::ShengEnd(s, _) => s.states(),
            Self::McClellan(m, _) => m.states(),
            Self::McClellan16(m, _) => m.states(),
        }
    }

    pub(in crate::rust) fn bytes(&self) -> usize {
        size_of_val(self)
            + match self {
                Self::Sheng(s) | Self::ShengEnd(s, _) => s.bytes() - size_of_val(s),
                Self::McClellan(m, r) => m.heap_bytes() + r.endings.len(),
                Self::McClellan16(m, r) => m.heap_bytes() + r.endings.len(),
            }
    }

    pub(in crate::rust) fn run(
        &self,
        state: &mut [u8; 2],
        data: &[u8],
        base: u64,
        eod: bool,
        mut report: impl FnMut(u32, u64) -> bool,
    ) -> bool {
        match self {
            Self::Sheng(s) => {
                s.run(&mut state[0], data, |id, to| report(id, base + to as u64))
                    .1
            }
            Self::McClellan(m, r) => {
                let adjust = u64::from(!r.endings.is_empty());
                m.execute::<true>(&mut state[0], data, |_, to| {
                    report(r.id, base + to as u64 - adjust)
                })
                .1 || (eod && r.finish(state[0] as usize, base + data.len() as u64, report))
            }
            Self::McClellan16(m, r) => {
                let adjust = u64::from(!r.endings.is_empty());
                m.run(state, data, |to| report(r.id, base + to as u64 - adjust))
                    .1
                    || (eod
                        && r.finish(
                            u16::from_le_bytes(*state) as usize,
                            base + data.len() as u64,
                            report,
                        ))
            }
            Self::ShengEnd(s, end) => {
                // A lookahead consumes a byte but reports the preceding
                // offset. Close runs the auxiliary program on the saved
                // state, including after an empty write.
                if s.run(&mut state[0], data, |id, to| {
                    report(id, base + to as u64 - 1)
                })
                .1
                {
                    return true;
                }
                if !eod {
                    return false;
                }
                let bit = 1u64 << state[0];
                let offset = base + data.len() as u64;
                ending::deliver(
                    end.id,
                    end.current & bit != 0,
                    end.previous & bit != 0,
                    offset,
                    report,
                )
            }
        }
    }

    pub(super) fn serialized_size(&self, patterns: &[Pattern]) -> usize {
        match self {
            Self::McClellan(m, r) => 8 + m.standalone_size() + r.serialized_size(),
            Self::McClellan16(m, r) => 6 + m.serialized_size() + r.serialized_size(),
            Self::ShengEnd(s, _) => 32 + 256 * s.states(),
            Self::Sheng(s) => {
                let metadata = if patterns.is_empty() {
                    16
                } else {
                    8 + 5 * patterns.len()
                        + s.reports().iter().map(|r| 4 + 4 * r.len()).sum::<usize>()
                };
                metadata + 256 * s.states()
            }
        }
    }

    pub(super) fn write(&self, out: &mut Vec<u8>, once: bool, patterns: &[Pattern]) {
        match self {
            Self::Sheng(s) => write_sheng(out, s, once, patterns),
            Self::ShengEnd(s, end) => {
                out.extend_from_slice(&[
                    s.width(),
                    s.states() as u8,
                    s.start(),
                    if once { SHENG_END_ONCE } else { SHENG_END },
                ]);
                out.extend_from_slice(&end.id.to_le_bytes());
                for mask in [end.line, end.current, end.previous] {
                    out.extend_from_slice(&mask.to_le_bytes());
                }
                s.write_rows(out);
            }
            Self::McClellan16(m, r) => {
                let kind = if r.endings.is_empty() {
                    MCCLELLAN16
                } else {
                    MCCLELLAN16_END
                };
                out.extend_from_slice(&[kind, once as u8]);
                r.write(out);
                m.write(out);
            }
            Self::McClellan(m, r) => {
                let kind = if r.endings.is_empty() {
                    MCCLELLAN
                } else {
                    MCCLELLAN_END
                };
                out.extend_from_slice(&[kind, m.states() as u8, m.start, once as u8]);
                r.write(out);
                m.write_standalone(out);
            }
        }
    }
}

// Single-report machines use one ID and an accepting-state bitset. A
// multi-report machine has a table of IDs and exhaustion flags followed
// by ordered lists of table indices, one list per state.
const SHENG_LISTS: u8 = 2;
const SHENG_END: u8 = 3;
const SHENG_END_ONCE: u8 = 4;

/// One external ID. The three masks designate lookahead transitions,
/// ordinary end-of-input accepts and accepts before a final newline.
#[derive(Clone, Debug)]
pub(in crate::rust) struct EndReports {
    pub(super) id: u32,
    pub(super) line: u64,
    pub(super) current: u64,
    pub(super) previous: u64,
}

pub(super) fn sheng_end(
    mode: ScanMode,
    [width, count, start]: [u8; 3],
    once: bool,
    end: EndReports,
    rows: &[u8],
) -> Option<CompiledDatabase> {
    let all = end.line | end.current | end.previous;
    if !matches!(width, 16 | 32 | 64)
        || count > width
        || start >= count
        || (end.current == 0 && (end.previous != 0 || end.line == 0))
        || all & (1 << start) != 0
        || (count < 64 && all >> count != 0)
        || rows.len() != usize::from(count) * 256
    {
        return None;
    }
    for (q, row) in rows.as_chunks::<256>().0.iter().enumerate() {
        ending::lookahead(end.current != 0, end.current & (1 << q) != 0, |b| {
            let to = row[usize::from(b)];
            if to >= count {
                return None;
            }
            let bit = 1 << to;
            Some((
                end.line & bit != 0,
                end.previous & bit != 0,
                end.current & bit != 0,
            ))
        })?;
    }
    let reports = (0..count)
        .map(|q| {
            if end.line & (1 << q) != 0 {
                Box::<[u32]>::from([end.id])
            } else {
                Box::<[u32]>::default()
            }
        })
        .collect();
    let alphabet = std::array::from_fn(|i| i as u8);
    let s = Sheng::from_raw(&alphabet, 256, rows, reports, start, width)?;
    Some(finish(mode, Outfix::ShengEnd(s, end), once, Vec::new()))
}

fn write_sheng(out: &mut Vec<u8>, dfa: &Sheng, once: bool, patterns: &[Pattern]) {
    out.extend_from_slice(&[dfa.width(), dfa.states() as u8, dfa.start()]);
    if patterns.is_empty() {
        let mut accepting = 0u64;
        let mut id = None;
        for (index, reports) in dfa.reports().iter().enumerate() {
            if let Some(&r) = reports.first() {
                debug_assert_eq!(reports.len(), 1);
                debug_assert!(id.is_none() || id == Some(r));
                id = Some(r);
                accepting |= 1 << index;
            }
        }
        out.push(once as u8);
        out.extend_from_slice(&id.expect("validated Sheng accept state").to_le_bytes());
        out.extend_from_slice(&accepting.to_le_bytes());
    } else {
        out.push(SHENG_LISTS);
        out.extend_from_slice(&(patterns.len() as u32).to_le_bytes());
        for p in patterns {
            out.extend_from_slice(&p.id.unwrap().to_le_bytes());
            out.push(p.flags.contains(Flag::SINGLEMATCH) as u8);
        }
        for reports in dfa.reports() {
            out.extend_from_slice(&(reports.len() as u32).to_le_bytes());
            for r in reports.iter() {
                out.extend_from_slice(&r.to_le_bytes());
            }
        }
    }
    dfa.write_rows(out);
}

pub(super) fn read(r: &mut Reader<'_>, mode: ScanMode) -> Option<CompiledDatabase> {
    let width = r.u8()?;
    let at_end = matches!(width, MCCLELLAN16_END | MCCLELLAN_END);
    if matches!(width, MCCLELLAN16 | MCCLELLAN16_END) {
        let once = r.boolean()?;
        let (id, endings) = Reports::read(r, at_end)?;
        let table = WordTable::read(r, at_end)?;
        return standalone_mc16(mode, table, id, once, endings);
    }
    let count = r.u8()?;
    let start = r.u8()?;
    if matches!(width, MCCLELLAN | MCCLELLAN_END) {
        let once = r.boolean()?;
        let (id, endings) = Reports::read(r, at_end)?;
        let shift = r.u8()?;
        let accept = r.u8()?;
        let remap = r.bytes::<256>()?;
        // A 256-state table without consuming accepts encodes both
        // the state count and the accept limit as zero.
        let states = if count == 0 { 256 } else { usize::from(count) };
        let accept = if at_end && accept == 0 {
            256
        } else {
            usize::from(accept)
        };
        if shift > 8 || r.0.len() != states << shift {
            return None;
        }
        let dfa = McClellan8::standalone(&remap, shift, r.0, start, accept, at_end)?;
        return standalone_mc(mode, dfa, id, once, endings);
    }
    if matches!(r.0.first().copied(), Some(SHENG_END | SHENG_END_ONCE)) {
        let once = r.u8()? == SHENG_END_ONCE;
        let end = EndReports {
            id: r.u32()?,
            line: r.u64()?,
            current: r.u64()?,
            previous: r.u64()?,
        };
        return sheng_end(mode, [width, count, start], once, end, r.0);
    }
    if r.0.first() == Some(&SHENG_LISTS) {
        r.u8()?;
        let n = r.count(MAX_PATTERNS, 5)?;
        if !(1..=64).contains(&count) || n < 2 {
            return None;
        }
        let mut ids = Vec::with_capacity(n);
        for _ in 0..n {
            ids.push((r.u32()?, r.boolean()?));
        }
        let mut lists = Vec::with_capacity(count.into());
        for _ in 0..count {
            let len = r.count(n, 4)?;
            let list = (0..len).map(|_| r.u32()).collect::<Option<Vec<_>>>()?;
            lists.push(list.into_boxed_slice());
        }
        let rows = r.take(usize::from(count) * 256)?;
        if !r.0.is_empty() {
            return None;
        }
        return sheng_lists(mode, width, start, ids, lists, rows);
    }
    let once = r.boolean()?;
    let id = r.u32()?;
    let accepting = r.u64()?;
    let rows = r.take(usize::from(count) * 256)?;
    if !r.0.is_empty() {
        return None;
    }
    standalone_sheng(mode, [width, count, start], once, id, accepting, rows)
}

pub(super) fn standalone_sheng(
    mode: ScanMode,
    [width, count, start]: [u8; 3],
    once: bool,
    id: u32,
    accepting: u64,
    rows: &[u8],
) -> Option<CompiledDatabase> {
    if !matches!(width, 16 | 32 | 64)
        || count > width
        || start >= count
        || accepting == 0
        || (count < 64 && accepting >> count != 0)
        || accepting & (1 << start) != 0
    {
        return None;
    }
    let reports = (0..count)
        .map(|i| {
            if accepting & (1 << i) == 0 {
                Box::<[u32]>::default()
            } else {
                Box::<[u32]>::from([id])
            }
        })
        .collect();
    finish_sheng(mode, width, start, rows, reports, once, Vec::new())
}

pub(super) fn sheng_lists(
    mode: ScanMode,
    width: u8,
    start: u8,
    ids: Vec<(u32, bool)>,
    lists: Vec<Box<[u32]>>,
    rows: &[u8],
) -> Option<CompiledDatabase> {
    let mut seen = std::collections::HashSet::new();
    let mut used = vec![None; ids.len()];
    if ids.len() < 2 || !lists.get(usize::from(start))?.is_empty() {
        return None;
    }
    for (state, list) in lists.iter().enumerate() {
        for &index in list.iter() {
            if used.get_mut(index as usize)?.replace(state) == Some(state) {
                return None;
            }
        }
    }
    let mut patterns = Vec::with_capacity(ids.len());
    for ((id, once), referenced) in ids.into_iter().zip(used) {
        if referenced.is_none() || !seen.insert(id) {
            return None;
        }
        let flags = if once {
            Flag::SINGLEMATCH
        } else {
            Flag::empty()
        };
        patterns.push(Pattern::new(Vec::new(), flags, Some(id)));
    }
    finish_sheng(mode, width, start, rows, lists, false, patterns)
}

fn finish_sheng(
    mode: ScanMode,
    width: u8,
    start: u8,
    rows: &[u8],
    reports: Vec<Box<[u32]>>,
    once: bool,
    patterns: Vec<Pattern>,
) -> Option<CompiledDatabase> {
    let alphabet = std::array::from_fn(|i| i as u8);
    let dfa = Sheng::from_raw(&alphabet, 256, rows, reports, start, width)?;
    Some(finish(mode, Outfix::Sheng(dfa), once, patterns))
}

pub(super) fn standalone_mc16(
    mode: ScanMode,
    table: WordTable,
    id: u32,
    once: bool,
    endings: Vec<u8>,
) -> Option<CompiledDatabase> {
    ending::validate(&endings, table.start as usize, table.states(), |q, b| {
        table.imported_edge(q, b)
    })?;
    let reports = Reports {
        id,
        endings: endings.into_boxed_slice(),
    };
    Some(finish(
        mode,
        Outfix::McClellan16(table, reports),
        once,
        Vec::new(),
    ))
}

pub(super) fn standalone_mc(
    mode: ScanMode,
    dfa: McClellan8,
    id: u32,
    once: bool,
    endings: Vec<u8>,
) -> Option<CompiledDatabase> {
    ending::validate(&endings, dfa.start as usize, dfa.states(), |q, b| {
        dfa.imported_edge(q, b)
    })?;
    let reports = Reports {
        id,
        endings: endings.into_boxed_slice(),
    };
    Some(finish(
        mode,
        Outfix::McClellan(dfa, reports),
        once,
        Vec::new(),
    ))
}

fn finish(mode: ScanMode, dfa: Outfix, once: bool, patterns: Vec<Pattern>) -> CompiledDatabase {
    let plan = if patterns.iter().any(|p| p.flags.contains(Flag::SINGLEMATCH)) {
        Plan::Exhaustion
    } else {
        Plan::Direct
    };
    CompiledDatabase(Arc::new(Program {
        single_eligible: [0; 2],
        shared: None,
        checksum: Default::default(),
        binding: None,
        engine: Engine::Outfix(Box::new(dfa), once),
        mode,
        ext: Vec::new(),
        literal: false,
        horizon: 0,
        floating: None,
        groups: None,
        minimum_width: 0,
        block_limit: 0,
        anchored: Default::default(),
        patterns,
        indices: Vec::new(),
        slots: Vec::new(),
        reports: plan,
        logic: Default::default(),
    }))
}
