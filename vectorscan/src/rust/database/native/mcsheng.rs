// Copyright (c) 2015-2020 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! McClellan and McSheng as laid out in mcclellan_internal.h and
//! mcsheng_internal.h. Convert the leading shuffle states into ordinary
//! compressed rows and discard the architecture-specific accelerators.

use super::super::outfix::{
    self,
    word::{Sherman, WordTable, ACCEPT, MASK},
};
use super::{outfix_report, u32_at, CompiledDatabase, Flag, ScanMode, ROSE_HEADER};
use crate::rust::limex::McClellan8;

mod wide;

fn word(data: &[u8], at: usize) -> Option<usize> {
    Some(usize::from(u16::from_le_bytes(
        data.get(at..at + 2)?.try_into().ok()?,
    )))
}

pub(super) fn decode(
    code: &[u8],
    offset: usize,
    nfa: &[u8],
    mode: ScanMode,
) -> Option<CompiledDatabase> {
    let (table, id, once, endings) = read(code, offset, nfa, None)?;
    match table {
        Machine::Byte(dfa) => outfix::standalone_mc(mode, dfa, id, once, endings),
        Machine::Word(dfa) => outfix::standalone_mc16(mode, dfa, id, once, endings),
    }
}

// Both anchored and small-write engines start after the same fixed
// prefix. Restore it before comparing the tables at absolute offsets.
pub(super) fn anchored(
    code: &[u8],
    offset: usize,
    nfa: &[u8],
    mode: ScanMode,
    skip: usize,
) -> Option<CompiledDatabase> {
    if skip == 0 {
        return decode(code, offset, nfa, mode);
    }
    let (Machine::Byte(dfa), id, once, mut endings) = read(code, offset, nfa, None)? else {
        return None;
    };
    let dfa = dfa.prepend_any(skip)?;
    if !endings.is_empty() {
        endings.resize(dfa.states(), 0);
        endings.rotate_right(skip);
    }
    outfix::standalone_mc(mode, dfa, id, once, endings)
}

// The same checked transitions can also trigger an infix. That path
// validates its role program separately and never emits an external ID.
pub(super) enum Machine {
    Byte(McClellan8),
    Word(WordTable),
}

// The caller validates this program separately. Keep queue zero's
// anchored infix distinct from a standalone relative SOM outfix.
enum Target {
    Infix,
    Chain,
    Relative,
}

pub(super) fn som(code: &[u8], offset: usize, nfa: &[u8], pc: usize) -> Option<McClellan8> {
    let Machine::Byte(dfa) = read(code, offset, nfa, Some((pc, Target::Relative)))?.0 else {
        return None;
    };
    Some(dfa)
}

pub(super) fn trigger(code: &[u8], offset: usize, nfa: &[u8], pc: usize) -> Option<Machine> {
    Some(read(code, offset, nfa, Some((pc, Target::Infix)))?.0)
}

pub(super) fn chained(code: &[u8], offset: usize, nfa: &[u8], pc: usize) -> Option<Machine> {
    Some(read(code, offset, nfa, Some((pc, Target::Chain)))?.0)
}

fn read(
    code: &[u8],
    offset: usize,
    nfa: &[u8],
    trigger: Option<(usize, Target)>,
) -> Option<(Machine, u32, bool, Vec<u8>)> {
    let programs = code.get(..offset)?;
    let at_end = programs[2] == 1;
    let anchored = programs[4] == 0 && u32_at(programs, 88)? != 0;
    let anchored_end = at_end && anchored;
    let guarded = anchored_end && u32_at(nfa, 0)? == 0;
    let m = nfa.get(64..)?;
    // State zero is dead. McSheng stores the following states in shuffle
    // masks. McClellan stores every state in the compressed table.
    let words = matches!(nfa[8], 7 | 20 | 24);
    let has_wide = nfa[8] == 7 && *m.get(35)? == 1;
    let (header, lanes, first, remap_at, arb_at, accept_at, shift_at) = match nfa[8] {
        6 | 7
            if (*m.get(35)? == 0 || has_wide)
                && u32_at(m, 300)? == 0
                && (has_wide || u32_at(m, 304)? as usize == if words { nfa.len() } else { 0 }) =>
        {
            (308, 0, 0, 36, 292, 26, 32)
        }
        19 | 20 => (4400, 16, word(m, 24)?, 37, 296, 30, 34),
        23 | 24 => (16704, 64, word(m, 24)?, 37, 296, 30, 34),
        _ => return None,
    };
    let count = word(m, 0)?;
    let start = word(m, 8)?;
    let accept = word(m, accept_at)?;
    let shift = *m.get(shift_at)?;
    let flags = *m.get(shift_at + 1)?;
    let aux = u32_at(m, 12)? as usize;
    let accel = u32_at(m, arb_at + 4)? as usize;
    let pc = u32_at(m, arb_at)? as usize;
    if accel > m.len() || !accel.is_multiple_of(32) || *m.get(shift_at + 2)? > 1 {
        return None;
    }
    let bytes = if words { 2 } else { 1 };
    let state_bytes = if has_wide { 4 } else { bytes };
    // Native wide states have no aux record. Only their heads can
    // appear in edges, and the native partial offset is a second word.
    let (regular, wide_at) = if has_wide {
        let first = word(m, 30)?;
        let at = u32_at(m, 304)? as usize;
        if first >= count || !at.is_multiple_of(16) || at >= nfa.len() {
            return None;
        }
        (first, at)
    } else {
        (count, nfa.len())
    };
    let (full, sparse) = if words {
        let full = word(m, accept_at + 2)?;
        let base = u32_at(m, 16)? as usize;
        if count > usize::from(MASK) + 1
            || full > regular
            || full < first
            || full == 0
            || base < 64 + accel
            || !base.is_multiple_of(16)
            || wide_at.checked_sub(base)? != 32 * (regular - full)
            || u32_at(m, 20)? as usize != nfa.len()
        {
            return None;
        }
        (full, nfa.get(base..wide_at)?)
    } else {
        if count > 256
            || m.get(16..24)? != [0; 8]
            || !(1..=count).contains(&accept)
            || (!at_end && accept == count)
            || start >= accept
            || first > accept
        {
            return None;
        }
        (count, &[][..])
    };
    if u32_at(nfa, 0)? != u32::from(at_end && !guarded)
        || u32_at(nfa, 16)? != u32::from(matches!(trigger, Some((_, Target::Chain))))
        || u32_at(nfa, 20)? as usize != count
        || u32_at(nfa, 24)? != state_bytes
        || u32_at(nfa, 28)? != state_bytes
        || u32_at(m, 4)? as usize != nfa.len()
        || start == 0
        || start >= count
        || word(m, 10)? >= count
        || flags > 1
        || (!at_end && flags != 1)
        || !(1..=8).contains(&shift)
        || (lanes != 0 && !(2..=lanes + 1).contains(&first))
        || pc < ROSE_HEADER
        || !pc.is_multiple_of(8)
    {
        return None;
    }
    let stride = 1usize << shift;
    let table_end = header + (full - first) * stride * bytes as usize;
    if aux != (64 + table_end + 15) & !15 {
        return None;
    }
    let lists = aux + regular * 16;
    if lists > 64 + accel {
        return None;
    }
    // The primary anchored table can guard ordinary accepts with
    // CHECK_ONLY_EOD. In that case move them to the EOD report table,
    // like the native small-write machine for the same pattern.
    let suffix = if guarded {
        if nfa[8] != 6
            || accept == count
            || flags != u8::from(u32_at(programs, 44)? == 0)
            || word(m, 10)? != 0
        {
            return None;
        }
        Some(super::anchored_end::reports(programs, pc)?)
    } else if at_end && programs[4] == 0 {
        if nfa[8] != 6
            || flags != 0
            || accept != count
            || word(m, 10)? != if anchored_end { 0 } else { start }
        {
            return None;
        }
        Some(super::suffix::small_reports(programs)?)
    } else {
        None
    };
    let (id, once, mut endings) = if let Some((expected, target)) = trigger {
        if at_end || pc != expected {
            return None;
        }
        match target {
            Target::Infix if word(m, 10)? != 0 || !matches!(nfa[8], 6 | 7) => return None,
            Target::Relative if word(m, 10)? != start || !matches!(nfa[8], 6 | 19) => return None,
            _ => {}
        }
        (pc as u32, false, Vec::new())
    } else if let Some(end) = &suffix {
        if end.pcs[0] != pc {
            return None;
        }
        (end.id, programs[6] == 1, vec![0; regular])
    } else if at_end {
        let end = super::end::decode(code, nfa, offset, aux, lists, 64 + accel)?;
        // With no ordinary reports, arb_report names the first EOD
        // program. Multiline machines name the adjusted report instead.
        if pc != end.pcs[flags as usize]
            || (flags != 0) != end.states.iter().any(|&v| v & outfix::ending::LINE != 0)
        {
            return None;
        }
        (end.id, end.once, end.states)
    } else if anchored && programs[7] == 1 {
        let id = super::anchored::absolute_som(programs, pc, 0, 0)?;
        (id, false, Vec::new())
    } else if programs[4] == 0 && u32_at(programs, 44)? == 1 {
        // Several anchored literals may share a single program and ID.
        // One accepting state can run it at most once per byte.
        let once = programs[6] == 1;
        let (id, adjust) = super::end::program(programs.get(pc..)?, once)?;
        let key = u32_at(programs, 52)? as usize;
        if adjust != 0
            || key < pc + if once { 52 } else { 28 }
            || !key.is_multiple_of(4)
            || u32_at(programs, key)? != id
        {
            return None;
        }
        (id, once, Vec::new())
    } else {
        let instructions = programs.get(pc..)?;
        let (r, adjusted) = outfix_report(instructions, programs[4] == 2)?;
        let once = r.flags.contains(Flag::SINGLEMATCH);
        if r.flags.contains(Flag::SOM_LEFTMOST)
            || r.exhaustion != once.then_some(0)
            || programs[6] != u8::from(once)
            || u32_at(programs, 20)? != u32::from(once)
            || instructions.get(r.bytes)? != &0
        {
            return None;
        }
        (
            r.id,
            once,
            if adjusted {
                vec![0; regular]
            } else {
                Vec::new()
            },
        )
    };
    let remap: &[u8; 256] = m.get(remap_at..remap_at + 256)?.try_into().ok()?;
    let chains = if has_wide {
        Some(wide::Wide::parse(
            nfa.get(wide_at..)?,
            count,
            regular,
            full,
            stride,
            remap,
        )?)
    } else {
        None
    };
    let map = |q: usize| match &chains {
        Some(w) => w.map(q),
        None => (q < count).then_some(q as u16),
    };
    map(word(m, 10)?)?;
    let mut edge_flags = Vec::with_capacity(count);
    for (q, record) in nfa.get(aux..lists)?.as_chunks::<16>().0.iter().enumerate() {
        let reports = u32_at(record, 0)? as usize;
        let hint = u32_at(record, 12)? as usize;
        if ((!at_end || guarded) && u32_at(record, 4)? != 0)
            || map(word(record, 8)?).is_none()
            || (hint != 0 && !(accel..wide_at - 64 - sparse.len()).contains(&hint))
            || (!words && (reports != 0) != (q >= accept))
            || (reports != 0 && (q == 0 || q < first || q == start))
        {
            return None;
        }
        edge_flags
            .push((if reports != 0 { ACCEPT } else { 0 }) | (if hint != 0 { 0x4000 } else { 0 }));
        let pos = if guarded || !at_end {
            reports
        } else if suffix.is_some() {
            u32_at(record, 4)? as usize
        } else {
            0
        };
        if pos != 0 {
            let list = nfa.get(pos..64 + accel)?;
            if pos < lists || !pos.is_multiple_of(4) || u32_at(list, 0)? != 1 {
                return None;
            }
            let entry = u32_at(list, 4)? as usize;
            if let Some(end) = &suffix {
                endings[q] = if entry == end.pcs[0] {
                    outfix::ending::CURRENT
                } else if entry != 0 && entry == end.pcs[1] {
                    outfix::ending::PREVIOUS
                } else {
                    return None;
                };
            } else if entry != pc {
                return None;
            } else if !endings.is_empty() {
                endings[q] = outfix::ending::LINE;
            }
        }
    }
    let mut prefix = vec![0; first * stride];
    if first != 0 {
        let masks = m.get(header - 256 * lanes..header)?;
        let mut seen = [false; 256];
        for (mask, &column) in masks.chunks_exact(lanes).zip(remap) {
            let col = usize::from(column);
            if col >= stride {
                return None;
            }
            for (q, &raw) in mask[..first - 1].iter().enumerate() {
                // The shuffle uses zero-based lane numbers and leaves
                // one value between the lanes and the first table ID.
                if words && raw == u8::MAX {
                    return None;
                }
                let dest = match usize::from(raw) {
                    x if x == first - 1 => 0,
                    x if x < first => raw + 1,
                    _ => raw,
                };
                let cell = &mut prefix[(q + 1) * stride + col];
                if seen[col] && *cell != dest {
                    return None;
                }
                *cell = dest;
            }
            seen[col] = true;
        }
    }
    let table = m.get(header..table_end)?;
    if !words {
        prefix.extend_from_slice(table);
        if prefix[..stride].iter().any(|&q| q != 0) {
            return None;
        }
        let accept = if guarded { count } else { accept };
        let dfa = McClellan8::standalone(remap, shift, &prefix, start as u8, accept, at_end)?;
        return Some((Machine::Byte(dfa), id, once, endings));
    }
    // The high bits on every indexed transition duplicate the destination's
    // auxiliary record. Shuffle lanes have no flags, so synthesize them.
    let edge = |raw: u16| {
        let id = usize::from(raw & MASK);
        let mapped = map(id)?;
        let expected = edge_flags.get(id).copied().unwrap_or(0);
        (raw & !MASK == expected).then_some(mapped | (raw & ACCEPT))
    };
    let mut rows = Vec::with_capacity((full + count - regular) * stride);
    for dst in prefix {
        rows.push(u16::from(dst) | (edge_flags.get(usize::from(dst))? & ACCEPT));
    }
    for pair in table.as_chunks::<2>().0 {
        rows.push(edge(u16::from_le_bytes([pair[0], pair[1]]))?);
    }
    if let Some(wide) = &chains {
        wide.append(&mut rows, stride, edge)?;
        // The compressed Sherman rows follow all dense rows. Move
        // their EOD/adjustment labels with them, leaving chain states blank.
        if !endings.is_empty() {
            let mut new = vec![0; count];
            for (q, tag) in endings.into_iter().enumerate() {
                new[usize::from(map(q)?)] = tag;
            }
            endings = new;
        }
    }
    let mut exceptions = Vec::with_capacity(regular - full);
    for record in sparse.as_chunks::<32>().0 {
        let len = usize::from(record[1]);
        if record[0] != 1 || len > 9 || !(first..full).contains(&word(record, 2)?) {
            return None;
        }
        let mut row = Sherman {
            parent: word(record, 2)? as u16,
            len: record[1],
            columns: [0; 9],
            edges: [0; 9],
        };
        row.columns[..len].copy_from_slice(&record[4..4 + len]);
        for (i, dst) in row.edges[..len].iter_mut().enumerate() {
            *dst = edge(word(record, 4 + len + i * 2)? as u16)?;
        }
        exceptions.push(row);
    }
    let dfa = WordTable::new(*remap, shift, map(start)?, rows, exceptions, at_end)?;
    Some((Machine::Word(dfa), id, once, endings))
}
