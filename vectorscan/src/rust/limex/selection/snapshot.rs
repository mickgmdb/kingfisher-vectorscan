//! V2 group tag 2 stores the roots removed from regular transitions and
//! the active words a confirmed trigger can install before its last byte.
//! Keep compact codes local to the file, never persist a packed jump.
use super::{Edge, Entry, Limex, Roots};
use crate::rust::{
    checkpoint::Reader,
    groups::REWIND,
    limex::compile::{MAX_POSITIONS, MAX_WORK},
};
use std::ops::Range;

const ACCEPT_START: u16 = 1 << 15;
const _: () = assert!(MAX_POSITIONS <= 64 * (ACCEPT_START as usize - 1));

fn role(nfa: &Limex, index: usize) -> Range<usize> {
    let start = if index == 0 { 0 } else { nfa.ends[index - 1] };
    start..nfa.ends[index]
}

impl Entry {
    pub(in crate::rust) fn snapshot_size(&self) -> usize {
        // Lower/upper case bits, lane count and start context bit, 256 previous byte
        // contexts and one 16-bit word index per 64-bit position mask.
        38 + 10 * self.lanes.len()
    }

    pub(in crate::rust) fn write_snapshot(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.lower.to_le_bytes());
        out.extend_from_slice(&self.upper.to_le_bytes());
        let count = self.lanes.len() as u16 | if self.accepts_start { ACCEPT_START } else { 0 };
        out.extend_from_slice(&count.to_le_bytes());
        for mask in self.accepts {
            out.extend_from_slice(&mask.to_le_bytes());
        }
        for &(w, bits) in self.lanes.iter() {
            out.extend_from_slice(&(w as u16).to_le_bytes());
            out.extend_from_slice(&bits.to_le_bytes());
        }
    }

    pub(in crate::rust) fn read_snapshot(
        r: &mut Reader<'_>,
        nfa: &Limex,
        index: usize,
        literal: &[u8],
        seen: &mut [bool],
    ) -> Option<Self> {
        let lower = r.u16()?;
        let upper = r.u16()?;
        // The final byte is consumed normally. Case tests may only
        // reference an ASCII letter in the injected prefix.
        let letters = literal[..literal.len() - 1]
            .iter()
            .enumerate()
            .fold(0u16, |mask, (i, b)| {
                mask | ((b.is_ascii_alphabetic() as u16) << i)
            });
        if lower & upper != 0 || (lower | upper) & !letters != 0 {
            return None;
        }
        let field = r.u16()?;
        let accepts_start = field & ACCEPT_START != 0;
        let count = (field & !ACCEPT_START) as usize;
        let accepts = [r.u64()?, r.u64()?, r.u64()?, r.u64()?];
        let live = accepts_start || accepts != [0; 4];
        let positions = role(nfa, index);
        if (count != 0) != live
            || (!live && lower | upper != 0)
            || count > positions.end.div_ceil(64) - positions.start / 64
            || count > r.0.len() / 10
        {
            return None;
        }
        let mut lanes = Vec::with_capacity(count);
        for _ in 0..count {
            let w = r.u16()? as usize;
            let bits = r.u64()?;
            if bits == 0
                || std::mem::replace(seen.get_mut(w)?, true)
                || w * 64 + (bits.trailing_zeros() as usize) < positions.start
                || (w + 1) * 64 - bits.leading_zeros() as usize > positions.end
            {
                return None;
            }
            lanes.push((w, bits));
        }
        for &(w, _) in &lanes {
            seen[w] = false;
        }
        Some(Self {
            gap: Default::default(),
            lanes: lanes.into_boxed_slice(),
            lower,
            upper,
            accepts_start,
            accepts,
        })
    }
}

impl Roots {
    pub(in crate::rust) fn snapshot_size(&self) -> usize {
        self.start
            .iter()
            .map(|row| 4 + row.len() * 8)
            .sum::<usize>()
    }

    pub(in crate::rust) fn write_snapshot(&self, out: &mut Vec<u8>) {
        for row in self.start.iter() {
            out.extend_from_slice(&(row.len() as u32).to_le_bytes());
            for edge in row.iter() {
                out.extend_from_slice(&edge.dest.to_le_bytes());
                out.extend_from_slice(&edge.guard.to_le_bytes());
            }
        }
    }

    pub(in crate::rust) fn read_snapshot(
        r: &mut Reader<'_>,
        nfa: &Limex,
        always: &[bool],
        max_depth: usize,
    ) -> Option<Self> {
        let history = max_depth;
        if history > REWIND
            || history == 0
            || always.len() != nfa.ends.len()
            || !nfa.can_rewind()
            || always.len() > r.0.len() / 4
        {
            return None;
        }
        // A triggered role must not also be installed by an ordinary
        // unconditional or guarded start. Always-on roles
        // retain their original initial arcs in the position graph.
        let mask = nfa.position_mask(always);
        if nfa
            .starts
            .iter()
            .flatten()
            .any(|&(w, bits)| mask[w] & bits != bits)
            || nfa.guarded.iter().any(|edge| {
                let pos = edge.dest as usize;
                pos >= nfa.positions() || mask[pos / 64] & (1 << (pos % 64)) == 0
            })
        {
            return None;
        }
        let mut start = Vec::with_capacity(always.len());
        let mut budget = MAX_WORK + nfa.positions() - nfa.guarded.len();
        for (index, &ordinary) in always.iter().enumerate() {
            let count = r.count(budget, 8)?;
            if ordinary != (count == 0) {
                return None;
            }
            budget -= count;
            let mut row = Vec::with_capacity(count);
            let positions = role(nfa, index);
            for _ in 0..count {
                let dest = r.u32()?;
                let guard = r.u32()?;
                if !positions.contains(&(dest as usize)) || guard & !nfa.looks != 0 {
                    return None;
                }
                row.push(Edge { dest, guard });
            }
            start.push(row.into_boxed_slice());
        }
        Some(Self {
            history,
            unfiltered: always
                .iter()
                .enumerate()
                .filter_map(|(i, &on)| on.then_some(i))
                .collect(),
            start: start.into_boxed_slice(),
        })
    }
}
