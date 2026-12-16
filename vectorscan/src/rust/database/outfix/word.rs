// Copyright (c) 2015-2020 Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! McClellan-16 single-report outfix. Keep the remapped alphabet and the
//! short Sherman rows. Only the acceptance flag survives translation, so
//! the worker needs just the 14-bit state number between writes.

use super::Reader;
use crate::rust::limex::accel::{Accel, MIN_LEN};
use std::mem::size_of_val;

pub(in crate::rust::database) const ACCEPT: u16 = 0x8000;
pub(in crate::rust::database) const MASK: u16 = 0x3fff;
const EXCEPTIONS: usize = 9;

#[derive(Clone, Debug)]
pub(in crate::rust::database) struct Sherman {
    pub parent: u16,
    pub len: u8,
    pub columns: [u8; EXCEPTIONS],
    pub edges: [u16; EXCEPTIONS],
}

impl Sherman {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        let parent = r.u16()?;
        let len = r.u8()?;
        let columns = r.bytes()?;
        let mut edges = [0; EXCEPTIONS];
        for edge in &mut edges {
            *edge = r.u16()?;
        }
        Some(Self {
            parent,
            len,
            columns,
            edges,
        })
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.parent.to_le_bytes());
        out.push(self.len);
        out.extend_from_slice(&self.columns);
        for edge in self.edges {
            out.extend_from_slice(&edge.to_le_bytes());
        }
    }
}

#[derive(Clone, Debug)]
pub(in crate::rust) struct WordTable {
    remap: Box<[u8; 256]>,
    rows: Box<[u16]>,
    sparse: Box<[Sherman]>,
    pub(in crate::rust::database) start: u16,
    shift: u8,
    full: u16,
    accel: Option<Box<Accel>>,
}

impl WordTable {
    pub(in crate::rust::database) fn new(
        remap: [u8; 256],
        shift: u8,
        start: u16,
        rows: Vec<u16>,
        sparse: Vec<Sherman>,
        at_end: bool,
    ) -> Option<Self> {
        if !(1..=8).contains(&shift) {
            return None;
        }
        let width = 1usize << shift;
        let full = rows.len() >> shift;
        let count = full + sparse.len();
        if !(2..=usize::from(MASK) + 1).contains(&count)
            || start == 0
            || usize::from(start) >= count
            || full == 0
            || rows.len() != full * width
            || rows[..width].iter().any(|&q| q != 0)
            || remap.iter().any(|&col| usize::from(col) >= width)
        {
            return None;
        }
        // Every edge entering a state must agree on whether it reports.
        let mut seen = vec![None; count];
        seen[usize::from(start)] = Some(false);
        let mut check = |edge: u16| {
            let dst = usize::from(edge & !ACCEPT);
            let report = edge & ACCEPT != 0;
            let previous = seen.get_mut(dst)?.get_or_insert(report);
            (*previous == report).then_some(())
        };
        for &edge in &rows {
            check(edge)?;
        }
        for row in &sparse {
            let n = usize::from(row.len);
            if n > EXCEPTIONS
                || usize::from(row.parent) >= full
                || row.columns[n..].iter().any(|&c| c != 0)
                || row.edges[n..].iter().any(|&e| e != 0)
            {
                return None;
            }
            for (i, &col) in row.columns[..n].iter().enumerate() {
                if usize::from(col) >= width || row.columns[..i].contains(&col) {
                    return None;
                }
                check(row.edges[i])?;
            }
        }
        if !at_end && !seen.contains(&Some(true)) {
            return None;
        }
        let mut table = Self {
            remap: Box::new(remap),
            rows: rows.into_boxed_slice(),
            sparse: sparse.into_boxed_slice(),
            start,
            shift,
            full: full as u16,
            accel: None,
        };
        // Resolve Sherman exceptions and parent transitions just as a
        // scan would. Validation above excludes reports at the start.
        table.accel = Accel::silent_start(|b| table.next(start, table.remap[b as usize]) != start)
            .map(Box::new);
        Some(table)
    }

    pub(in crate::rust::database) fn states(&self) -> usize {
        usize::from(self.full) + self.sparse.len()
    }

    pub(super) fn heap_bytes(&self) -> usize {
        256 + size_of_val(&*self.rows)
            + size_of_val(&*self.sparse)
            + self.accel.as_deref().map_or(0, size_of_val)
    }

    pub(super) fn serialized_size(&self) -> usize {
        2 + 2 + 2 + 1 + 256 + 2 * self.rows.len() + 30 * self.sparse.len()
    }

    pub(super) fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.states() as u16).to_le_bytes());
        out.extend_from_slice(&self.start.to_le_bytes());
        out.extend_from_slice(&self.full.to_le_bytes());
        out.push(self.shift);
        out.extend_from_slice(&*self.remap);
        for edge in self.rows.iter() {
            out.extend_from_slice(&edge.to_le_bytes());
        }
        for row in self.sparse.iter() {
            row.write(out);
        }
    }

    pub(super) fn read(r: &mut Reader<'_>, at_end: bool) -> Option<Self> {
        let count = usize::from(r.u16()?);
        let start = r.u16()?;
        let full = usize::from(r.u16()?);
        let shift = r.u8()?;
        let remap = r.bytes()?;
        if count > usize::from(MASK) + 1
            || full > count
            || shift > 8
            || r.0.len() != 2 * (full << shift) + 30 * (count - full)
        {
            return None;
        }
        let rows = (0..full << shift).map(|_| r.u16()).collect::<Option<_>>()?;
        let sparse = (full..count)
            .map(|_| Sherman::read(r))
            .collect::<Option<_>>()?;
        Self::new(remap, shift, start, rows, sparse, at_end)
    }

    #[inline]
    fn next(&self, mut state: u16, col: u8) -> u16 {
        if state >= self.full {
            let row = &self.sparse[usize::from(state - self.full)];
            if let Some(i) = row.columns[..usize::from(row.len)]
                .iter()
                .position(|&c| c == col)
            {
                return row.edges[i];
            }
            state = row.parent;
        }
        self.rows[(usize::from(state) << self.shift) + usize::from(col)]
    }

    pub(in crate::rust::database) fn imported_edge(&self, q: usize, b: u8) -> (usize, bool) {
        let edge = self.next(q as u16, self.remap[b as usize]);
        ((edge & MASK) as usize, edge & ACCEPT != 0)
    }

    pub(super) fn run(
        &self,
        state: &mut [u8; 2],
        data: &[u8],
        mut report: impl FnMut(usize) -> bool,
    ) -> (usize, bool) {
        let mut q = u16::from_le_bytes(*state);
        let mut i = 0;
        while i < data.len() {
            let mut end = data.len();
            if let Some(plan) = &self.accel {
                if q != self.start {
                    end = end.min(i + MIN_LEN);
                } else if end - i >= MIN_LEN {
                    let skipped = plan.skip(data, i, &mut end);
                    i += skipped;
                    // Amortize repeated failed class probes on dense data.
                    if skipped < 4 && matches!(**plan, Accel::Class(_)) {
                        end = i + 256;
                    }
                    end = end.min(data.len());
                }
            }
            for &byte in &data[i..end] {
                let edge = self.next(q, self.remap[usize::from(byte)]);
                q = edge & MASK;
                i += 1;
                if edge & ACCEPT != 0 && report(i) {
                    *state = q.to_le_bytes();
                    return (i, true);
                }
            }
        }
        *state = q.to_le_bytes();
        (data.len(), false)
    }
}
