//! Little-endian block rows. Save only transitions and the exact
//! mandatory literal strings. Recompute the reset bytes, SIMD matchers
//! and the safety of the optional literal skips on load.

use super::{
    row_limit, Limex, McClellan16, Noodle, Sherman, Shufti, HOT, REPORT, ROW_LIMIT, UNKNOWN, WORD,
};
use crate::rust::{
    checkpoint::Reader,
    limex::{compile::MAX_POSITIONS, dfa::Dfa, mcclellan::context},
};

impl McClellan16 {
    pub(in crate::rust::limex) fn snapshot_size(&self) -> usize {
        8 + 256
            + 2 * (self.rows.len() + self.states())
            + 8 * self.sparse.len()
            + self
                .triggers
                .iter()
                .map(|t| 1 + t.exact_bytes().len())
                .sum::<usize>()
    }

    pub(in crate::rust::limex) fn write_snapshot(&self, out: &mut Vec<u8>) {
        for field in [self.width, self.states(), self.full_rows] {
            out.extend_from_slice(&(field as u16).to_le_bytes());
        }
        out.extend_from_slice(&[self.boundary as u8, self.triggers.len() as u8]);
        out.extend_from_slice(&self.remap);
        for word in self.reports.iter().chain(self.rows.iter()) {
            out.extend_from_slice(&word.to_le_bytes());
        }
        for s in self.sparse.iter() {
            out.extend_from_slice(&s.parent.to_le_bytes());
            out.extend_from_slice(&s.target.to_le_bytes());
            out.extend_from_slice(&s.mask.to_le_bytes());
        }
        for t in self.triggers.iter() {
            let literal = t.exact_bytes();
            out.push(literal.len() as u8);
            out.extend_from_slice(literal);
        }
    }

    // Validate ordinary and compressed rows in the same traversal order
    // as compilation. An ID can be introduced only by an earlier reachable
    // row. A changed report bit must never index a missing callback.
    fn validate_rows(&mut self) -> Option<()> {
        let mut reset = [true; 256];
        let mut reached = 1;
        for id in 0..self.states() {
            if id == reached {
                return None;
            }
            for (col, silent) in reset.iter_mut().enumerate().take(self.width) {
                let dest = self.successor(id, col);
                let next = (dest & !REPORT) as usize;
                let accept = *self.reports.get(next)? != UNKNOWN;
                if next > reached || accept != (dest & REPORT != 0) {
                    return None;
                }
                reached += usize::from(next == reached);
                *silent &= dest == 0;
            }
        }
        self.reset = Shufti::new(&std::array::from_fn(|b| reset[self.remap[b] as usize]));
        Some(())
    }

    // An untrusted accelerator cannot remove a valid callback. Build a
    // Shift-And style automaton tracking which literal prefixes are live,
    // and prove that a row accepting without a completed literal cannot
    // be reached. At most 32 prefix bits and 33 states are needed.
    pub(super) fn fresh_rows(&mut self) -> Option<u64> {
        if self.triggers.is_empty() {
            return Some(0);
        }
        let mut counts = [0u16; 256];
        for &col in &self.remap {
            counts[col as usize] += 1;
        }
        let mut starts = 0u32;
        let mut ends = 0u32;
        let mut masks = [0u32; 256];
        let mut bit = 1u32;
        for t in self.triggers.iter() {
            starts |= bit;
            let literal = t.exact_bytes();
            for (i, &b) in literal.iter().enumerate() {
                let col = self.remap[b as usize] as usize;
                // An exact literal must distinguish its byte from every
                // other input byte in the remapped alphabet.
                if counts[col] != 1 {
                    return None;
                }
                masks[col] |= bit;
                if i + 1 == literal.len() {
                    ends |= bit;
                }
                bit <<= 1;
            }
        }
        let mut prefixes = vec![0u32];
        let mut edges = Vec::new();
        let mut i = 0;
        while i < prefixes.len() {
            let active = (prefixes[i] << 1) | starts;
            for &mask in &masks[..self.width] {
                let next = active & mask;
                let state = if next & ends != 0 {
                    u8::MAX
                } else if let Some(id) = prefixes.iter().position(|&v| v == next) {
                    id as u8
                } else {
                    if prefixes.len() >= 33 {
                        return None;
                    }
                    prefixes.push(next);
                    (prefixes.len() - 1) as u8
                };
                edges.push(state);
            }
            i += 1;
        }
        let mut seen = vec![0u64; self.states()];
        // Collect rows reached on a first completed trigger. If the
        // trigger itself can report, any lookahead filter is unsafe.
        let mut completed = vec![false; self.states()];
        let mut safe = self.triggers.len() == 1;
        seen[0] = 1;
        let mut stack = vec![(0u16, 0u8)];
        while let Some((id, prefix)) = stack.pop() {
            let base = prefix as usize * self.width;
            for (col, &next) in edges[base..base + self.width].iter().enumerate() {
                let row = self.successor(id as usize, col);
                if next == u8::MAX {
                    if row & REPORT != 0 {
                        safe = false;
                    } else {
                        completed[row as usize] = true;
                    }
                    continue;
                }
                if row & REPORT != 0 {
                    return None;
                }
                let visited = &mut seen[row as usize];
                if *visited & (1 << next) == 0 {
                    *visited |= 1 << next;
                    stack.push((row, next));
                }
            }
        }
        // Starting from any such row, test the next byte. A row also
        // reached without a trigger has no outstanding work from this
        // occurrence if its prefix is empty or consists of this byte
        // alone. The literal scanner also tests overlapping occurrences.
        // Otherwise all pending paths must agree on a non-reporting
        // destination before the scanner may advance it speculatively.
        if safe {
            let mut follow = vec![0u16; self.width];
            for (id, &yes) in completed.iter().enumerate() {
                if !yes || seen[id] & 1 != 0 {
                    continue;
                }
                for (col, dest) in follow.iter_mut().enumerate() {
                    let row = self.successor(id, col);
                    if row & REPORT != 0 {
                        *dest = UNKNOWN;
                        continue;
                    }
                    let prefix = edges[col];
                    if seen[row as usize] & 1 != 0
                        || (prefix != u8::MAX && seen[row as usize] & (1 << prefix) != 0)
                    {
                        continue;
                    }
                    if *dest == 0 || *dest == row {
                        *dest = row;
                    } else {
                        *dest = UNKNOWN;
                    }
                }
            }
            if follow.iter().any(|&r| r != UNKNOWN) {
                self.follow = follow.into_boxed_slice();
            }
        }
        // A row reached without completing a trigger or retaining any
        // prefix still requires a complete literal before the next hit.
        // Track this property for the first 64 rows on short writes.
        Some(
            seen.iter()
                .take(64)
                .enumerate()
                .fold(0, |mask, (id, &bits)| mask | ((bits & 1) << id)),
        )
    }
}

impl Limex {
    pub(in crate::rust::limex) fn read_static(
        r: &mut Reader<'_>,
        reports: usize,
        looks: u32,
    ) -> Option<Self> {
        if looks & !WORD != 0 || !(17..=4096).contains(&reports) || reports > r.0.len() / 4 {
            return None;
        }
        let mut ends = Vec::with_capacity(reports);
        let mut positions = 0;
        for _ in 0..reports {
            let end = r.u32()? as usize;
            if end <= positions || end > MAX_POSITIONS {
                return None;
            }
            ends.push(end);
            positions = end;
        }
        let width = r.u16()? as usize;
        let states = r.u16()? as usize;
        let full_rows = r.u16()? as usize;
        let boundary = r.boolean()?;
        let count = r.u8()? as usize;
        let words = positions.div_ceil(64);
        if !(1..=256).contains(&width)
            || !(1..=ROW_LIMIT).contains(&states)
            || !(1..=states).contains(&full_rows)
            || (boundary && looks != WORD)
            || count > 4
            || words < 8
            || row_limit(width, words) < states.max(reports)
            || (states > full_rows && (full_rows < HOT || !(6..=32).contains(&width)))
        {
            return None;
        }

        let remap = r.bytes::<256>()?;
        let mut classes = Vec::new();

        for (byte, &col) in remap.iter().enumerate() {
            let col = col as usize;
            let c = context(byte as u8);
            if col == classes.len() {
                classes.push(c);
            }
            if *classes.get(col)? != c {
                return None;
            }
        }
        if classes.len() != width {
            return None;
        }

        let cells = full_rows * width;
        let tail = states - full_rows;
        if 2 * (states + cells) + 8 * tail + 3 * count > r.0.len() {
            return None;
        }
        let mut ids = Vec::with_capacity(states);
        for id in 0..states {
            let report = r.u16()?;
            if report != UNKNOWN && (id == 0 || report as usize >= reports) {
                return None;
            }
            ids.push(report);
        }
        let rows = r
            .take(2 * cells)?
            .as_chunks::<2>()
            .0
            .iter()
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .collect::<Box<[_]>>();
        let mut sparse = Vec::with_capacity(tail);
        for _ in 0..tail {
            let parent = r.u16()?;
            let target = r.u16()?;
            let mask = r.u32()?;
            if parent as usize >= HOT
                || (width < 32 && mask >> width != 0)
                || (mask == 0) != (target == UNKNOWN)
            {
                return None;
            }
            let mut active = mask;
            while active != 0 {
                let col = active.trailing_zeros() as usize;
                if rows[parent as usize * width + col] == target {
                    return None;
                }
                active &= active - 1;
            }
            sparse.push(Sherman {
                parent,
                target,
                mask,
            });
        }
        let mut triggers = Vec::with_capacity(count);
        for _ in 0..count {
            let length = r.u8()? as usize;
            if !(2..=8).contains(&length) {
                return None;
            }
            triggers.push(Noodle::exact(r.take(length)?)?);
        }
        let mut table = McClellan16 {
            remap,
            width,
            rows,
            reports: ids.into_boxed_slice(),
            boundary,
            full_rows,
            pairs: None,
            loops: Box::default(),
            fresh: 0,
            follow: Box::default(),
            sparse: sparse.into_boxed_slice(),
            reset: Shufti::new(&[false; 256]),
            triggers: triggers.into_boxed_slice(),
        };
        table.validate_rows()?;
        table.fresh = table.fresh_rows()?;
        table.pairs = table.build_pairs();
        table.loops = table.build_loops();
        Some(Self {
            reports,
            ends,
            looks,
            dfa: Some(Box::new(Dfa::McClellan16(Box::new(table)))),
            ..Self::default()
        })
    }
}
