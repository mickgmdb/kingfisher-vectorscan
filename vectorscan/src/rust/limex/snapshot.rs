//! Portable, untagged block LimEx tables. All addresses are derived from
//! counts or checked indices. McClellan-16 has a distinct row encoding.
//! Streams and other DFA types use the source archive.

use super::{
    compile::{MAX_POSITIONS, MAX_WORK},
    mcclellan::Alphabet,
    prefix::{Prefixes, Program},
    Edge, Limex, Word, ACCEPT, EDGE_MASK, SOM, UCP_NONWORD, UCP_WORD, UNICODE, UTF8_BOUNDARY,
};
use crate::rust::checkpoint::Reader;

// The 18 Look variants, FINAL_LF and UTF8_BOUNDARY, plus both UCP tests.
// In particular exclude REPORT_BACK, which needs fuzzy report storage.
const ASSERTIONS: u32 = (UTF8_BOUNDARY * 2 - 1) | UCP_WORD | UCP_NONWORD;

// One to 256 masks per reach map. With this bit set a second array
// of the same length selects the exceptions possible on each byte.
const FILTERED: u16 = 1 << 15;

// Position counts fit in 19 bits. The high bit of the first end marks
// a V2 layout with a shared reach-map table. If the edge set count
// permits, each exceptional position uses a 16-bit set index too.
const SHARED: u32 = 1 << 31;

// Reserved assertion bits let older readers reject unfamiliar layouts
// before interpreting the body as an ordinary position graph.
// A prefix bank uses the guarded table for the original roots, even
// when no assertion is required. Rebuild matchers and local suffix
// machines from the checked position graph.
const PREFIXES: u32 = 1 << 29;
const STATIC16: u32 = 1 << 30;
const _: () = assert!((STATIC16 | PREFIXES) & ASSERTIONS == 0);
const _: () = assert!(MAX_POSITIONS < SHARED as usize);

fn narrow(shared: bool, sets: usize) -> bool {
    // Set zero is empty and the final offset terminates the last set.
    shared && sets <= u16::MAX as usize + 2
}

impl Limex {
    fn prefix_bank(&self) -> Option<&Prefixes> {
        match self.prefixes.as_deref()? {
            Program::General(bank) => Some(bank),
            _ => None,
        }
    }

    pub(in crate::rust) fn can_snapshot(&self) -> bool {
        if self.static_table() {
            return true;
        }
        self.reports > 1
            && (self.can_select() || self.prefix_bank().is_some())
            && self.dfa.is_none()
            && !self.som
            && (self.first == 0
                || matches!(
                    self.run_class.as_deref(),
                    Some(super::fixed::Run::Classes(_))
                ))
            && self.mandatory.is_none()
            && !self.words.is_empty()
            && self.relative_width == 0
            && self.looks & !ASSERTIONS == 0
    }

    fn share_maps(&self) -> bool {
        // Keep small graphs on the original inline layout. Sharing must
        // cover the table lengths and one 16-bit index per word.
        let words = self.words.len();
        words >= 64 && 8 + 256 * self.reach_maps.len() + 2 * words <= 256 * words
    }

    fn exception_count(&self) -> usize {
        self.words
            .iter()
            .map(|word| word.exception.count_ones() as usize)
            .sum()
    }

    pub(in crate::rust) fn snapshot_size(&self) -> usize {
        if let Some(super::dfa::Dfa::McClellan16(table)) = self.dfa.as_deref() {
            return 4 + 4 * self.ends.len() + table.snapshot_size();
        }
        let shared = self.share_maps();
        let maps = if shared {
            8 + 256 * self.reach_maps.len() + 2 * self.words.len()
        } else {
            256 * self.words.len()
        };
        let width = if narrow(shared, self.edge_sets.len()) {
            2
        } else {
            4
        };
        // Assertion mask, three length fields and the report boundaries.
        16 + 4 * self.ends.len()
            + (32 + 2) * self.words.len()
            + maps
            + 8 * self.reach_table.len()
            + 8 * (self
                .prefix_bank()
                .map_or(self.guarded.len(), |bank| bank.roots().count())
                + self.edges.len())
            + 4 * self.edge_sets.len()
            + width * self.exception_count()
    }

    pub(in crate::rust) fn write_snapshot(&self, out: &mut Vec<u8>) {
        if let Some(super::dfa::Dfa::McClellan16(table)) = self.dfa.as_deref() {
            out.extend_from_slice(&(STATIC16 | self.looks).to_le_bytes());
            for &end in &self.ends {
                out.extend_from_slice(&(end as u32).to_le_bytes());
            }
            return table.write_snapshot(out);
        }
        let bank = self.prefix_bank();
        let tag = if bank.is_some() { PREFIXES } else { 0 };
        out.extend_from_slice(&(self.looks | tag).to_le_bytes());
        let shared = self.share_maps();
        let mut tag = if shared { SHARED } else { 0 };
        for &end in &self.ends {
            out.extend_from_slice(&((end as u32) | tag).to_le_bytes());
            tag = 0;
        }
        if shared {
            out.extend_from_slice(&(self.reach_maps.len() as u32).to_le_bytes());
            out.extend_from_slice(&(self.reach_table.len() as u32).to_le_bytes());
            for map in &self.reach_maps {
                out.extend_from_slice(map);
            }
        }
        let mut initial = vec![0; self.words.len()];
        if matches!(
            self.run_class.as_deref(),
            Some(super::fixed::Run::Classes(_))
        ) {
            initial[0] = self.first;
        }
        for &(word, mask) in self.starts.iter().flatten() {
            initial[word] |= mask;
        }
        for (i, w) in self.words.iter().enumerate() {
            for mask in [w.shift, w.stay, w.exception, initial[i]] {
                out.extend_from_slice(&mask.to_le_bytes());
            }
            let stop = self
                .words
                .get(i + 1)
                .map_or(self.reach_table.len(), |next| next.reach_base as usize);
            let masks = &self.reach_table[w.reach_base as usize..stop];
            let count = if w.exception_offset == 0 {
                masks.len() as u16
            } else {
                debug_assert_eq!(masks.len(), 2 * usize::from(w.exception_offset));
                FILTERED | w.exception_offset
            };
            out.extend_from_slice(&count.to_le_bytes());
            if shared {
                out.extend_from_slice(&w.reach_map.to_le_bytes());
            } else {
                out.extend_from_slice(&self.reach_maps[w.reach_map as usize]);
                for mask in masks {
                    out.extend_from_slice(&mask.to_le_bytes());
                }
            }
        }
        if shared {
            // Keep these contiguous so the whole table can be copied
            // at once on little-endian targets.
            let start = out.len();
            out.resize(start + self.reach_table.len() * 8, 0);
            for (dst, mask) in out[start..]
                .as_chunks_mut::<8>()
                .0
                .iter_mut()
                .zip(&self.reach_table)
            {
                dst.copy_from_slice(&mask.to_le_bytes());
            }
        }
        let mut tables = [&self.guarded, &self.edges].into_iter();
        if let Some(bank) = bank {
            tables.next();
            out.extend_from_slice(&(bank.roots().count() as u32).to_le_bytes());
            for edge in bank.roots() {
                out.extend_from_slice(&edge.dest.to_le_bytes());
                out.extend_from_slice(&edge.guard.to_le_bytes());
            }
        }
        for table in tables {
            out.extend_from_slice(&(table.len() as u32).to_le_bytes());
            let start = out.len();
            out.resize(start + table.len() * 8, 0);
            for (dst, edge) in out[start..].as_chunks_mut::<8>().0.iter_mut().zip(table) {
                dst[..4].copy_from_slice(&edge.dest.to_le_bytes());
                dst[4..].copy_from_slice(&edge.guard.to_le_bytes());
            }
        }
        out.extend_from_slice(&(self.edge_sets.len() as u32).to_le_bytes());
        let start = out.len();
        out.resize(start + self.edge_sets.len() * 4, 0);
        for (dst, offset) in out[start..]
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(&self.edge_sets)
        {
            dst.copy_from_slice(&offset.to_le_bytes());
        }
        if narrow(shared, self.edge_sets.len()) {
            self.write_indices::<2>(out);
        } else {
            self.write_indices::<4>(out);
        }
    }

    fn write_indices<const WIDTH: usize>(&self, out: &mut Vec<u8>) {
        let start = out.len();
        out.resize(start + self.exception_count() * WIDTH, 0);
        let mut columns = &mut out[start..];
        for (w, word) in self.words.iter().enumerate() {
            let mut expanded;
            let entries = if self.compressed_exceptions() {
                expanded = [0u32; 64];
                self.expand_word(w, &mut expanded);
                expanded.as_slice()
            } else {
                &self.exceptions[w * 64..]
            };
            let mut bits = word.exception;
            let (row, rest) = columns.split_at_mut(bits.count_ones() as usize * WIDTH);
            columns = rest;
            if bits == u64::MAX {
                // Dense words can mask and narrow a full vector at once.
                for (dst, index) in row.as_chunks_mut::<WIDTH>().0.iter_mut().zip(entries) {
                    dst.copy_from_slice(&(index & EDGE_MASK).to_le_bytes()[..WIDTH]);
                }
            } else {
                for dst in row.as_chunks_mut::<WIDTH>().0 {
                    let index = entries[bits.trailing_zeros() as usize] & EDGE_MASK;
                    dst.copy_from_slice(&index.to_le_bytes()[..WIDTH]);
                    bits &= bits - 1;
                }
            }
        }
    }

    pub(in crate::rust) fn read_snapshot(r: &mut Reader<'_>, reports: usize) -> Option<Self> {
        let looks = r.u32()?;
        if looks & STATIC16 != 0 {
            return Self::read_static(r, reports, looks & !STATIC16);
        }
        let prefixes = looks & PREFIXES != 0;
        let looks = looks & !PREFIXES;
        if looks & !ASSERTIONS != 0 || reports > r.0.len() / 4 {
            return None;
        }
        let mut ends = Vec::with_capacity(reports);
        let mut positions = 0;
        let mut shared = false;
        for i in 0..reports {
            let mut field = r.u32()?;
            if i == 0 && field & SHARED != 0 {
                shared = true;
                field &= !SHARED;
            }
            let end = field as usize;
            if end < positions || end > MAX_POSITIONS {
                return None;
            }
            ends.push(end);
            positions = end;
        }
        let words = positions.div_ceil(64);
        let map_width = if shared { 2 } else { 256 };
        if words == 0 || words > r.0.len() / (32 + 2 + map_width + 8) {
            return None;
        }
        let mut nfa = Self {
            reports,
            looks,
            ends,
            words: Vec::with_capacity(words),
            ..Self::default()
        };
        let mut next_map = 0;
        let mut cells = 0;
        let mut maps = if shared {
            let count = r.count(words, 256)?;
            cells = r.count(words * 512, 8)?;
            if count == 0 || cells < words || 256 * count + 8 * cells + 36 * words > r.0.len() {
                return None;
            }
            nfa.reach_maps.reserve_exact(count);
            for _ in 0..count {
                nfa.reach_maps.push(r.bytes()?);
            }
            nfa.reach_table.reserve_exact(cells);
            None
        } else {
            Some(super::ReachMaps::new(words))
        };
        // Shared layouts place all fixed-width word records before
        // the masks. Legacy records keep the masks inline.
        let mut records = if shared {
            Some(Reader(r.take(36 * words)?))
        } else {
            None
        };
        for i in 0..words {
            let header = records.as_mut().unwrap_or(r);
            let valid = u64::MAX >> (64 - (positions - i * 64).min(64));
            let shift = header.u64()?;
            let stay = header.u64()?;
            let exception = header.u64()?;
            let initial = header.u64()?;
            let field = header.u16()?;
            let count = usize::from(field & !FILTERED);
            let exception_offset = if field & FILTERED != 0 {
                count as u16
            } else {
                0
            };
            let map_id = if let Some(maps) = &mut maps {
                maps.intern(&mut nfa.reach_maps, header.bytes()?)
            } else {
                let id = usize::from(header.u16()?);
                if id > next_map
                    || nfa.reach_table.len() + count + usize::from(exception_offset) > cells
                {
                    return None;
                }
                if id == next_map {
                    next_map += 1;
                }
                id as u16
            };
            let reach_map = nfa.reach_maps.get(map_id as usize)?;
            if (shift | stay | exception | initial) & !valid != 0
                || !(1..=256).contains(&count)
                || reach_map.iter().copied().max()? as usize >= count
            {
                return None;
            }
            let reach_base = nfa.reach_table.len();
            let masks = count + usize::from(exception_offset);
            nfa.reach_table.extend(
                r.take(8 * masks)?
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .copied()
                    .map(u64::from_le_bytes),
            );
            let (reach, gates) = nfa.reach_table[reach_base..].split_at(count);
            // All active bits must fit their word. A gate may select only
            // positions with validated outgoing exceptions.
            let reachable = reach.iter().fold(0u64, |a, m| a | *m);
            if (reachable & !valid) != 0 || gates.iter().fold(0u64, |a, m| a | *m) & !exception != 0
            {
                return None;
            }
            if initial != 0 {
                if initial & !reachable != 0 {
                    return None;
                }
                // Rebuild byte-specific rows so all roots belong to the
                // right class and are strictly ordered, one per word.
                nfa.starts.resize_with(256, Vec::new);
                for (row, &code) in nfa.starts.iter_mut().zip(reach_map) {
                    let mask = initial & nfa.reach_table[reach_base + code as usize];
                    if mask != 0 {
                        row.push((i, mask));
                    }
                }
            }
            nfa.words.push(Word {
                shift,
                stay,
                exception,
                exception_offset,
                reach_map: map_id,
                reach_base: reach_base as u32,
            });
        }
        if shared && (next_map != nfa.reach_maps.len() || nfa.reach_table.len() != cells) {
            return None;
        }
        // Inline snapshots grow the reach table one word at a time.
        // Release spare capacity before the graph becomes immutable.
        nfa.reach_table.shrink_to_fit();
        nfa.reach_maps.shrink_to_fit();
        for row in &mut nfa.starts {
            row.shrink_to_fit();
        }
        // A forward transition at the final bit would read the next
        // word. A transition across a report boundary would bypass
        // selection and activate a different expression.
        for &end in &nfa.ends {
            if end != 0 && nfa.words[(end - 1) / 64].shift & (1 << ((end - 1) % 64)) != 0 {
                return None;
            }
        }
        let max_roots = if prefixes { 4096 } else { MAX_WORK };
        for (table, limit) in [(&mut nfa.guarded, max_roots), (&mut nfa.edges, MAX_WORK)] {
            let len = r.count(limit, 8)?;
            table.reserve_exact(len);
            for _ in 0..len {
                let dest = r.u32()?;
                let guard = r.u32()?;
                let max = if dest & ACCEPT == 0 {
                    positions
                } else {
                    reports
                };
                if dest & SOM != 0 || (dest & !ACCEPT) as usize >= max || guard & !looks != 0 {
                    return None;
                }
                table.push(Edge { dest, guard });
            }
        }

        let count = r.count(positions + 2, 4)?;
        if count < 2 || r.u32()? != 0 || r.u32()? != 0 {
            return None;
        }
        nfa.edge_sets.reserve_exact(count);
        nfa.edge_sets.extend([0, 0]);
        let mut last = 0;
        for _ in 2..count {
            let offset = r.u32()?;
            if offset <= last || offset as usize > nfa.edges.len() {
                return None;
            }
            nfa.edge_sets.push(offset);
            last = offset;
        }
        if last as usize != nfa.edges.len() {
            return None;
        }
        nfa.exceptions = vec![0; positions];
        if narrow(shared, count) {
            nfa.read_indices::<2>(r)?;
        } else {
            nfa.read_indices::<4>(r)?;
        }
        if prefixes {
            if !nfa.starts.is_empty() {
                return None;
            }
            nfa.prefixes = Some(Box::new(Program::General(Prefixes::build(&nfa)?)));
            nfa.guarded = Vec::new();
            nfa.guarded_accepts = false;
            nfa.verify_tables();
            return Some(nfa);
        }
        nfa.guarded_accepts = nfa.guarded.iter().any(|e| e.dest & ACCEPT != 0);
        if words >= 8 && looks & UNICODE == 0 {
            nfa.alphabet = Some(Alphabet::from_packed(&nfa.reach_maps));
        }
        nfa.accel = nfa.build_accel(None);
        nfa.verify_tables();
        Some(nfa)
    }

    fn read_indices<const WIDTH: usize>(&mut self, r: &mut Reader<'_>) -> Option<()> {
        let mut budget = MAX_WORK.checked_sub(self.guarded.len())?;
        let count = self.edge_sets.len();
        let mut owner = 0;
        let mut first_set = 1;
        let mut next_set = 1;
        for (w, word) in self.words.iter().enumerate() {
            let mut bits = word.exception;
            let indices = r.take(bits.count_ones() as usize * WIDTH)?;
            for entry in indices.as_chunks::<WIDTH>().0 {
                let pos = w * 64 + bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let index = if WIDTH == 2 {
                    usize::from(u16::from_le_bytes(entry.as_slice().try_into().unwrap()))
                } else {
                    u32::from_le_bytes(entry.as_slice().try_into().unwrap()) as usize
                };
                while self.ends[owner] <= pos {
                    owner += 1;
                    first_set = next_set;
                }
                // The compiler interns edge sets in order of first use.
                // An expression may reuse only its own earlier sets.
                if !(first_set..=next_set).contains(&index) || index >= count - 1 {
                    return None;
                }
                self.exceptions[pos] = index as u32;
                // The budget covers expanded edges. A forged table with
                // many references to a single large set must stay bounded.
                let lo = self.edge_sets[index] as usize;
                let hi = self.edge_sets[index + 1] as usize;
                budget = budget.checked_sub(hi - lo)?;
                if index < next_set {
                    continue;
                }
                next_set += 1;
                let start = if owner == 0 { 0 } else { self.ends[owner - 1] };
                for edge in &self.edges[lo..hi] {
                    if edge.dest & ACCEPT != 0 {
                        if (edge.dest & !ACCEPT) as usize != owner {
                            return None;
                        }
                    } else if !(start..self.ends[owner]).contains(&(edge.dest as usize)) {
                        return None;
                    }
                }
            }
        }
        if next_set != count - 1 {
            return None;
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn largest_short_index_and_first_wide_index_survive_roundtrip() {
        // One unique self-loop per position, including the last position
        // of each report. All words share the same byte-to-column map.
        for n in [65_535usize, 65_536] {
            let mut graph = Limex {
                reports: 2,
                ends: vec![32_768, n],
                reach_maps: vec![[0; 256]],
                edge_sets: vec![0, 0],
                ..Limex::default()
            };
            for start in (0..n).step_by(64) {
                let bits = u64::MAX >> (64 - (n - start).min(64));
                graph.words.push(Word {
                    reach_base: graph.reach_table.len() as u32,
                    exception: bits,
                    ..Word::default()
                });
                graph.reach_table.push(bits);
            }
            for dest in 0..n as u32 {
                graph.edges.push(Edge { dest, guard: 0 });
                graph.edge_sets.push(dest + 1);
                graph.exceptions.push(dest + 1);
            }
            assert!(graph.share_maps());
            assert_eq!(narrow(true, graph.edge_sets.len()), n == 65_535);
            let mut bytes = Vec::new();
            graph.write_snapshot(&mut bytes);
            assert_eq!(bytes.len(), graph.snapshot_size());
            let mut r = Reader(&bytes);
            let restored = Limex::read_snapshot(&mut r, 2).unwrap();
            assert!(r.0.is_empty());
            assert_eq!(restored.exceptions, graph.exceptions);
        }
    }
}
