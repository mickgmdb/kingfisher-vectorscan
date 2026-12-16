//! Large streaming banks often repeat an entire sequence of exceptional
//! transitions. Use a shared table when that reduces the storage cost.
//! Graph compilation and snapshot validation always use the plain layout.
use super::{Limex, EDGE_BITS, EDGE_MASK};

use super::selection::BIAS;
const WIDTH: usize = 8;
const MIN_SAVINGS: usize = 2048;
const MAX_SETS: usize = 1 << (u32::BITS - EDGE_BITS);

impl Limex {
    // An empty index table on a nonempty graph uses the word masks.
    // Shared rows save at least 2048 entries and cannot be confused
    // with a dense table padded by up to 63 positions.
    #[inline(always)]
    pub(super) fn compressed_exceptions(&self) -> bool {
        (self.exceptions.is_empty() && !self.words.is_empty())
            || self.exceptions.len() + MIN_SAVINGS <= self.words.len() * 64
    }

    #[inline(always)]
    pub(super) fn exception(&self, pos: usize) -> (usize, Option<usize>) {
        if self.compressed_exceptions() {
            if self.exceptions.is_empty() {
                return (self.mask_index(pos), None);
            }
            let base = self.exceptions[pos / WIDTH] as usize;
            let item = self.exceptions[base + (pos % WIDTH)];
            (
                (item >> EDGE_BITS) as usize,
                ((item & EDGE_MASK) as usize).checked_sub(1),
            )
        } else {
            let item = self.exceptions[pos];
            let code = (item >> EDGE_BITS) as usize;
            (
                (item & EDGE_MASK) as usize,
                (code != 0).then(|| pos + code - BIAS),
            )
        }
    }

    #[inline(always)]
    pub(super) unsafe fn exception_unchecked(&self, pos: usize) -> (usize, Option<usize>) {
        debug_assert!(self.tables_verified);
        if self.compressed_exceptions() {
            if self.exceptions.is_empty() {
                let w = pos / 64;
                let idx =
                    unsafe { ((self.words.get_unchecked(w).exception >> (pos % 64)) & 1) as usize };
                return (idx, None);
            }
            let base = unsafe { *self.exceptions.get_unchecked(pos / WIDTH) as usize };
            let item = unsafe { *self.exceptions.get_unchecked(base + (pos % WIDTH)) };
            (
                (item >> EDGE_BITS) as usize,
                ((item & EDGE_MASK) as usize).checked_sub(1),
            )
        } else {
            let item = unsafe { *self.exceptions.get_unchecked(pos) };
            let code = (item >> EDGE_BITS) as usize;
            (
                (item & EDGE_MASK) as usize,
                (code != 0).then(|| pos + code - BIAS),
            )
        }
    }

    pub(super) fn check_exceptions(&self, n: usize, set_count: usize) -> bool {
        let compressed = self.compressed_exceptions();
        if compressed && self.exceptions.is_empty() {
            return set_count >= 2;
        }
        for (w, word) in self.words.iter().enumerate() {
            let mut any_gate = word.exception;
            if word.exception_offset != 0 {
                let map = &self.reach_maps[word.reach_map as usize];
                let base = word.reach_base as usize + word.exception_offset as usize;
                let max_col = map.iter().copied().max().unwrap_or(0) as usize;
                for col in 0..=max_col {
                    any_gate |= self.reach_table[base + col];
                }
            }
            while any_gate != 0 {
                let pos = w * 64 + any_gate.trailing_zeros() as usize;
                any_gate &= any_gate - 1;
                if compressed {
                    let Some(&base) = self.exceptions.get(pos / WIDTH) else {
                        return false;
                    };
                    let Some(&item) = (base as usize)
                        .checked_add(pos % WIDTH)
                        .and_then(|idx| self.exceptions.get(idx))
                    else {
                        return false;
                    };
                    let set = (item >> EDGE_BITS) as usize;
                    if set >= set_count {
                        return false;
                    }
                    if let Some(dest) = ((item & EDGE_MASK) as usize).checked_sub(1) {
                        if dest / 64 >= n {
                            return false;
                        }
                    }
                } else {
                    let Some(&item) = self.exceptions.get(pos) else {
                        return false;
                    };
                    let set = (item & EDGE_MASK) as usize;
                    if set >= set_count {
                        return false;
                    }
                    let code = (item >> EDGE_BITS) as usize;
                    if code != 0 {
                        let Some(dest) = (pos + code).checked_sub(BIAS) else {
                            return false;
                        };
                        if dest / 64 >= n {
                            return false;
                        }
                    }
                }
            }
        }
        true
    }

    #[inline]
    fn mask_index(&self, pos: usize) -> usize {
        ((self.words[pos / 64].exception >> (pos % 64)) & 1) as usize
    }

    // Long class chains often have only the empty edge set and a
    // single terminal set. Prove that the per-word exception bits are
    // the exact indices, including the absence of direct displacements.
    // Run after root selection, which can rewrite dense entries.
    pub(in crate::rust) fn compact_single_report(&mut self) {
        if self.reports == 1
            && self.edge_sets.len() == 3
            && self.exceptions.len() >= 64
            && self.exceptions.len() == self.positions()
            && self.words.len() == self.positions().div_ceil(64)
            && self
                .exceptions
                .iter()
                .enumerate()
                .all(|(pos, &v)| v as usize == self.mask_index(pos))
        {
            self.exceptions = Vec::new();
            self.verify_tables();
        }
    }

    pub(super) fn expand_word(&self, w: usize, expanded: &mut [u32; 64]) {
        if self.exceptions.is_empty() {
            *expanded = std::array::from_fn(|i| self.mask_index(64 * w + i) as u32);
            return;
        }
        for (i, row) in expanded.as_chunks_mut::<WIDTH>().0.iter_mut().enumerate() {
            let base = self.exceptions[(w * 64) / WIDTH + i] as usize;
            for (dst, entry) in row.iter_mut().zip(&self.exceptions[base..]) {
                *dst = *entry >> EDGE_BITS;
            }
        }
    }

    pub(super) fn compress_exceptions(&mut self) {
        let n = self.exceptions.len();
        // A compact row stores the edge-set ID and an absolute singleton
        // destination plus one. Codes that differ only because the source
        // changed can then share one table entry.
        if n < 16384 || self.compressed_exceptions() || self.edge_sets.len() > MAX_SETS + 1 {
            return;
        }
        let rows = n.div_ceil(64) * (64 / WIDTH);
        let mut table = vec![0u32; (rows * 2).next_power_of_two()];
        let mut packed = Vec::with_capacity(n / 2);
        packed.resize(rows, 0u32);
        for i in 0..rows {
            let mut block = [0u32; WIDTH];
            let mut key = 0u64;
            for (j, item) in block.iter_mut().enumerate() {
                let pos = i * WIDTH + j;
                if pos < n {
                    let (index, dest) = self.exception(pos);
                    *item = (index as u32) << EDGE_BITS | dest.map_or(0, |d| d as u32 + 1);
                }
                key = key.rotate_left(9) ^ u64::from(*item);
            }
            let hash = key.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32;
            let mask = table.len() - 1;
            let mut base = packed.len();
            if packed.len() + WIDTH + MIN_SAVINGS > n {
                return;
            }
            // Limit work on adversarial inputs. A collision can only lose
            // sharing because each hit compares the entire block.
            for j in 0..8 {
                let slot = &mut table[(hash as usize + j) & mask];
                if *slot == 0 {
                    *slot = base as u32;
                    break;
                }
                let prev = *slot as usize;
                if packed[prev..prev + WIDTH] == block {
                    base = prev;
                    break;
                }
            }
            if base == packed.len() {
                packed.extend_from_slice(&block);
            }
            packed[i] = base as u32;
        }
        packed.shrink_to_fit();
        self.exceptions = packed;
        self.verify_tables();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rust::{
        checkpoint::Reader,
        limex::{Edge, Word},
    };

    #[test]
    fn compressed_exceptions_preserve_graph_and_snapshot() {
        // Two independent reports with shared targets, sparse and full
        // exception masks, and a final partial word. As the source moves,
        // the direct displacement enters and exits its encoding range.
        let n = 32773usize;
        let mut graph = Limex {
            reports: 2,
            ends: vec![n / 2, n],
            reach_maps: vec![[0; 256]],
            edges: vec![
                Edge {
                    dest: 8192,
                    guard: 0,
                },
                Edge {
                    dest: n as u32 - 1,
                    guard: 0,
                },
            ],
            edge_sets: vec![0, 0, 1, 2],
            exceptions: vec![0; n],
            ..Limex::default()
        };
        for (w, entries) in graph.exceptions.chunks_mut(64).enumerate() {
            let mut bits = 0;
            for (bit, entry) in entries.iter_mut().enumerate() {
                if w % 3 != 1 || bit % 2 == 0 {
                    *entry = if w * 64 + bit < n / 2 { 1 } else { 2 };
                    bits |= 1u64 << bit;
                }
            }
            graph.words.push(Word {
                exception: bits,
                reach_base: w as u32,
                ..Word::default()
            });
            graph.reach_table.push(bits);
        }
        graph.split_roots(&[true, true], 0);
        let mut wire = Vec::new();
        graph.write_snapshot(&mut wire);
        let plain = graph.clone();
        graph.compress_exceptions();
        assert!(graph.compressed_exceptions());
        for i in 0..n {
            assert_eq!(graph.exception(i), plain.exception(i));
            assert_eq!(graph.outgoing(i), plain.outgoing(i));
        }
        assert_eq!(graph.snapshot_size(), wire.len());
        let mut packed = Vec::new();
        graph.write_snapshot(&mut packed);
        assert_eq!(packed, wire);
        let mut reader = Reader(&packed);
        let mut restored = Limex::read_snapshot(&mut reader, 2).unwrap();
        assert!(reader.0.is_empty());
        restored.split_roots(&[true, true], 0);
        restored.compress_exceptions();
        assert_eq!(restored.exceptions, graph.exceptions);
    }

    #[test]
    fn implicit_single_report_indices_preserve_transitions_and_snapshot() {
        for width in [61, 62, 63, 2048] {
            let hir = regex_syntax::ParserBuilder::new()
                .unicode(false)
                .utf8(false)
                .build()
                .parse(&format!("[a-z]{{2}}[^a]{{{width}}}[a-z]"))
                .unwrap();
            let mut graph = Limex::position_graph(&[(&hir, false)], &[]).unwrap();
            let plain = graph.clone();
            let mut bytes = Vec::new();
            plain.write_snapshot(&mut bytes);
            graph.compact_single_report();
            assert!(graph.compressed_exceptions());
            assert!(graph.exceptions.is_empty());
            for i in 0..graph.positions() {
                assert_eq!(graph.exception(i), plain.exception(i));
                assert_eq!(graph.outgoing(i), plain.outgoing(i));
            }
            let mut packed = Vec::new();
            graph.write_snapshot(&mut packed);
            assert_eq!(packed, bytes);
            let mut reader = Reader(&packed);
            let mut copy = Limex::read_snapshot(&mut reader, 1).unwrap();
            assert!(reader.0.is_empty());
            copy.compact_single_report();
            assert!(copy.exceptions.is_empty());
            assert_eq!(copy.heap_bytes(), graph.heap_bytes());

            let mut changed = plain.clone();
            changed.exceptions[0] = 1 << EDGE_BITS;
            changed.compact_single_report();
            assert!(!changed.compressed_exceptions());
        }
    }

    #[test]
    fn unshared_or_wide_edge_sets_stay_flat() {
        let mut g = Limex {
            words: vec![Word::default(); 256],
            exceptions: (0..16384).map(|i| (i / 8) % 8191).collect(),
            edge_sets: vec![0; 8193],
            ..Limex::default()
        };
        let original = g.exceptions.clone();
        g.compress_exceptions();
        assert_eq!(g.exceptions, original);
        g.edge_sets.push(0);
        g.exceptions.fill(8192);
        g.compress_exceptions();
        assert!(!g.compressed_exceptions());
        g.edge_sets.pop();
        g.exceptions.fill(8191);
        g.compress_exceptions();
        assert!(g.compressed_exceptions());
        assert_eq!(g.exception(0), (8191, None));
    }
}
