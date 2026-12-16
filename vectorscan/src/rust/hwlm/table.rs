// Copyright (c) 2015-2020, Intel Corporation
// Copyright (c) 2020-2025, VectorCamp PC
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Relocatable HWLM confirmation records, group control and masked streams.
//! Based on fdr_compile.cpp, teddy_compile.cpp, fdr_exec.h and fdr_confirm.h.
//! Every offset in the table is a word index. There are no stored pointers.

/// Literal input with an optional supplementary constraint on the last 8 bytes.
#[derive(Debug, Clone, Copy)]
pub struct Entry<'a> {
    pub bytes: &'a [u8],
    pub mask: &'a [u8],
    pub compare: &'a [u8],
    pub groups: u64,
    pub id: u32,
    pub caseless: bool,
    pub no_runs: bool,
}

#[derive(Clone, Copy)]
struct Layout {
    buckets: usize,
    masks: usize,
    packed: bool,
}

impl Layout {
    fn new(hint: u64) -> Option<Self> {
        match hint {
            0 => Some(Self {
                buckets: 8,
                masks: 0,
                packed: true,
            }),
            3..=18 => Some(Self {
                buckets: if hint < 11 { 16 } else { 8 },
                masks: 1 + (hint as usize - 3) % 8 / 2,
                packed: hint.is_multiple_of(2),
            }),
            _ => None,
        }
    }

    fn filter_len(self) -> usize {
        if self.masks == 0 {
            256
        } else {
            self.masks * 32
        }
    }
}

// Record words are mask, compare, enabled groups and metadata. Byte zero in
// the low bits is the most recent byte. A single AND+compare confirms a hit.
fn confirm(entry: Entry<'_>) -> Option<[u64; 4]> {
    let width = entry.bytes.len().max(entry.mask.len());
    if entry.bytes.is_empty() || width > 8 || entry.mask.len() != entry.compare.len() {
        return None;
    }
    let mut mask = 0;
    let mut cmp = 0;
    for (i, &b) in entry.bytes.iter().rev().enumerate() {
        let bits = if entry.caseless && b.is_ascii_alphabetic() {
            0xdf
        } else {
            0xff
        };
        mask |= u64::from(bits) << (8 * i);
        cmp |= u64::from(b & bits) << (8 * i);
    }
    for (i, (&m, &v)) in entry.mask.iter().zip(entry.compare).rev().enumerate() {
        let add = u64::from(m) << (8 * i);
        let expected = u64::from(v) << (8 * i);
        if (cmp ^ expected) & mask & add != 0 || expected & !add != 0 {
            return None;
        }
        mask |= add;
        cmp |= expected;
    }
    let metadata = u64::from(entry.id) | ((width as u64) << 32) | (u64::from(entry.no_runs) << 40);
    Some([mask, cmp, entry.groups, metadata])
}

/// Build a stride-one FDR rejection table (hint zero) or 1–4 Teddy nibble
/// masks (hints 3–18), followed by per-bucket confirmation lists.
pub fn compile(hint: u32, entries: &[Entry<'_>]) -> Option<Vec<u64>> {
    let layout = Layout::new(hint.into())?;
    let mut buckets = vec![Vec::new(); layout.buckets];
    let mut table = vec![u64::MAX; 2 + layout.buckets + 1 + layout.filter_len()];
    table[1] = hint.into();
    let filter = &mut table[3 + layout.buckets..];
    for (index, &entry) in entries.iter().enumerate() {
        let record = confirm(entry)?;
        let [mask, cmp, _, _] = record;
        // Packed tables group shared suffixes. Unpacked tables distribute
        // entries cyclically and always confirm collisions in the same bucket.
        let bucket = if layout.packed {
            (cmp ^ (cmp >> 4) ^ (cmp >> 8)) as usize % layout.buckets
        } else {
            index % layout.buckets
        };
        buckets[bucket].push(record);
        let accept = |pos: usize, value: u8, bits: u8| {
            let mask_byte = (mask >> (pos * 8)) as u8;
            (value & mask_byte & bits) == ((cmp >> (pos * 8)) as u8 & bits)
        };
        if layout.masks == 0 {
            // Each bit rejects a bucket at one of eight future offsets.
            for (byte, word) in filter.iter_mut().enumerate() {
                for i in 0..8 {
                    if accept(i, byte as u8, 0xff) {
                        *word &= !(1 << (8 * i + bucket));
                    }
                }
            }
        } else {
            for i in 0..layout.masks {
                for nibble in 0..16 {
                    if accept(i, nibble as u8, 0xf) {
                        filter[32 * i + nibble] &= !(1 << bucket);
                    }
                    if accept(i, (nibble as u8) << 4, 0xf0) {
                        filter[32 * i + 16 + nibble] &= !(1 << bucket);
                    }
                }
            }
        }
    }
    for (i, list) in buckets.into_iter().enumerate() {
        table[2 + i] = table.len() as u64;
        for record in list {
            table.extend(record);
        }
    }
    table[2 + layout.buckets] = table.len() as u64;
    table[0] = table.len() as u64;
    Some(table)
}

/// A borrowed, pointer-free table. Inputs can be copied or moved between scans.
#[derive(Clone, Copy)]
pub struct Table<'a> {
    words: &'a [u64],
    layout: Layout,
}

impl<'a> Table<'a> {
    /// Validate the header and bucket boundaries before accepting words.
    pub fn from_words(words: &'a [u64]) -> Option<Self> {
        if *words.first()? != words.len() as u64 {
            return None;
        }
        let layout = Layout::new(*words.get(1)?)?;
        let first = 3 + layout.buckets + layout.filter_len();
        if words.len() < first {
            return None;
        }
        let mut prev = first as u64;
        for &next in &words[2..3 + layout.buckets] {
            if next < prev || next > words.len() as u64 || !(next - prev).is_multiple_of(4) {
                return None;
            }
            prev = next;
        }
        Some(Self { words, layout })
    }

    /// Emit zero-based inclusive match ends relative to the current input.
    /// The callback supplies the next group mask. A zero mask stops scanning.
    pub fn scan(
        self,
        history: &[u8],
        data: &[u8],
        start: usize,
        mut groups: u64,
        mut report: impl FnMut(usize, u32) -> u64,
    ) -> bool {
        let layout = self.layout;
        let filter = &self.words[3 + layout.buckets..];
        let mut previous = None;
        let mut last = 0u64;
        let mut state = 0u64;
        let history = &history[history.len().saturating_sub(7)..];
        let mut flood = None;
        for (i, &byte) in history.iter().chain(data).enumerate() {
            last = (last << 8) | u64::from(byte);
            if layout.masks == 0 {
                state = (state >> 8) | filter[byte as usize];
            }
            if i < history.len() || i - history.len() < start {
                continue;
            }
            let pos = i - history.len();
            let mut emit = |id: u32, no_runs: bool, enabled: u64| {
                if (no_runs && previous == Some(id)) || groups & enabled == 0 {
                    return false;
                }
                previous = Some(id);
                groups = report(pos, id);
                groups == 0
            };
            // Repeated bytes have constant candidate and confirmation sets
            // after a full window. Retain groups and no-runs checks at report time.
            if i >= 7 && last == 0x0101_0101_0101_0101u64 * u64::from(byte) {
                let (_, hits) = flood.get_or_insert_with(|| {
                    let begin = self.words[2] as usize;
                    let hits = self.words[begin..]
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .filter(|r| last & r[0] == r[1])
                        .map(|r| (r[3] as u32, r[3] >> 40 != 0, r[2]))
                        .collect::<Vec<_>>();
                    (byte, hits)
                });
                if hits
                    .iter()
                    .any(|&(id, noruns, enabled)| emit(id, noruns, enabled))
                {
                    return true;
                }
                continue;
            }
            flood = None;
            let mut rejected = state;
            if layout.masks != 0 {
                for j in 0..layout.masks {
                    let c = (last >> (8 * j)) as u8;
                    rejected |= filter[j * 32 + (c & 0xf) as usize]
                        | filter[j * 32 + 16 + (c >> 4) as usize];
                }
            }
            let mut candidates = !rejected & ((1 << layout.buckets) - 1);
            while candidates != 0 {
                let b = candidates.trailing_zeros() as usize;
                candidates &= candidates - 1;
                let begin = self.words[2 + b] as usize;
                let end = self.words[3 + b] as usize;
                for r in self.words[begin..end].as_chunks::<4>().0 {
                    let width = ((r[3] >> 32) & 0xff) as usize;
                    if i + 1 >= width
                        && last & r[0] == r[1]
                        && emit(r[3] as u32, r[3] >> 40 != 0, r[2])
                    {
                        return true;
                    }
                }
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masked_streams_all_layouts() {
        let a = Entry {
            bytes: b"a",
            mask: &[0xff, 0],
            compare: &[b'A', 0],
            groups: 1,
            id: 10,
            caseless: true,
            no_runs: false,
        };
        let b = Entry {
            bytes: b"aa",
            id: 11,
            groups: 2,
            mask: &[],
            compare: &[],
            ..a
        };
        let data = b"AaAaaAAAaAAAAAAAAAAAaAabAAA";
        for hint in std::iter::once(0).chain(3..=18) {
            let words = compile(hint, &[a, b]).unwrap();
            let table = Table::from_words(&words).unwrap();
            for split in 0..=data.len() {
                let mut actual = Vec::new();
                table.scan(&data[..split], &data[split..], 0, !0, |pos, id| {
                    actual.push((split + pos, id));
                    !0
                });
                actual.sort();
                let mut expected = Vec::new();
                for i in split.max(1)..data.len() {
                    let window = &data[i - 1..=i];
                    if window.eq_ignore_ascii_case(b"aa") {
                        if window[0] == b'A' {
                            expected.push((i, 10));
                        }
                        expected.push((i, 11));
                    }
                }
                assert_eq!(actual, expected);
            }
            assert!(table.scan(&[], data, 0, 1, |_, id| {
                assert_eq!(id, 10);
                0
            }));
        }
    }
}
