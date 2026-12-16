// Copyright (c) 2015-2020, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! A short literal needs just the length of the longest prefix that was
//! also a suffix of the previous writes. Its known spelling supplies the
//! exact history for Noodle's cross-buffer checks.
use super::hwlm::{noodle, noodle_key};
use regex_syntax::hir::{Hir, HirKind};

const MAX: usize = 64;

#[derive(Debug, Clone)]
pub(super) struct ShortLiteral {
    bytes: [u8; MAX],
    len: usize,
    key: usize,
}

impl ShortLiteral {
    pub(super) fn compile(hir: &Hir) -> Option<Self> {
        let HirKind::Literal(literal) = hir.kind() else {
            return None;
        };
        Self::exact(&literal.0)
    }

    #[inline(always)]
    pub(super) fn exact(word: &[u8]) -> Option<Self> {
        let len = word.len();
        if !(1..=MAX).contains(&len) {
            return None;
        }
        let mut bytes = [0; MAX];
        bytes[..len].copy_from_slice(word);
        Some(Self {
            key: noodle_key(word),
            bytes,
            len,
        })
    }

    pub(super) fn valid(&self, prefix: u8, offset: u64) -> bool {
        (prefix as usize) < self.len && u64::from(prefix) <= offset
    }

    pub(super) fn scan(
        &self,
        prefix: &mut u8,
        data: &[u8],
        base: u64,
        mut report: impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        let word = &self.bytes[..self.len];
        let matches = |input: &[u8], at: u64, report: &mut dyn FnMut(usize, u64, u64) -> bool| {
            let mut hit = |_, end| {
                let end = at + end as u64;
                report(0, end - self.len as u64, end)
            };
            if self.len == 1 {
                noodle::<false, false>(input, word, self.key, &[], &mut hit)
            } else {
                noodle::<true, false>(input, word, self.key, &[], &mut hit)
            }
        };
        if self.len <= 8 && data.len() >= 8 {
            // The known prefix and one word from this write contain every
            // possible match spanning the boundary. Inspect starts in
            // order, dropping one byte after each overlapping candidate.
            let word = u64::from_le_bytes(self.bytes[..8].try_into().unwrap());
            let len = self.len;
            let left = *prefix as usize;
            let low_bytes = |n: usize| u64::MAX >> (8 * (8 - n));
            if left != 0 {
                let head = u64::from_le_bytes(data[..8].try_into().unwrap());
                let mut window =
                    u128::from(word & low_bytes(left)) | (u128::from(head) << (8 * left));
                for i in 0..left {
                    if window as u64 & low_bytes(len) == word {
                        let end = base + (len - left + i) as u64;
                        if report(0, end - len as u64, end) {
                            return true;
                        }
                    }
                    window >>= 8;
                }
            }
            if matches(data, base, &mut report) {
                return true;
            }
            // The last word supplies every prefix for the next write.
            let tail = u64::from_le_bytes(data[data.len() - 8..].try_into().unwrap());
            let mut n = len - 1;
            while n != 0 && tail >> (8 * (8 - n)) != word & low_bytes(n) {
                n -= 1;
            }
            *prefix = n as u8;
            return false;
        }
        let history = &self.bytes[..*prefix as usize];
        let next = data.len().min(self.len - 1);
        if history.len() + next >= self.len {
            let mut bridge = [0; 2 * (MAX - 1)];
            let (left, right) = bridge.split_at_mut(history.len());
            left.copy_from_slice(history);
            right[..next].copy_from_slice(&data[..next]);
            if matches(
                &bridge[..history.len() + next],
                base - history.len() as u64,
                &mut report,
            ) {
                return true;
            }
        }
        if matches(data, base, &mut report) {
            return true;
        }
        let max = (self.len - 1).min(history.len() + data.len());
        // Most writes do not end in a prefix. No allocation or copy is
        // needed even when the prospective suffix spans two input slices.
        *prefix = (1..=max)
            .rev()
            .find(|&n| {
                let prev = n.saturating_sub(data.len());
                self.bytes[..prev] == history[history.len() - prev..]
                    && self.bytes[prev..n] == data[data.len() - (n - prev)..]
            })
            .unwrap_or(0) as u8;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::super::{CompiledDatabase, Engine, Ext, Flag, Pattern, Scan, ScanMode};
    use super::{Hir, ShortLiteral};

    #[test]
    fn overlapping_words_cross_every_short_history_boundary() {
        let repeated = b"ab".repeat(32);
        let binary = b"\xffAXZ\0BCD".repeat(8);
        for len in (1..=10).chain([15, 16, 17, 23, 32, 63, 64]) {
            for word in [&[0u8; 64][..len], &repeated[..len], &binary[..len]] {
                let engine = ShortLiteral::compile(&Hir::literal(word)).unwrap();
                let mut data = word.repeat(if len <= 8 { 33 } else { 3 });
                data.extend_from_slice(b"\0\xFE\x7f");
                data.extend_from_slice(&word.repeat(if len <= 8 { 35 } else { 4 }));
                let expected: Vec<_> = data
                    .windows(len)
                    .enumerate()
                    .filter(|&(_, bytes)| bytes == word)
                    .map(|(start, _)| (start as u64, (start + len) as u64))
                    .collect();
                for initial in 0..len {
                    for width in [1, 7, 8, 9, 16, 31, 64] {
                        let mut hits = Vec::new();
                        let mut prefix = 0;
                        let mut offset = 0;
                        let chunks =
                            std::iter::once(&data[..initial]).chain(data[initial..].chunks(width));
                        for chunk in chunks {
                            assert!(!engine.scan(&mut prefix, chunk, offset, |_, from, to| {
                                hits.push((from, to));
                                false
                            }));
                            offset += chunk.len() as u64;
                            assert!(engine.valid(prefix, offset));
                        }
                        assert_eq!(
                            hits, expected,
                            "length {len}, start {initial}, step {width}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn block_literals_keep_constraints_and_stop_at_first_callback() {
        let limit = Ext {
            min_offset: 8,
            max_offset: Some(9),
            ..Default::default()
        };
        for (flags, ext, expected) in [
            (Flag::empty(), Ext::default(), vec![(0, 7), (0, 9)]),
            (Flag::SOM_LEFTMOST, Ext::default(), vec![(2, 7), (4, 9)]),
            (Flag::SINGLEMATCH, Ext::default(), vec![(0, 7)]),
            (Flag::SINGLEMATCH, limit, vec![(0, 9)]),
            (Flag::SOM_LEFTMOST, limit, vec![(4, 9)]),
            (Flag::QUIET, Ext::default(), vec![]),
        ] {
            let db = CompiledDatabase::compile(
                vec![Pattern::new(b"ababa".to_vec(), flags, Some(71))],
                vec![ext],
                ScanMode::BLOCK,
                false,
            )
            .unwrap();
            assert!(matches!(db.0.engine, Engine::Noodle(_)));
            let mut scanner = db.scanner();
            let data = b"xxabababa";
            let mut first = None;
            let result = scanner.scan(data, |_, from, to, _| {
                assert!(first.replace((from, to)).is_none());
                Scan::Terminate
            });
            assert_eq!(first, expected.first().copied());
            assert_eq!(matches!(result, Scan::Terminate), first.is_some());
            let mut seen = Vec::new();
            scanner.scan(data, |id, from, to, flags| {
                assert_eq!((id, flags), (71, 0));
                seen.push((from, to));
                Scan::Continue
            });
            assert_eq!(seen, expected);
        }
    }
}
