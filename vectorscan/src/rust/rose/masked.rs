// Copyright (c) 2015-2020, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Short literal masks and lookaround confirmation from Rose and HWLM.
//! Merge equal-width alternatives only when one position distinguishes
//! the branches. More differences could admit invalid combinations.

use super::super::{hwlm::Matcher, repeat::byte_class, shufti::Shufti, Noodle};
use regex_syntax::hir::{Hir, HirKind};
use std::cmp::Reverse;

#[derive(Default)]
struct Columns {
    bytes: [[u64; 4]; 8],
    len: usize,
}

impl Columns {
    fn add(&mut self, hir: &Hir) -> Option<()> {
        match hir.kind() {
            HirKind::Literal(lit) => {
                for &b in lit.0.iter() {
                    self.bytes.get_mut(self.len)?[b as usize / 64] = 1 << (b % 64);
                    self.len += 1;
                }
            }
            HirKind::Class(_) => {
                let reach = self.bytes.get_mut(self.len)?;
                for (b, yes) in byte_class(hir)?.iter().enumerate() {
                    if *yes {
                        reach[b / 64] |= 1 << (b % 64);
                    }
                }
                self.len += 1;
            }
            HirKind::Concat(parts) => {
                for part in parts {
                    self.add(part)?;
                }
            }
            HirKind::Capture(c) => self.add(&c.sub)?,
            _ => return None,
        }
        Some(())
    }

    fn build(hir: &Hir) -> Option<Self> {
        let mut result = Self::default();
        if let HirKind::Alternation(branches) = hir.kind() {
            let (first, others) = branches.split_first()?;
            if branches.len() > 64 {
                return None;
            }
            result.add(first)?;
            let mut difference = None;
            for branch in others {
                let mut rhs = Self::default();
                rhs.add(branch)?;
                if rhs.len != result.len {
                    return None;
                }
                for i in 0..result.len {
                    if result.bytes[i] != rhs.bytes[i] {
                        if difference.replace(i).is_some_and(|pos| pos != i) {
                            return None;
                        }
                        for (dst, src) in result.bytes[i].iter_mut().zip(rhs.bytes[i]) {
                            *dst |= src;
                        }
                    }
                }
            }
        } else {
            result.add(hir)?;
        }
        Some(result)
    }
}

#[derive(Clone, Debug)]
pub(super) struct Masked {
    key: Noodle,
    class: Option<(usize, Shufti)>,
    width: usize,
}

impl Masked {
    pub(super) fn build(hir: &Hir) -> Option<Box<Self>> {
        let props = hir.properties();
        let width = props.maximum_len()?;
        if !(3..=8).contains(&width) || props.minimum_len() != Some(width) {
            return None;
        }
        let columns = Columns::build(hir)?;
        let mut bytes = [0; 8];
        let mut masks = [0; 8];
        let mut class = None;
        for (i, reach) in columns.bytes[..width].iter().enumerate() {
            let block = reach.iter().position(|&word| word != 0)?;
            let b = block as u8 * 64 + reach[block].trailing_zeros() as u8;
            let accepts = |c: usize| reach[c / 64] & (1 << (c % 64)) != 0;
            match reach.iter().map(|w| w.count_ones()).sum::<u32>() {
                1 => {
                    bytes[i] = b;
                    masks[i] = 0xff;
                }
                2 if b.is_ascii_uppercase() && accepts((b + 32) as usize) => {
                    bytes[i] = b;
                    masks[i] = 0xdf;
                }
                _ if class.is_none() => {
                    class = Some((i, Shufti::new(&std::array::from_fn(accepts))))
                }
                _ => return None,
            }
        }
        Some(Box::new(Self {
            key: Noodle::with_mask(bytes, masks, width)?,
            class,
            width,
        }))
    }

    pub(super) fn scan(
        &self,
        data: &[u8],
        mut report: impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        self.key.scan(data, 0, |end| {
            let start = end - self.width;
            self.class
                .as_ref()
                .is_none_or(|(pos, class)| class.contains(data[start + pos]))
                && report(0, start as u64, end as u64)
        })
    }
}

// Two literal paths with a common ending report once per end offset.
// Confirm the shorter word with Noodle. A matching prefix extends the
// start to the left, including when the two paths overlap in the input.
#[derive(Clone, Debug)]
pub(super) struct SuffixPair {
    key: Noodle,
    prefix: [u8; 8],
    extra: usize,
}

impl SuffixPair {
    pub(super) fn build(hir: &Hir) -> Option<Box<Self>> {
        let min = hir.properties().minimum_len()?;
        let max = hir.properties().maximum_len()?;
        if !(1..=8).contains(&min) || !(1..=8).contains(&(max - min)) {
            return None;
        }
        fn literal(h: &Hir) -> Option<&[u8]> {
            match h.kind() {
                HirKind::Literal(lit) => Some(&lit.0),
                HirKind::Empty => Some(&[]),
                HirKind::Capture(c) => literal(&c.sub),
                _ => None,
            }
        }
        let parts = match hir.kind() {
            HirKind::Concat(parts) => parts.as_slice(),
            _ => std::slice::from_ref(hir),
        };
        let mut short = Vec::with_capacity(min);
        let mut long = Vec::with_capacity(max);
        let mut branched = false;
        for part in parts {
            let (a, b) = match part.kind() {
                HirKind::Alternation(branches) if !branched => {
                    let [a, b] = branches.as_slice() else {
                        return None;
                    };
                    branched = true;
                    (literal(a)?, literal(b)?)
                }
                HirKind::Repetition(r) if !branched && r.min == 0 && r.max == Some(1) => {
                    branched = true;
                    (&[][..], literal(&r.sub)?)
                }
                _ => {
                    let s = literal(part)?;
                    (s, s)
                }
            };
            let (a, b) = if a.len() <= b.len() { (a, b) } else { (b, a) };
            short.extend_from_slice(a);
            long.extend_from_slice(b);
        }
        let extension = long.strip_suffix(short.as_slice())?;
        let mut prefix = [0; 8];
        prefix[..extension.len()].copy_from_slice(extension);
        Some(Box::new(Self {
            key: Noodle::exact(&short)?,
            prefix,
            extra: extension.len(),
        }))
    }

    pub(super) fn scan(
        &self,
        data: &[u8],
        mut report: impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        let width = self.key.exact_bytes().len();
        let prefix = &self.prefix[..self.extra];
        self.key.scan(data, 0, |end| {
            let mut start = end - width;
            if data[..start].ends_with(prefix) {
                start -= self.extra;
            }
            report(0, start as u64, end as u64)
        })
    }
}

// Within a small literal alternation, Teddy and double Shufti enumerate
// equal ends in bucket order. Longest first selects the earliest SOM.
#[derive(Clone, Debug)]
pub(super) struct Alternatives {
    matcher: Matcher,
    widths: Box<[usize]>,
}

impl Alternatives {
    pub(super) fn build(hir: &Hir) -> Option<Box<Self>> {
        let HirKind::Alternation(branches) = hir.kind() else {
            return None;
        };
        if !(2..=8).contains(&branches.len()) {
            return None;
        }
        let mut literals = Vec::with_capacity(branches.len());
        for branch in branches {
            let HirKind::Literal(lit) = branch.kind() else {
                return None;
            };
            if lit.0.is_empty() {
                return None;
            }
            literals.push(lit.0.as_ref());
        }
        literals.sort_unstable_by_key(|s| Reverse(s.len()));
        Some(Box::new(Self {
            matcher: Matcher::new(&literals),
            widths: literals.iter().map(|s| s.len()).collect(),
        }))
    }

    pub(super) fn scan(
        &self,
        data: &[u8],
        mut report: impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        let mut last = 0;
        self.matcher.scan(data, |i, end| {
            if end == last {
                return false;
            }
            last = end;
            report(0, (end - self.widths[i]) as u64, end as u64)
        })
    }

    pub(super) fn heap_bytes(&self) -> usize {
        std::mem::size_of_val(self)
            + std::mem::size_of_val(&*self.widths)
            + self.matcher.heap_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::{Alternatives, Masked};
    use crate::{rust::parser::parse_source, Flag};

    #[test]
    fn suffix_pairs_choose_the_longest_match_at_each_end() {
        for (pattern, short, long) in [
            (r"(?:a|aa)b", "ab", "aab"),
            (r"(?:xx|x)x", "xx", "xxx"),
            (r"c?ab", "ab", "cab"),
            (r"ab|zab", "ab", "zab"),
            (r"abcdefgh(?:abcdefgh)?", "abcdefgh", "abcdefghabcdefgh"),
            (r"(?:\x00X|X)Y", "XY", "\0XY"),
        ] {
            let hir = parse_source(pattern.as_bytes(), Flag::SOM_LEFTMOST).unwrap();
            let pair = super::SuffixPair::build(&hir).unwrap_or_else(|| panic!("{pattern}"));
            let bytes = [short, long, long, short, long].concat();
            for skip in 0..bytes.len() {
                let input = &bytes.as_bytes()[skip..];
                let expected: Vec<_> = (1..=input.len())
                    .filter_map(|end| {
                        [long, short]
                            .into_iter()
                            .find(|s| input[..end].ends_with(s.as_bytes()))
                            .map(|s| ((end - s.len()) as u64, end as u64))
                    })
                    .collect();
                let mut out = Vec::new();
                assert!(!pair.scan(input, |_, from, to| {
                    out.push((from, to));
                    false
                }));
                assert_eq!(out, expected, "{pattern} at {skip}");
                let mut first = None;
                assert_eq!(
                    pair.scan(input, |_, from, to| {
                        assert!(first.replace((from, to)).is_none());
                        true
                    }),
                    !expected.is_empty()
                );
                assert_eq!(first.as_ref(), expected.first());
            }
        }
        for pattern in [
            "(?:foo|x)bar",
            "a?b?c",
            "ab|cab|dcab",
            "a{1,3}b",
            "^a?b",
            "x?",
        ] {
            let hir = parse_source(pattern.as_bytes(), Flag::ALLOWEMPTY).unwrap();
            assert!(super::SuffixPair::build(&hir).is_none(), "{pattern}");
        }
    }

    #[test]
    fn arbitrary_byte_checks_cover_each_short_literal_lane() {
        for width in 3..=8 {
            for index in 0..width {
                let expr = format!(
                    r"{}[\x00\xff]{}",
                    "a".repeat(index),
                    "B".repeat(width - 1 - index)
                );
                let hir = parse_source(expr.as_bytes(), Flag::CASELESS).unwrap();
                let Some(mask) = Masked::build(&hir) else {
                    assert_eq!((width, index), (3, 1)); // no adjacent key
                    continue;
                };
                let mut data = vec![];
                for byte in [0, 1, 255, 0, 42, 255, 128] {
                    data.extend_from_slice(&vec![b'A'; index]);
                    data.push(byte);
                    data.extend_from_slice(&vec![b'b'; width - 1 - index]);
                }
                for start in 0..data.len() {
                    let input = &data[start..];
                    let expected: Vec<_> = input
                        .windows(width)
                        .enumerate()
                        .filter_map(|(offset, s)| {
                            (s[..index].iter().all(|&b| b == b'A')
                                && matches!(s[index], 0 | 255)
                                && s[index + 1..].iter().all(|&b| b == b'b'))
                            .then_some((offset, offset + width))
                        })
                        .collect();
                    let mut actual = vec![];
                    assert!(!mask.scan(input, |_, from, to| {
                        actual.push((from as usize, to as usize));
                        false
                    }));
                    assert_eq!(actual, expected, "{expr} at {start}");
                }
            }
        }
    }

    #[test]
    fn disjoint_columns_and_longest_same_end() {
        let hir = parse_source(b"oo|foo|xfoo|bar|xyfoo", Flag::SOM_LEFTMOST).unwrap();
        let matcher = Alternatives::build(&hir).unwrap();
        let mut actual = vec![];
        assert!(matcher.scan(b"xyfooxfoobaryfoo", |_, a, b| {
            actual.push((a, b));
            actual.len() == 3
        }));
        assert_eq!(actual, [(0, 5), (5, 9), (9, 12)]);
        // Two independently varying columns would admit axc and dby.
        let hir = parse_source(b"abc|dxc|axy", Flag::empty()).unwrap();
        assert!(Masked::build(&hir).is_none());
    }
}
