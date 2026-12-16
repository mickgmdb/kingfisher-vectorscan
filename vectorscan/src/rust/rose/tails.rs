// Copyright (c) 2015-2020, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Fuse Rose's immediate post-literal byte-range check with HWLM's
//! short literal confirmation. A bank has one report per literal and a
//! common width, so scanning candidate starts also orders callbacks by end.

use super::super::{
    hwlm,
    repeat::byte_class,
    shufti::{DoubleShufti, Shufti},
};
use regex_syntax::hir::{Class, Hir, HirKind};
use std::mem::size_of_val;

#[derive(Debug, Clone)]
pub(super) struct Tails {
    mask: DoubleShufti,
    ids: [u8; 16],
    offset: usize,
    head: usize,
    width: usize,
    ranges: Box<[(u64, u8)]>,
    runs: Box<[Shufti]>,
}

// Two overlapping big-endian loads cover 3..=8 bytes. The final class
// byte occurs exactly once, in the low eight bits, so an unsigned
// interval test checks the spelling and the entire range at once.
#[inline]
fn packed(data: &[u8]) -> u64 {
    let n = data.len();
    if n <= 4 {
        let a = u16::from_be_bytes(data[..2].try_into().unwrap());
        let b = u16::from_be_bytes(data[n - 2..].try_into().unwrap());
        (u64::from(a) << 16) | u64::from(b)
    } else {
        let a = u32::from_be_bytes(data[..4].try_into().unwrap());
        let b = u32::from_be_bytes(data[n - 4..].try_into().unwrap());
        (u64::from(a) << 32) | u64::from(b)
    }
}

fn interval(hir: &Hir) -> Option<(u8, u8)> {
    match hir.kind() {
        HirKind::Class(Class::Bytes(class)) => {
            let [r] = class.ranges() else { return None };
            Some((r.start(), r.end()))
        }
        HirKind::Class(Class::Unicode(class)) => {
            let [r] = class.ranges() else { return None };
            r.end()
                .is_ascii()
                .then_some((r.start() as u8, r.end() as u8))
        }
        _ => None,
    }
}

impl Tails {
    pub(super) fn build(patterns: &[(&Hir, bool)]) -> Option<Box<Self>> {
        if !(2..=8).contains(&patterns.len()) {
            return None;
        }
        let mut layout = None;
        let mut literals = Vec::new();
        let mut ranges = Vec::new();
        let mut runs = Vec::new();
        for (hir, _) in patterns {
            let HirKind::Concat(parts) = hir.kind() else {
                return None;
            };
            let [first, second, tail @ ..] = parts.as_slice() else {
                return None;
            };
            let HirKind::Literal(lit) = first.kind() else {
                return None;
            };
            let n = lit.0.len();
            if !(2..=7).contains(&n) {
                return None;
            }
            let (lo, hi) = interval(second)?;
            let count = match tail {
                [] => 0,
                [last] => {
                    let (class, count) = match last.kind() {
                        HirKind::Class(_) => (last, 1),
                        HirKind::Repetition(rep)
                            if (1..=32_767).contains(&rep.min)
                                && rep.max == Some(rep.min)
                                && matches!(rep.sub.kind(), HirKind::Class(_)) =>
                        {
                            (&*rep.sub, rep.min as usize)
                        }
                        _ => return None,
                    };
                    runs.push(Shufti::new(&byte_class(class)?));
                    count
                }
                _ => return None,
            };
            if *layout.get_or_insert((n, count)) != (n, count) {
                return None;
            }
            let mut bytes = [0u8; 8];
            bytes[..n].copy_from_slice(&lit.0);
            bytes[n] = lo;
            literals.push(&*lit.0);
            ranges.push((packed(&bytes[..=n]), hi - lo));
        }
        let (mask, ids, offset) = hwlm::independent_pairs(&literals)?;
        let (n, count) = layout?;
        Some(Box::new(Self {
            mask,
            ids,
            offset,
            head: n + 1,
            width: n + 1 + count,
            ranges: ranges.into_boxed_slice(),
            runs: runs.into_boxed_slice(),
        }))
    }

    pub(super) fn heap_bytes(&self) -> usize {
        size_of_val(self) + size_of_val(&*self.ranges) + size_of_val(&*self.runs)
    }

    pub(super) fn scan(
        &self,
        data: &[u8],
        mut report: impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        let Some(last) = data.len().checked_sub(self.width) else {
            return false;
        };
        // Truncate the key window to complete matches. The key's index
        // within this window is the candidate's start in the original data.
        let keys = &data[self.offset..self.offset + last + 2];
        self.mask.scan_pairs(keys, |start| {
            let id = self.ids[(keys[start] & 15) as usize] as usize;
            let (base, delta) = self.ranges[id];
            let at = start + self.head;
            let end = start + self.width;
            packed(&data[start..at]).wrapping_sub(base) <= u64::from(delta)
                && (self.runs.is_empty() || self.runs[id].all(&data[at..end]))
                && report(id, start as u64, end as u64)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile(rules: &[&str]) -> Option<Box<Tails>> {
        let mut parser = regex_syntax::ParserBuilder::new();
        parser.unicode(false).utf8(false);
        let hirs: Vec<_> = rules
            .iter()
            .map(|rule| parser.build().parse(rule).unwrap())
            .collect();
        Tails::build(&hirs.iter().map(|h| (h, false)).collect::<Vec<_>>())
    }

    #[test]
    fn interval_confirmation_includes_every_literal_byte() {
        for n in 2..=7 {
            let suffix = "x".repeat(n - 1);
            let a = format!(r"A{suffix}[\x00-\x1f]");
            let b = format!(r"B{suffix}[\x80-\xff]");
            let bank = compile(&[&a, &b]).unwrap();
            let mut data = Vec::new();
            let mut expected = Vec::new();
            for byte in 0..=u8::MAX {
                for (id, lead) in b"AB".iter().copied().enumerate() {
                    let start = data.len();
                    data.push(lead);
                    data.extend_from_slice(suffix.as_bytes());
                    data.push(byte);
                    if (id == 0 && byte < 32) || (id == 1 && byte >= 128) {
                        expected.push((id, start as u64, data.len() as u64));
                    }
                }
            }
            let mut actual = Vec::new();
            assert!(!bank.scan(&data, |id, start, end| {
                actual.push((id, start, end));
                false
            }));
            assert_eq!(actual, expected);
            let mut input = vec![b'x'; n + 1];
            input[0] = b'A';
            input[n] = 0;
            for i in 0..n {
                input[i] ^= 1;
                assert!(!bank.scan(&input, |_, _, _| true));
                input[i] ^= 1;
            }
        }
    }

    #[test]
    fn internal_keys_keep_offsets_and_stop_on_overlapping_hits() {
        let bank = compile(&["aaa[a-z]", "aba[b-z]"]).unwrap();
        assert_eq!(bank.offset, 1);
        let mut events = Vec::new();
        assert!(bank.scan(b"!aaaaaabaz", |id, start, end| {
            events.push((id, start, end));
            events.len() == 2
        }));
        assert_eq!(events, [(0, 1, 5), (0, 2, 6)]);
    }

    #[test]
    fn ambiguous_or_variable_triggers_keep_the_general_plan() {
        for b in [
            "Qx[A-Z]",
            "Bx[0-9A-Z]",
            "Bx[0-9]{2}",
            "Bxy[0-9]",
            "Bx[0-9].?",
            "Bx[0-9].{1,3}",
        ] {
            assert!(compile(&["Ax[A-Z]", b]).is_none(), "{b}");
        }
    }
}
