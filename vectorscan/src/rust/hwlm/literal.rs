// Copyright (c) 2015-2020, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Per-byte ASCII case handling from util/ue2string.cpp.

/// A sequence of bytes with an independent case flag for every ASCII letter.
/// Caseless bytes are stored uppercase, with bit 5 clear in their comparison mask.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Literal {
    bytes: Vec<u8>,
    masks: Vec<u8>,
}

impl Literal {
    /// Construct a literal. Case folding affects ASCII letters only.
    pub fn new(bytes: &[u8], caseless: bool) -> Self {
        let mut out = Self {
            bytes: Vec::with_capacity(bytes.len()),
            masks: Vec::with_capacity(bytes.len()),
        };
        for &b in bytes {
            out.push(b, caseless);
        }
        out
    }

    /// Canonical bytes, with ASCII caseless positions in uppercase.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Masks applied to candidate bytes before comparison.
    pub fn masks(&self) -> &[u8] {
        &self.masks
    }

    /// Append a single byte.
    pub fn push(&mut self, byte: u8, caseless: bool) {
        let mask = if caseless && byte.is_ascii_alphabetic() {
            0xdf
        } else {
            0xff
        };
        self.bytes.push(byte & mask);
        self.masks.push(mask);
    }

    /// Append another literal, preserving its case flags.
    pub fn append(&mut self, other: &Self) {
        self.bytes.extend(&other.bytes);
        self.masks.extend(&other.masks);
    }

    /// Remove up to count bytes from start. Out-of-range indices are clipped.
    pub fn erase(&mut self, start: usize, count: usize) {
        let start = start.min(self.bytes.len());
        let end = start.saturating_add(count).min(self.bytes.len());
        self.bytes.drain(start..end);
        self.masks.drain(start..end);
    }

    /// Reverse the byte order, keeping each byte's case flag.
    pub fn reverse(&mut self) {
        self.bytes.reverse();
        self.masks.reverse();
    }

    /// Does any position admit a byte from this class?
    pub fn contains(&self, mut in_class: impl FnMut(u8) -> bool) -> bool {
        self.bytes
            .iter()
            .zip(&self.masks)
            .any(|(&b, &mask)| in_class(b) || (mask == 0xdf && in_class(b | 0x20)))
    }

    /// Length of the longest proper prefix that is also a suffix.
    /// Like Vectorscan this folds all ASCII letters if any position is caseless.
    pub fn self_overlap(&self) -> usize {
        let fold = self.masks.contains(&0xdf);
        let byte = |i: usize| {
            if fold {
                self.bytes[i].to_ascii_uppercase()
            } else {
                self.bytes[i]
            }
        };
        let mut prefix = vec![0; self.bytes.len()];
        for i in 1..self.bytes.len() {
            let mut n = prefix[i - 1];
            while n != 0 && byte(n) != byte(i) {
                n = prefix[n - 1];
            }
            prefix[i] = n + usize::from(byte(n) == byte(i));
        }
        prefix.last().copied().unwrap_or_default()
    }

    /// Yield each spelling in byte order without materializing the full set.
    /// As with caseIterateEnd, the empty literal yields no spellings.
    pub fn cases(&self) -> impl Iterator<Item = Vec<u8>> + 'static {
        let mut current = self.clone();
        std::iter::from_fn(move || {
            if current.bytes.is_empty() {
                return None;
            }
            let out = current.bytes.clone();
            for (b, &mask) in current.bytes.iter_mut().zip(&current.masks).rev() {
                if mask == 0xdf {
                    *b ^= 0x20;
                    if b.is_ascii_lowercase() {
                        return Some(out);
                    }
                }
            }
            current.bytes.clear();
            Some(out)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Literal;

    #[test]
    fn preserve_case_flags_in_binary_strings() {
        let mut s = Literal::new(&[0, b'a', 0xc0, b'7'], true);
        s.push(b'z', false);
        assert_eq!(s.cases().collect::<Vec<_>>(), [b"\0A\xc07z", b"\0a\xc07z"]);
        s.reverse();
        s.erase(1, 2);
        assert_eq!(s.as_bytes(), b"zA\0");
        assert!(s.contains(|b| b == b'a'));
        assert!(!s.contains(|b| b == b'Z'));
        s.erase(0, usize::MAX);
        assert_eq!(s, Literal::default());
        assert_eq!(s.self_overlap(), 0);
        assert!(s.cases().next().is_none());
    }

    #[test]
    fn overlap_matches_proper_suffixes() {
        for len in 1..=11 {
            for pattern in 0..1usize << len {
                let bytes = (0..len)
                    .map(|i| b'a' + ((pattern >> i) & 1) as u8)
                    .collect::<Vec<_>>();
                let expected = (0..len).rfind(|&n| bytes.ends_with(&bytes[..n])).unwrap();
                assert_eq!(Literal::new(&bytes, false).self_overlap(), expected);
            }
        }
    }
}
