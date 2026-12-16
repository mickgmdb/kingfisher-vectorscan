//! Compact history for Rose programs with no assertions. As with the
//! McClellan alphabet, two bytes can share a code exactly when every
//! relevant reach treats them identically. A history byte can no longer
//! finish a match, so omit the last position of each fixed-width path.

use super::{Limex, Program, State, WIDTH};
use crate::rust::repeat::{byte_class, Pure};
use regex_syntax::hir::{Hir, HirKind};

#[derive(Debug, Clone)]
pub(in super::super) struct Alphabet {
    encode: [u8; 256],
    decode: [u8; 32],
    packing: Packing,
}

#[derive(Debug, Clone, Copy)]
enum Packing {
    Nibbles,
    Short { width: u8, count: u8 },
}

const SUFFIX_BYTES: usize = 6;

struct Reaches {
    literals: [bool; 256],
    classes: Vec<[bool; 256]>,
}

impl Reaches {
    fn new() -> Self {
        Self {
            literals: [false; 256],
            classes: Vec::new(),
        }
    }
    fn class(&mut self, class: [bool; 256]) -> Option<()> {
        if !self.classes.contains(&class) {
            // Bound compile work even for many unrelated classes.
            if self.classes.len() == 16 {
                return None;
            }
            self.classes.push(class);
        }
        Some(())
    }
    fn literal(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.literals[b as usize] = true;
        }
    }
}

impl Alphabet {
    pub(super) fn build(patterns: &[(&Hir, bool)], history: usize) -> Option<Box<Self>> {
        if history <= 8 {
            return None;
        }
        let mut reaches = Reaches::new();
        for &(hir, _) in patterns {
            let HirKind::Concat(parts) = hir.kind() else {
                return None;
            };
            let mut remaining = history;
            for part in parts {
                if remaining == 0 {
                    break;
                }
                if let HirKind::Literal(lit) = part.kind() {
                    reaches.literal(&lit.0[..lit.0.len().min(remaining)]);
                    remaining = remaining.saturating_sub(lit.0.len());
                    continue;
                }
                let (class, count) = match part.kind() {
                    HirKind::Repetition(r) if r.max == Some(r.min) => {
                        (byte_class(&r.sub)?, r.min as usize)
                    }
                    _ => (byte_class(part)?, 1),
                };
                reaches.class(class)?;
                remaining = remaining.saturating_sub(count);
            }
        }
        Self::partition(reaches, None)
    }

    // Bank::bounded has already established that the only crossing paths
    // consist of a class run and a literal. It checks the last min bytes
    // of the run. Exact membership for each class plus all literal bytes
    // except the final byte therefore suffices at every possible split.
    pub(super) fn suffixes(patterns: &[(&Hir, bool)], history: usize) -> Option<Box<Self>> {
        if history <= 8 {
            return None;
        }
        let mut reaches = Reaches::new();
        for &(hir, _) in patterns {
            let HirKind::Concat(parts) = hir.kind() else {
                return None;
            };
            let [head, tail] = parts.as_slice() else {
                return None;
            };
            reaches.class(Pure::from_hir(head)?.class)?;
            let tail = match tail.kind() {
                HirKind::Capture(c) => &*c.sub,
                _ => tail,
            };
            let branches = match tail.kind() {
                HirKind::Alternation(parts) => parts.as_slice(),
                _ => std::slice::from_ref(tail),
            };
            for branch in branches {
                let HirKind::Literal(lit) = branch.kind() else {
                    return None;
                };
                reaches.literal(lit.0.split_last()?.1);
            }
        }
        Self::partition(reaches, Some(history))
    }

    fn partition(reaches: Reaches, suffix_history: Option<usize>) -> Option<Box<Self>> {
        let Reaches { literals, classes } = reaches;
        let mut encode = [0; 256];
        let mut decode = [0; 32];
        let mut size = 1;
        for (i, literal) in literals.into_iter().enumerate() {
            if literal {
                *decode.get_mut(size)? = i as u8;
                encode[i] = size as u8;
                size += 1;
            } else {
                decode[0] = i as u8;
            }
        }
        // Refine the partition once per distinct character class.
        for class in classes {
            let mut next = [u8::MAX; 64];
            size = 0;
            for (i, code) in encode.iter_mut().enumerate() {
                let entry = &mut next[*code as usize * 2 + usize::from(class[i])];
                if *entry == u8::MAX {
                    *decode.get_mut(size)? = i as u8;
                    *entry = size as u8;
                    size += 1;
                }
                *code = *entry;
            }
        }
        // A suffix history needing more than eight input bytes has room
        // for at most five bits per symbol. Reject a larger alphabet or
        // any history whose complete set of codes would exceed 48 bits.
        let packing = if let Some(n) = suffix_history {
            let width = (usize::BITS - (size - 1).leading_zeros()).max(1);
            if width as usize * n > 8 * SUFFIX_BYTES {
                return None;
            }
            Packing::Short {
                width: width as u8,
                count: n as u8,
            }
        } else if size <= 16 {
            Packing::Nibbles
        } else {
            return None;
        };
        Some(Box::new(Self {
            encode,
            decode,
            packing,
        }))
    }

    fn unpack(&self, history: &mut [u8; WIDTH], bytes: &[u8]) {
        match self.packing {
            Packing::Nibbles => {
                for (pair, &byte) in history.as_chunks_mut::<2>().0.iter_mut().zip(bytes) {
                    pair[0] = self.decode[(byte & 15) as usize];
                    pair[1] = self.decode[(byte >> 4) as usize];
                }
            }
            Packing::Short { width, count } => {
                let mut raw = [0; 8];
                raw[..SUFFIX_BYTES].copy_from_slice(&bytes[..SUFFIX_BYTES]);
                let mut bits = u64::from_le_bytes(raw);
                let mask = (1 << width) - 1;
                for b in &mut history[..usize::from(count)] {
                    *b = self.decode[(bits & mask) as usize];
                    bits >>= width;
                }
            }
        }
    }

    fn pack(&self, history: &[u8; WIDTH], bytes: &mut [u8]) {
        match self.packing {
            Packing::Nibbles => {
                for (pair, byte) in history.as_chunks::<2>().0.iter().zip(bytes) {
                    *byte = self.encode[pair[0] as usize] | (self.encode[pair[1] as usize] << 4);
                }
            }
            Packing::Short { width, count } => {
                let mut bits = 0u64;
                for &b in history[..usize::from(count)].iter().rev() {
                    bits = (bits << width) | u64::from(self.encode[b as usize]);
                }
                bytes[..SUFFIX_BYTES].copy_from_slice(&bits.to_le_bytes()[..SUFFIX_BYTES]);
            }
        }
    }
}

impl Limex {
    /// Size of the additional inline payload, excluding the stream offset.
    pub(in crate::rust) fn inline_history(&self) -> Option<usize> {
        match self.prefixes.as_deref()? {
            Program::General(_) => None,
            Program::Fixed {
                alphabet: Some(a), ..
            } => Some(match a.packing {
                Packing::Nibbles => 8,
                Packing::Short { .. } => SUFFIX_BYTES,
            }),
            Program::Fixed { history, .. } if *history <= 8 => Some(8),
            Program::Fixed { .. } | Program::Leftfix(_) => Some(24),
        }
    }

    /// Trusted inline state, decoded only against its own database.
    pub(in crate::rust) fn load_history(&self, state: &mut State, offset: u64, bytes: &[u8]) {
        let mut history = [0; WIDTH];
        match self.prefixes.as_deref().unwrap() {
            Program::Fixed {
                alphabet: Some(a), ..
            } => a.unpack(&mut history, bytes),
            Program::Fixed { history: n, .. } => history[..*n].copy_from_slice(&bytes[..*n]),
            Program::Leftfix(_) => {
                history.copy_from_slice(&bytes[..WIDTH]);
                let age = u64::from_le_bytes(bytes[WIDTH..WIDTH + 8].try_into().unwrap());
                state.current.clear();
                if age != 0 {
                    state.current.insert(0, 1);
                    state.current.origins.write(0, offset - age, false);
                }
            }
            Program::General(_) => unreachable!(),
        }
        state.load_history(offset, history);
    }

    pub(in crate::rust) fn save_history(&self, state: &State, bytes: &mut [u8]) {
        let history = &state.prefix_history;
        match self.prefixes.as_deref().unwrap() {
            Program::Fixed {
                alphabet: Some(a), ..
            } => a.pack(history, bytes),
            Program::Fixed { history: n, .. } => bytes[..*n].copy_from_slice(&history[..*n]),
            Program::Leftfix(_) => {
                bytes[..WIDTH].copy_from_slice(history);
                // Every live prefix consumes a byte. Age zero is inactive.
                let age = if state.current.live.is_empty() {
                    0
                } else {
                    state.offset - state.current.origins.get(0)
                };
                bytes[WIDTH..WIDTH + 8].copy_from_slice(&age.to_le_bytes());
            }
            Program::General(_) => unreachable!(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{rust::parser::parse_source, Flag};

    fn resume(patterns: &[String], data: &[u8], expected_size: usize) {
        resume_with_som(patterns, data, expected_size, true);
    }

    fn resume_with_som(patterns: &[String], data: &[u8], expected_size: usize, som: bool) {
        let hirs: Vec<_> = patterns
            .iter()
            .map(|expr| parse_source(expr.as_bytes(), Flag::empty()).unwrap())
            .collect();
        let patterns: Vec<_> = hirs.iter().map(|hir| (hir, som)).collect();
        let engine = Limex::compile_stream(&patterns).unwrap();
        let size = engine.inline_history().unwrap();
        assert_eq!(size, expected_size);
        // The reference uses the normal position graph without
        // alphabet compression or any Rose history.
        let reference = Limex::compile(&patterns).unwrap();
        let mut expected = Vec::new();
        reference.scan(&mut reference.start(), data, true, |id, from, to| {
            expected.push((id, if som { from } else { 0 }, to));
            false
        });
        expected.sort_unstable();
        assert!(!expected.is_empty());
        let check = |parts: &[&[u8]]| {
            let mut state = engine.start();
            let mut bytes = vec![0; size];
            let mut actual = Vec::new();
            let mut offset = 0;
            for &part in parts {
                state.reset();
                engine.load_history(&mut state, offset, &bytes);
                engine.scan(&mut state, part, false, |id, from, to| {
                    actual.push((id, if som { from } else { 0 }, to));
                    false
                });
                offset += part.len() as u64;
                engine.save_history(&state, &mut bytes);
            }
            actual.sort_unstable();
            assert_eq!(actual, expected);
        };
        for step in [1, 2, 3, 4, 5, 7, 11, 13, 15, 16, 17, 31, 64, 511] {
            check(&data.chunks(step).collect::<Vec<_>>());
        }
        if data.len() <= 96 {
            for split in 0..=data.len() {
                check(&[&data[..split], b"", &data[split..]]);
            }
        }
    }

    #[test]
    fn packed_runs_and_variable_literal_suffixes() {
        for count in [48, 128, 512] {
            let patterns: Vec<_> = (0..count)
                .map(|i| format!("[a-z0-9]{{2,6}}(?:token{i:03}|name{i:03})"))
                .collect();
            let data = format!(
                "token000 1token001 22name002\x00name003 #aname003abtoken{:03}xxtoken00088name000",
                count - 1
            );
            resume_with_som(&patterns, data.as_bytes(), 6, false);
        }
    }

    #[test]
    fn the_full_history_fits_when_alphabet_is_small() {
        let patterns = vec![r"[a-z]{9,}(?:abcdefaZ|bcdefabZ)".to_owned(); 48];
        resume_with_som(&patterns, b"abcdefghijabcdefaZ abcdefghibcdefabZ", 6, false);
    }

    #[test]
    fn every_historical_byte_retains_all_relevant_reaches() {
        let hirs: Vec<_> = (0..48)
            .map(|i| {
                let class = if i % 2 == 0 {
                    r"[a-z0-9]"
                } else {
                    r"[a-zA-Z\x80-\xff]"
                };
                let expr = format!("{class}{{2,6}}(?:token{i:03}|name{i:03})");
                parse_source(expr.as_bytes(), Flag::empty()).unwrap()
            })
            .collect();
        let patterns: Vec<_> = hirs.iter().map(|hir| (hir, false)).collect();
        let engine = Limex::compile_stream(&patterns).unwrap();
        assert_eq!(engine.inline_history(), Some(6));
        let mut state = engine.start();
        let mut bytes = [0; 6];
        for offset in 1..=9 {
            for seed in 0..=255u8 {
                let original = std::array::from_fn(|i| seed.wrapping_add((i * 23) as u8));
                state.load_history(offset as u64, original);
                engine.save_history(&state, &mut bytes);
                state.reset();
                engine.load_history(&mut state, offset as u64, &bytes);
                for (&a, &b) in original[..offset].iter().zip(&state.prefix_history) {
                    if b"tokenam01234".contains(&a) || b"tokenam01234".contains(&b) {
                        assert_eq!(a, b);
                    }
                    let reaches = |c: u8| {
                        (
                            c.is_ascii_lowercase() || c.is_ascii_digit(),
                            c.is_ascii_alphabetic() || c >= 128,
                        )
                    };
                    assert_eq!(reaches(a), reaches(b));
                }
            }
        }
    }

    #[test]
    fn too_many_distinct_literal_positions_fall_back_to_raw_history() {
        let hirs: Vec<_> = (0..48)
            .map(|i| {
                let expr = format!(r"[a-z]{{2,4}}token\x{:02x}zz", 0x80 + i);
                parse_source(expr.as_bytes(), Flag::empty()).unwrap()
            })
            .collect();
        let patterns: Vec<_> = hirs.iter().map(|hir| (hir, false)).collect();
        let engine = Limex::compile_stream(&patterns).unwrap();
        assert_eq!(engine.inline_history(), Some(24));
    }

    #[test]
    fn different_suffix_widths_resume_without_replaying_shorter_matches() {
        for (repeat, size) in [(1, 8), (9, 24)] {
            let patterns: Vec<_> = (0..48)
                .map(|i| {
                    if i == 1 {
                        "[0-9]+zz".into()
                    } else {
                        format!("[a-z0-9]{{{repeat},}}(?:token{i:03}|name{i:03})")
                    }
                })
                .collect();
            let data = b"1zz1zz00zztoken0031zz1zz123456789name041 1zz1zz".repeat(11);
            resume_with_som(&patterns, &data, size, false);
        }
    }

    #[test]
    fn nibble_codes_distinguish_prefix_bytes_and_every_reach() {
        let patterns: Vec<_> = (0..64)
            .map(|i| format!(r"apikey=[a-z0-9]{{6}}[\x{:02x}\x{:02x}]", i + 48, i + 112))
            .collect();
        let mut data = vec![];
        for b in 0..=255u8 {
            data.extend_from_slice(b"_apikey=abc123");
            data.push(b);
            data.extend_from_slice(b"_apikey=ab");
            data.push(b);
            data.extend_from_slice(b"123A");
        }
        resume(&patterns, &data, 8);
    }

    #[test]
    fn uncompressed_history_keeps_raw_bytes_and_an_optional_origin() {
        let patterns: Vec<_> = (0..64)
            .map(|i| format!(r"apikey=[\x{:02x}\x{:02x}][a-z0-9]{{6}}", i + 48, i + 112))
            .collect();
        resume(
            &patterns,
            b"apikey=Aabc123_apikey=!abc123_apikey=qabc123",
            24,
        );
        resume(&["abc[123]def".into()], b"abc1def__abc3def", 8);
        let data = [
            b"_foo".as_slice(),
            &[b'x'; 4096],
            b"barfoobarbaz\nbar___foobar\nfoo\nbar",
        ]
        .concat();
        resume(&["foo.*bar".into()], &data, 24);
    }
}
