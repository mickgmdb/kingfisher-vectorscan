//! Necessary character-class runs for Rose's block groups. These operate
//! like eight Shift-And automata packed in a machine word. Every lane
//! represents a class, with bit k tracking k+1 consecutive aligned groups
//! of four bytes. Unaligned prefixes and tails are deliberately ignored
//! when computing both the requirement and the candidate matches.

use super::super::shufti::Shufti;
use regex_syntax::hir::{Class, Hir, HirKind};

const fn membership(b: u8) -> u64 {
    let alnum = b.is_ascii_alphanumeric();
    let hex = b.is_ascii_hexdigit();
    let classes = [
        b.is_ascii_digit(),
        hex,
        hex || b == b'-',
        alnum,
        alnum || b == b'_',
        alnum || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'),
        alnum || matches!(b, b'-' | b'_'),
        alnum || matches!(b, b'.' | b'=' | b'+' | b'/' | b'~' | b'-' | b'_'),
    ];
    let mut mask = 0;
    let mut i = 0;
    while i < 8 {
        if classes[i] {
            mask |= 0xff << (i * 8);
        }
        i += 1;
    }
    mask
}

static MASKS: [u64; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        table[i] = membership(i as u8);
        i += 1;
    }
    table
};

#[derive(Clone, Copy, Default)]
struct Run {
    longest: u8,
    prefix: u8,
    suffix: u8,
    all: bool,
}

impl Run {
    const EMPTY: Self = Self {
        longest: 0,
        prefix: 0,
        suffix: 0,
        all: true,
    };

    fn single(accepted: bool) -> Self {
        let n = u8::from(accepted);
        Self {
            longest: n,
            prefix: n,
            suffix: n,
            all: accepted,
        }
    }

    fn join(self, rhs: Self) -> Self {
        Self {
            prefix: if self.all {
                self.prefix.saturating_add(rhs.prefix)
            } else {
                self.prefix
            },
            suffix: if rhs.all {
                self.suffix.saturating_add(rhs.suffix)
            } else {
                rhs.suffix
            },
            longest: self
                .longest
                .max(rhs.longest)
                .max(self.suffix.saturating_add(rhs.prefix)),
            all: self.all && rhs.all,
        }
    }

    // Use only lower bounds shared by every matching path. Saturation is
    // conservative because at most 8 groups can be represented in a lane.
    fn required(h: &Hir, bit: u64) -> Self {
        let accepts = |b: u8| MASKS[b as usize] & bit != 0;
        match h.kind() {
            HirKind::Empty | HirKind::Look(_) => Self::EMPTY,
            HirKind::Literal(lit) => lit
                .0
                .iter()
                .fold(Self::EMPTY, |s, &b| s.join(Self::single(accepts(b)))),
            HirKind::Class(Class::Bytes(c)) => {
                Self::single(c.iter().all(|r| (r.start()..=r.end()).all(accepts)))
            }
            HirKind::Class(_) => Self::default(),
            HirKind::Capture(c) => Self::required(&c.sub, bit),
            HirKind::Repetition(r) => {
                let s = Self::required(&r.sub, bit);
                if s.all {
                    let n = (r.min.min(255) as u8).saturating_mul(s.longest);
                    Self {
                        longest: n,
                        prefix: n,
                        suffix: n,
                        all: true,
                    }
                } else if r.min >= 2 {
                    s.join(s)
                } else if r.min == 1 {
                    s
                } else {
                    Self::default()
                }
            }
            HirKind::Concat(parts) => parts
                .iter()
                .fold(Self::EMPTY, |s, p| s.join(Self::required(p, bit))),
            HirKind::Alternation(parts) => parts
                .iter()
                .map(|p| Self::required(p, bit))
                .reduce(|l, r| Self {
                    longest: l.longest.min(r.longest),
                    prefix: l.prefix.min(r.prefix),
                    suffix: l.suffix.min(r.suffix),
                    all: l.all && r.all,
                })
                .unwrap_or_default(),
        }
    }
}

pub(in super::super) fn required(hir: &Hir) -> u64 {
    u64::from_le_bytes(std::array::from_fn(|i| {
        let n = Run::required(hir, 1 << (8 * i)).longest;
        // Discard up to three leading bytes before the first aligned group.
        let chunks = (n.saturating_sub(3) / 4).min(8);
        ((1u16 << chunks) - 1) as u8
    }))
}

pub(in super::super) fn observed(data: &[u8]) -> u64 {
    let mut state = 0;
    let mut seen = 0;
    for c in data.as_chunks::<4>().0 {
        let mask = MASKS[c[0] as usize]
            & MASKS[c[1] as usize]
            & MASKS[c[2] as usize]
            & MASKS[c[3] as usize];
        // Set all lane starts, including those with a carry from a neighbor.
        state = ((state << 1) | 0x0101_0101_0101_0101) & mask;
        seen |= state;
    }
    seen
}

// Choose the most selective mandatory run. Approximate information in
// hundredths of a bit per input byte: 100 * log2(256 / class cardinality).
// These weights affect only which necessary condition is checked first.
pub(in super::super) fn permits(data: &[u8], need: u64) -> bool {
    const WEIGHTS: [usize; 8] = [468, 354, 348, 205, 202, 193, 200, 189];
    static CLASSES: std::sync::OnceLock<[Shufti; 8]> = std::sync::OnceLock::new();
    let classes = CLASSES.get_or_init(|| {
        std::array::from_fn(|i| {
            Shufti::new(&std::array::from_fn(|b| MASKS[b] & (1 << (i * 8)) != 0))
        })
    });
    // Invert required()'s conservative alignment formula. The original
    // expression guarantees at least four bytes per group plus three.
    let best = need
        .to_le_bytes()
        .into_iter()
        .enumerate()
        .filter(|&(_, n)| n != 0)
        .map(|(i, n)| (i, n.count_ones() as usize * 4 + 3))
        .max_by_key(|&(i, n)| n * WEIGHTS[i]);
    best.is_none_or(|(i, k)| classes[i].first_run(data, k).is_some())
}

// A bounded expression with a required literal can be checked locally
// for a mandatory run of a specific (rather than approximate) byte class.
#[derive(Debug)]
pub(in super::super) struct Gate {
    class: Shufti,
    length: usize,
    span: usize,
}

impl Gate {
    pub(in crate::rust) fn write_snapshot(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.length as u16).to_le_bytes());
        out.extend_from_slice(&(self.span as u16).to_le_bytes());
        let mut mask = [0u8; 32];
        for (i, pair) in mask.as_chunks_mut::<2>().0.iter_mut().enumerate() {
            let bytes = std::array::from_fn(|lane| (16 * i + lane) as u8);
            pair.copy_from_slice(&self.class.mask16(&bytes).to_le_bytes());
        }
        out.extend_from_slice(&mask);
    }

    pub(in crate::rust) fn read_snapshot(
        r: &mut crate::rust::checkpoint::Reader<'_>,
        length: usize,
    ) -> Option<Self> {
        let span = r.u16()? as usize;
        if !(8..=4096).contains(&span) || !(8..=span).contains(&length) {
            return None;
        }
        let mask = r.bytes::<32>()?;
        let accept = std::array::from_fn(|i| mask[i / 8] & (1 << (i % 8)) != 0);
        Some(Self {
            class: Shufti::new(&accept),
            length,
            span,
        })
    }

    pub(in super::super) fn build(hir: &Hir) -> Option<Self> {
        let span = hir.properties().maximum_len()?;
        if !(8..=4096).contains(&span) {
            return None;
        }
        let (class, length) = Self::strongest(hir)?;
        let mut accept = [false; 256];
        for r in class.iter() {
            accept[r.start() as usize..=r.end() as usize].fill(true);
        }
        Some(Self {
            class: Shufti::new(&accept),
            length,
            span,
        })
    }

    fn strongest(hir: &Hir) -> Option<(&regex_syntax::hir::ClassBytes, usize)> {
        match hir.kind() {
            HirKind::Concat(parts) => parts
                .iter()
                .filter_map(Self::strongest)
                .max_by_key(|(_, n)| *n),
            HirKind::Capture(c) => Self::strongest(&c.sub),
            HirKind::Repetition(r) if r.min > 0 => {
                if let HirKind::Class(Class::Bytes(c)) = r.sub.kind() {
                    if r.min >= 8 {
                        return Some((c, r.min as usize));
                    }
                }
                Self::strongest(&r.sub)
            }
            _ => None,
        }
    }

    pub(in super::super) fn check(&self, data: &[u8], end: usize, budget: &mut usize) -> bool {
        let window =
            &data[end.saturating_sub(self.span)..end.saturating_add(self.span).min(data.len())];
        // A dense stream of triggers must not rescan large overlapping windows.
        if window.len() > *budget {
            return true;
        }
        *budget -= window.len();
        self.class.first_run(window, self.length).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_alignment_and_branch_preserves_the_required_bits() {
        for pattern in [
            "(?:a{2,20}|0{5})[0-9]{13}",
            "(?:[a-z]{2}1?){9,100}",
            "a{80}",
            "(?:[0-9]{35}|)",
            "[a-z]{10}(?:/|_)?[0-9]{20}",
        ] {
            let h = regex_syntax::ParserBuilder::new()
                .unicode(false)
                .utf8(false)
                .build()
                .parse(pattern)
                .unwrap();
            let req = required(&h);
            for pad in 0..4 {
                let mut data = vec![0; pad];
                let example = match pattern {
                    "a{80}" => "a".repeat(80),
                    "(?:[a-z]{2}1?){9,100}" => "ab".repeat(9),
                    "(?:[0-9]{35}|)" => String::new(),
                    "[a-z]{10}(?:/|_)?[0-9]{20}" => {
                        format!("{}/{}", "x".repeat(10), "1".repeat(20))
                    }
                    _ => format!("aa{}", "1".repeat(13)),
                };
                data.extend_from_slice(example.as_bytes());
                assert!(permits(&data, req), "{pattern} at {pad}");
                assert_eq!(req & !observed(&data), 0, "{pattern} at {pad}");
            }
        }
    }
}
