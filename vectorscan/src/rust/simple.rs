//! Direct block compiler for source snapshots containing exact literal
//! triggers. A bounded ASCII class or a shared anchored suffix can be
//! compiled once for the whole bank. Other patterns use the general compiler.

use super::{
    castle::Castle, database::MAX_LENGTH, limex::Limex, parser, report, rose::floating::Floating,
    rose::Rose, short_literal::ShortLiteral, Engine, Pattern, Program, ScanMode,
};

pub(super) struct Plan {
    engine: Engine,
    floating: Option<Box<Floating>>,
    minimum_width: usize,
}

impl Plan {
    pub(super) fn compile(patterns: &[Pattern], literal: bool) -> Option<Self> {
        let first = patterns.first()?;
        if !first.flags.is_empty() || first.expression.len() > MAX_LENGTH {
            return None;
        }
        let suffix = if literal {
            &[][..]
        } else {
            let bytes = first.expression.as_slice();
            &bytes[bytes.iter().position(|&b| b == b'[').unwrap_or(bytes.len())..]
        };
        let prefix = |pattern: &Pattern| {
            let word = pattern.expression.strip_suffix(suffix)?;
            if !pattern.flags.is_empty()
                || pattern.expression.len() > MAX_LENGTH
                || word.is_empty()
                || (!literal && !parser::plain(word))
            {
                return None;
            }
            Some(word.len())
        };
        let mut floating = None;
        let minimum_width;
        let engine = if let [only] = patterns {
            let word = &only.expression[..prefix(only)?];
            if suffix.is_empty() {
                minimum_width = word.len();
                match ShortLiteral::exact(word) {
                    Some(noodle) => Engine::Noodle(noodle),
                    None => Engine::Rose(Rose::exact(word, None)),
                }
            } else {
                let (class, min, max) = bounded_class(suffix)?;
                if min != max {
                    return None;
                }
                minimum_width = word.len() + min as usize;
                Engine::Rose(Rose::exact(word, Some((&class, min as usize))))
            }
        } else {
            let tail = if suffix.is_empty() {
                if patterns.len() < 16 {
                    return None;
                }
                None
            } else {
                match bounded_class(suffix) {
                    Some(bounds) => Some(bounds),
                    None => {
                        let (rose, minimum_width) = Rose::shared_tail(patterns, suffix)?;
                        return Some(Self {
                            engine: Engine::Rose(rose),
                            floating: None,
                            minimum_width,
                        });
                    }
                }
            };
            let mut words = Vec::with_capacity(patterns.len());
            for p in patterns {
                words.push(&p.expression[..prefix(p)?]);
            }
            let width = words.iter().map(|s| s.len()).min()?;
            if let Some((class, min, max)) = tail {
                if min == max
                    || words.iter().any(|s| s.len() > 256)
                    || !words.windows(2).all(|w| w[0] < w[1])
                {
                    return None;
                }
                minimum_width = width + min as usize;
                let castle = Castle::exact_block(&words, &class, min, max);
                Engine::Limex(Box::new(Limex::from_castle(castle, words.len())))
            } else {
                minimum_width = width;
                floating = Some(Box::new(Floating::exact(&words)));
                Engine::Limex(Box::default())
            }
        };
        Some(Self {
            engine,
            minimum_width,
            floating,
        })
    }

    pub(super) fn finish(self, patterns: Vec<Pattern>, literal: bool) -> Program {
        // Noodle and direct Rose deliver original pattern indices
        // without consulting the general report or alias tables.
        let (indices, slots) = if matches!(&self.engine, Engine::Limex(_)) {
            let n = patterns.len();
            ((0..n).map(report::Index::new).collect(), (0..n).collect())
        } else {
            (Vec::new(), Vec::new())
        };
        Program {
            single_eligible: [0; 2],
            shared: None,
            checksum: Default::default(),
            binding: None,
            engine: self.engine,
            mode: ScanMode::BLOCK,
            ext: Vec::new(),
            literal,
            horizon: u64::MAX,
            floating: self.floating,
            groups: None,
            minimum_width: self.minimum_width,
            block_limit: 0,
            anchored: Default::default(),
            patterns,
            indices,
            slots,
            // IDs are strictly increasing. Castle merges all live tops
            // for each ID before issuing its one callback at a given end.
            reports: report::Plan::Direct,
            logic: Default::default(),
        }
    }
}

/// Accept only unescaped positive byte ranges followed by {n} or {n,m}.
/// Returning None merely delegates to the full compiler and its diagnostics.
fn bounded_class(suffix: &[u8]) -> Option<([bool; 256], u32, u32)> {
    fn number(bytes: &[u8]) -> Option<u32> {
        if !(1..=5).contains(&bytes.len()) || bytes[0] == b'0' {
            return None;
        }
        let mut n = 0;
        for &b in bytes {
            if !b.is_ascii_digit() {
                return None;
            }
            n = n * 10 + u32::from(b - b'0');
        }
        (n <= 32767).then_some(n)
    }

    let mut rest = suffix.strip_prefix(b"[")?;
    // Leading . and = can introduce POSIX collating or equivalence
    // syntax. Let the full parser distinguish it from ordinary atoms.
    if matches!(rest.first(), Some(b'.' | b'=')) {
        return None;
    }
    let mut class = [false; 256];
    let atom = |b: u8| b.is_ascii_alphanumeric() || b"_+=/.".contains(&b);
    loop {
        let (&lo, next) = rest.split_first()?;
        if !atom(lo) {
            return None;
        }
        rest = next;
        let hi = if let Some((&hi, next)) = rest.strip_prefix(b"-").and_then(<[u8]>::split_first) {
            if !atom(hi) || hi < lo {
                return None;
            }
            rest = next;
            hi
        } else {
            lo
        };
        class[lo as usize..=hi as usize].fill(true);
        if rest.starts_with(b"]") {
            break;
        }
    }
    let mut bounds = rest
        .strip_prefix(b"]{")?
        .strip_suffix(b"}")?
        .split(|&b| b == b',');
    let min = number(bounds.next()?)?;
    let max = if let Some(bytes) = bounds.next() {
        number(bytes)?
    } else {
        min
    };
    (min <= max && bounds.next().is_none()).then_some((class, min, max))
}

#[cfg(test)]
mod tests;
