//! Terminal literals preceded only by a byte-class repeat. Without a
//! leftmost start or a minimum match length, verifying the last required
//! bytes covers every longer prefix too. For streams only the longest
//! required prefix plus its literal, less one byte, crosses a boundary.

use super::{BTreeMap, Hir, HirKind, Matcher, Shufti};
use crate::rust::repeat::Pure;
use std::mem::size_of_val;

#[derive(Clone, Debug)]
pub(super) struct Bank {
    matcher: Matcher,
    classes: Box<[Shufti]>,
    checks: Box<[Check]>,
}

#[derive(Clone, Copy, Debug)]
struct Check {
    id: u32,
    width: u16,
    class: u16,
    min: u8,
}

impl Bank {
    pub(super) fn build(patterns: &[(&Hir, bool)]) -> Option<Box<Self>> {
        Self::bounded(patterns, usize::MAX).map(|(bank, _)| bank)
    }

    pub(super) fn bounded(patterns: &[(&Hir, bool)], limit: usize) -> Option<(Box<Self>, usize)> {
        // Small banks can use the compact automata without building a
        // separate literal hash table.
        if patterns.len() < 32 {
            return None;
        }
        let mut history = 0;
        let mut intern = BTreeMap::new();
        let mut classes = Vec::new();
        let mut checks = Vec::new();
        let mut words: Vec<&[u8]> = Vec::new();
        for (id, &(hir, som)) in patterns.iter().enumerate() {
            if som {
                return None;
            }
            let HirKind::Concat(parts) = hir.kind() else {
                return None;
            };
            let [head, tail] = parts.as_slice() else {
                return None;
            };
            let prefix = Pure::from_hir(head)?;
            // Bound the work per literal hit to one cache line of context.
            if prefix.anchored || !(1..=64).contains(&prefix.min) {
                return None;
            }
            let tail = match tail.kind() {
                HirKind::Capture(group) => &*group.sub,
                _ => tail,
            };
            let alternatives = match tail.kind() {
                HirKind::Alternation(parts) => parts.as_slice(),
                _ => std::slice::from_ref(tail),
            };
            // Check all pairs within a small alternation. Two matched
            // branches ending at one offset would need report deduplication.
            if alternatives.len() > 8 {
                return None;
            }
            let next = u16::try_from(classes.len()).ok()?;
            let class = *intern.entry(prefix.class).or_insert_with(|| {
                classes.push(Shufti::new(&prefix.class));
                next
            });
            let first = words.len();
            for branch in alternatives {
                let HirKind::Literal(lit) = branch.kind() else {
                    return None;
                };
                let word = lit.0.as_ref();
                if word.len() < 2
                    || words[first..]
                        .iter()
                        .any(|other| word.ends_with(other) || other.ends_with(word))
                {
                    return None;
                }
                history = history.max(word.len() + prefix.min as usize - 1);
                if history > limit {
                    return None;
                }
                checks.push(Check {
                    id: u32::try_from(id).ok()?,
                    width: u16::try_from(word.len()).ok()?,
                    min: prefix.min as u8,
                    class,
                });
                words.push(word);
            }
        }
        Some((
            Box::new(Self {
                matcher: Matcher::new(&words),
                classes: classes.into_boxed_slice(),
                checks: checks.into_boxed_slice(),
            }),
            history,
        ))
    }

    pub(super) fn scan(
        &self,
        data: &[u8],
        mut report: impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        self.matcher.scan(data, |index, end| {
            let check = self.checks[index];
            let at = end - usize::from(check.width);
            let Some(start) = at.checked_sub(usize::from(check.min)) else {
                return false;
            };
            self.classes[usize::from(check.class)].all(&data[start..at])
                && report(check.id as usize, start as u64, end as u64)
        })
    }

    pub(super) fn heap_bytes(&self) -> usize {
        size_of_val(self)
            + self.matcher.heap_bytes()
            + size_of_val(&*self.classes)
            + size_of_val(&*self.checks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use regex_syntax::Parser;

    fn parse(expr: &str) -> Hir {
        Parser::new().parse(expr).unwrap()
    }

    #[test]
    fn terminal_alternatives_confirm_only_the_required_context() {
        let patterns: Vec<_> = (0..48)
            .map(|i| parse(&format!("[a-z0-9]{{2,6}}(?:token{i:03}|name{i:03})")))
            .collect();
        let refs: Vec<_> = patterns.iter().map(|p| (p, false)).collect();
        let bank = Bank::build(&refs).unwrap();
        assert_eq!(bank.classes.len(), 1);
        let row = b"token009 zztoken004 abcdname003 !name003 123name046 1token010 234token017";
        let expected: Vec<_> = [
            (4, "token004"),
            (3, "name003"),
            (46, "name046"),
            (17, "token017"),
        ]
        .iter()
        .map(|&(id, word)| {
            let at = row
                .windows(word.len())
                .position(|w| w == word.as_bytes())
                .unwrap();
            (id, (at + word.len()) as u64)
        })
        .collect();
        for pad in 0..32 {
            let mut data = vec![0xff; pad];
            data.extend_from_slice(row);
            let mut hits = Vec::new();
            assert!(!bank.scan(&data[pad..], |id, _, end| {
                hits.push((id, end));
                false
            }));
            assert_eq!(hits, expected);
            let mut calls = 0;
            assert!(bank.scan(&data[pad..], |id, _, end| {
                calls += 1;
                assert_eq!((id, end), expected[0]);
                true
            }));
            assert_eq!(calls, 1);
        }
    }

    #[test]
    fn fallback_for_overlapping_reports_or_required_starts() {
        let valid = parse("[a-z]{2,6}(?:token|name)");
        let mut refs = vec![(&valid, false); 32];
        assert!(Bank::build(&refs[..31]).is_none());
        assert!(Bank::build(&refs).is_some());
        refs[1].1 = true;
        assert!(Bank::build(&refs).is_none());
        for expr in [
            "[a-z]{2,6}(?:abc|bc)",
            "(^[a-z]{2,6})name",
            "[a-z]{65,}name",
            "[a-z]*name",
            "[a-z]+(?:aa|bb|cc|dd|ee|ff|gg|hh|ii)",
        ] {
            let other = parse(expr);
            let mut mixed = refs.clone();
            mixed[1] = (&other, false);
            assert!(Bank::build(&mixed).is_none(), "{expr}");
        }
    }
}
