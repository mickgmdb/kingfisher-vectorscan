//! Rose roles that share a variable-width suffix. Every trigger ends
//! with a common escape byte, so only one suffix can be live at a time.
use super::{Hir, HirKind, Matcher};
use crate::rust::{database::MAX_LENGTH, limex::BlockTail, parser, Pattern};
use std::mem::size_of_val;

#[derive(Clone, Debug)]
pub(super) struct Bank {
    matcher: Matcher,
    ids: Box<[u32]>,
    tail: BlockTail,
}

fn prefix(hir: &Hir) -> Option<(Vec<Vec<u8>>, &[Hir])> {
    let HirKind::Concat(parts) = hir.kind() else {
        return None;
    };
    let (first, rest) = parts.split_first()?;
    match first.kind() {
        HirKind::Literal(lit) => Some((vec![lit.0.to_vec()], rest)),
        HirKind::Alternation(branches) if branches.len() <= 8 => {
            let (split, tail) = rest.split_first()?;
            let HirKind::Literal(common) = split.kind() else {
                return None;
            };
            let mut words = Vec::new();
            for branch in branches {
                let HirKind::Literal(start) = branch.kind() else {
                    return None;
                };
                let mut word = start.0.to_vec();
                word.extend_from_slice(&common.0);
                words.push(word);
            }
            Some((words, tail))
        }
        _ => None,
    }
}

impl Bank {
    pub(super) fn build(patterns: &[(&Hir, bool)]) -> Option<Box<Self>> {
        if !(128..=4096).contains(&patterns.len()) {
            return None;
        }
        let (_, suffix) = prefix(patterns[0].0)?;
        let mut words = Vec::with_capacity(patterns.len());
        let mut ids = Vec::with_capacity(patterns.len());
        for (i, &(hir, som)) in patterns.iter().enumerate() {
            let (literals, tail) = prefix(hir)?;
            if som || tail != suffix {
                return None;
            }
            for word in literals {
                words.push(word);
                ids.push(i as u32);
            }
        }
        Self::finish(words, ids, suffix)
    }

    // Recognize an unescaped literal, or a noncapturing group of literals
    // with a mandatory literal separator. No flags, escapes or operators
    // in a replacement can change the interpretation of the shared suffix.
    pub(super) fn from_sources(patterns: &[Pattern], suffix: &[u8]) -> Option<(Box<Self>, usize)> {
        if !(128..=4096).contains(&patterns.len()) {
            return None;
        }
        let first = &patterns[0];
        let mut concat = false;
        let hir = parser::translate_tree(&first.expression, first.flags, false, |tree| {
            concat = matches!(tree, regex_syntax::ast::Ast::Concat(_));
        })
        .ok()?;
        // Reject top-level alternatives before HIR prefix factoring.
        if !concat {
            return None;
        }
        let (expected, tail) = prefix(&hir)?;
        let mut words = Vec::with_capacity(patterns.len() * expected.len());
        let mut ids = Vec::with_capacity(words.capacity());
        for (i, p) in patterns.iter().enumerate() {
            if !p.flags.is_empty() || p.expression.len() > MAX_LENGTH {
                return None;
            }
            let key = p.expression.strip_suffix(suffix)?;
            if let Some(group) = key.strip_prefix(b"(?:") {
                let close = group.iter().position(|&b| b == b')')?;
                let separator = &group[close + 1..];
                if !parser::plain(separator) {
                    return None;
                }
                let begin = words.len();
                for branch in group[..close].split(|&b| b == b'|') {
                    if !parser::plain(branch)
                        || words.len() - begin >= 8
                        || branch.len() + separator.len() > 64
                    {
                        return None;
                    }
                    words.push([branch, separator].concat());
                    ids.push(i as u32);
                }
            } else {
                if key.len() > 64 || !parser::plain(key) {
                    return None;
                }
                words.push(key.to_vec());
                ids.push(i as u32);
            }
            if i == 0 && words != expected {
                return None;
            }
        }
        let width = words.iter().map(Vec::len).min()?;
        let min = tail
            .iter()
            .try_fold(width, |n, h| n.checked_add(h.properties().minimum_len()?))?;
        Some((Self::finish(words, ids, tail)?, min))
    }
    fn finish(words: Vec<Vec<u8>>, ids: Vec<u32>, suffix: &[Hir]) -> Option<Box<Self>> {
        let escape = *words.first()?.last()?;
        if words
            .iter()
            .any(|word| word.last() != Some(&escape) || !(3..=64).contains(&word.len()))
        {
            return None;
        }
        let tail = BlockTail::build(suffix, escape)?;
        Some(Box::new(Self {
            matcher: Matcher::disjoint(words)?,
            ids: ids.into_boxed_slice(),
            tail,
        }))
    }
    pub(super) fn heap_bytes(&self) -> usize {
        size_of_val(self)
            + self.matcher.heap_bytes()
            + size_of_val(&*self.ids)
            + self.tail.heap_bytes()
    }
    pub(super) fn scan(
        &self,
        data: &[u8],
        mut report: impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        self.matcher.scan(data, |i, end| {
            self.tail.run(&data[end..], |extra| {
                report(self.ids[i] as usize, 0, (end + extra) as u64)
            })
        })
    }
}
