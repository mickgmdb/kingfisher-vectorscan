//! Literal cuts separated by a class loop. Adapted from
//! nfagraph/ng_literal_analysis.cpp and nfagraph/ng_violet.cpp.
//! Copyright (c) 2015-2020, Intel Corporation. See LICENSE-VECTORSCAN
//! (BSD-3-Clause).

use super::{
    Limex, LiteralWord, Suffix, MAX_CYCLIC_VERTICES, MAX_MASK_WIDTH, MAX_VERTICES, MIN_HEAD,
    MIN_SUFFIX_LEN, UNIT,
};
use std::ops::Range;

// getLiteralSet stops expanding after eleven paths. Normal floating
// splits in validateRoseLiteralSetQuality allow at most ten literals.
const MAX_PATHS: usize = 11;
pub(super) const MAX_LITERALS: usize = 10;
const EXACT: u16 = 1 << 8;
const FOLD: u16 = 1 << 9;

// A literal is stored backwards, with zeroes after the last byte.
// A separate marker keeps literal NUL distinct from the end marker.
type Literal = [u16; MAX_MASK_WIDTH];

struct Cost {
    total: u64,
    longest: usize,
    valid: bool,
}

impl Cost {
    // scoreLiteral weights significant bits 3:1 against byte diversity.
    // calculateScore charges the inverse cube of that weighted length.
    fn literal(word: &[u16]) -> Self {
        let mut seen = [0u64; 4];
        let mut bits = 0;
        for &letter in word {
            let b = usize::from(letter as u8);
            seen[b / 64] |= 1 << (b % 64);
            bits += if letter & FOLD == 0 { 8 } else { 7 };
        }
        let distinct = seen.iter().map(|w| u64::from(w.count_ones())).sum::<u64>();
        let weight = (750 * bits + 250 * 8 * distinct) / 8;
        Self {
            total: (1_000_000_000_000_000 / weight.pow(3)).max(1),
            longest: word.len(),
            valid: word.len() >= MIN_HEAD && distinct > 1,
        }
    }

    // compressAndScore takes a minimum cut of a reversed literal trie.
    // Each child subtree is independent. Compare their total with
    // the cost of the common suffix. Sorted words give the same tree
    // without allocating nodes. Recursion is bounded by MAX_MASK_WIDTH.
    fn minimum(words: &[Literal], depth: usize) -> Self {
        if depth == MAX_MASK_WIDTH || words[0][depth] == 0 {
            return Self::literal(&words[0][..depth]);
        }
        let mut children = Self {
            total: 0,
            longest: 0,
            valid: true,
        };
        let mut rest = words;
        while let Some(first) = rest.first() {
            let n = rest.partition_point(|w| w[depth] == first[depth]);
            let sub = Self::minimum(&rest[..n], depth + 1);
            children.total += sub.total;
            children.longest = children.longest.max(sub.longest);
            children.valid &= sub.valid;
            rest = &rest[n..];
        }
        if depth != 0 {
            let here = Self::literal(&words[0][..depth]);
            if here.total <= children.total {
                return here;
            }
        }
        children
    }
}

struct Cut {
    score: Cost,
    // A vertex shared by every spelling dominates the exit. The split
    // may occur there, before the last fork in a UTF-8 case fold.
    after_common: usize,
}

impl Limex {
    // ng_literal_analysis.cpp::initWorkQueue checks the raw reach
    // before addToQueue folds ASCII case pairs. A class may fit the
    // later expansion budget but fail this initial check.
    pub(super) fn literal_root_fits(&self, p: usize) -> bool {
        let bit = 1 << (p % 64);
        (0..=255)
            .filter(|&b| self.reach(p / 64, b) & bit != 0)
            .nth(MAX_PATHS)
            .is_none()
    }

    // crCardinality counts both bytes of an ASCII case pair once.
    pub(super) fn wide_class(&self, p: usize) -> bool {
        let has = |b| self.reach(p / 64, b) & (1 << (p % 64)) != 0;
        (0u8..=255)
            .filter(|&b| has(b) && (!b.is_ascii_lowercase() || !has(b.to_ascii_uppercase())))
            .take(MAX_PATHS + 1)
            .count()
            > MAX_PATHS
    }

    pub(super) fn prefix_length(
        &self,
        range: Range<usize>,
        starts: &[u64],
        literals: &mut LiteralWord,
    ) -> Option<usize> {
        let len = range
            .clone()
            .take(MAX_MASK_WIDTH + 1)
            .take_while(|&p| literals.get(self, p).is_some())
            .count();
        if len > MAX_MASK_WIDTH {
            return None;
        }
        let mut roots = 0;
        for p in range.start..range.start + len {
            if starts[p / 64] & (1 << (p % 64)) != 0 {
                roots |= 1 << (p - range.start);
            }
        }
        Some(
            self.cost_of_cut(range.start..range.start + len, roots, literals)?
                .score
                .longest,
        )
    }

    // Only score complete literal paths. A path through at most 32
    // forward positions can be represented by one mask. Every branch
    // must reach the same suffix and no vertex can skip part of it.
    fn cost_of_cut(
        &self,
        range: Range<usize>,
        heads: u32,
        literals: &mut LiteralWord,
    ) -> Option<Cut> {
        let n = range.len();
        if n == 0 || n > MAX_MASK_WIDTH || heads & 1 == 0 {
            return None;
        }
        let mut children = [0u32; MAX_MASK_WIDTH];
        let mut labels = [0u16; MAX_MASK_WIDTH];
        let mut seen = heads;
        for p in range.clone() {
            let i = p - range.start;
            let w = &self.words[p / 64];
            let bit = 1 << (p % 64);
            if seen & (1 << i) == 0 || w.stay & bit != 0 {
                return None;
            }
            let (b, fold) = literals.get(self, p)?;
            labels[i] = u16::from(b) | if fold { FOLD } else { EXACT };
            let mut exit = false;
            if w.shift & bit != 0 {
                if p + 1 == range.end {
                    exit = true;
                } else {
                    children[i] |= 1 << (i + 1);
                }
            }
            let edges = self.lf_edges(p);
            if edges.len() > MAX_VERTICES {
                return None;
            }
            for edge in edges {
                let dest = edge.dest as usize;
                if dest >= range.end {
                    exit = true;
                    continue;
                }
                if dest <= p || edge.guard != 0 {
                    return None;
                }
                children[i] |= 1 << (dest - range.start);
            }
            if exit {
                if children[i] != 0 || p + 1 != range.end && !self.same_exit(p, range.end - 1) {
                    return None;
                }
            } else if children[i] == 0 {
                return None;
            }
            seen |= children[i];
        }

        // Use a bounded worklist. Each entry is a set of vertices
        // in increasing position order. The highest bit is the tip.
        let mut words = [[0u16; MAX_MASK_WIDTH]; MAX_PATHS];
        let mut paths = [0u32; MAX_PATHS];
        let mut count = 0;
        let mut done = 0;
        let mut common = u32::MAX;
        fn extend(
            paths: &mut [u32; MAX_PATHS],
            count: &mut usize,
            mut mask: u32,
            path: u32,
        ) -> Option<()> {
            while mask != 0 {
                let bit = mask & mask.wrapping_neg();
                *paths.get_mut(*count)? = path | bit;
                *count += 1;
                mask -= bit;
            }
            Some(())
        }
        extend(&mut paths, &mut count, heads, 0)?;
        while done < count {
            let mut path = paths[done];
            let last = (u32::BITS - 1 - path.leading_zeros()) as usize;
            if children[last] != 0 {
                count -= 1;
                paths[done] = paths[count];
                extend(&mut paths, &mut count, children[last], path)?;
                continue;
            }
            common &= path;
            for x in &mut words[done] {
                if path == 0 {
                    break;
                }
                let b = (u32::BITS - 1 - path.leading_zeros()) as usize;
                *x = labels[b];
                path ^= 1 << b;
            }
            done += 1;
        }
        if count > MAX_LITERALS {
            return None;
        }
        words[..count].sort_unstable();
        Some(Cut {
            score: Cost::minimum(&words[..count], 0),
            after_common: n - (u32::BITS - common.leading_zeros()) as usize,
        })
    }

    // Consider the two literal sets either side of a loop when a single
    // straight-line trigger could not be established. Decline narrow
    // classes that the native extractor could extend into the literal.
    pub(super) fn competing(
        &self,
        report: usize,
        starts: &[u64],
        literals: &mut LiteralWord,
    ) -> Option<(bool, Suffix)> {
        let base = if report > 0 { self.ends[report - 1] } else { 0 };
        let end = self.ends[report];
        if !(MIN_HEAD * 2..=MAX_VERTICES).contains(&(end - base)) {
            return None;
        }
        let gap = (base..end).find(|&p| literals.get(self, p).is_none())?;
        let stay = |p: usize| self.words[p / 64].stay & (1 << (p % 64)) != 0;
        if gap - base > MAX_MASK_WIDTH || !stay(gap) || gap == base {
            return None;
        }
        // A folded class or a Unicode dot can have several returning
        // paths. All must leave the loop before the second literal.
        let mut next = gap + 1;
        for p in gap + 1..end {
            if self.lf_edges(p).iter().any(|e| e.dest as usize <= gap) {
                next = p + 1;
            }
        }
        if next >= end || next - gap > UNIT {
            return None;
        }
        let mut tail = next;
        while tail < end && literals.get(self, tail).is_some() && !stay(tail) {
            tail += 1;
        }
        if !(MIN_HEAD..=MAX_MASK_WIDTH).contains(&(tail - next))
            || !self.wide_class(gap)
            || (tail < end && !self.wide_class(tail))
        {
            return None;
        }
        let mut left_heads = 0;
        let mut right_heads = 0;
        for p in base..end {
            if starts[p / 64] & (1 << (p % 64)) != 0 {
                if p >= gap {
                    return None;
                }
                left_heads |= 1 << (p - base);
            }
            if p >= next {
                continue;
            }
            if p + 1 == next && self.words[p / 64].shift & (1 << (p % 64)) != 0 {
                right_heads |= 1;
            }
            for e in self.lf_edges(p) {
                let d = e.dest as usize;
                if e.guard != 0 || d >= tail {
                    return None;
                }
                if d >= next {
                    right_heads |= 1 << (d - next);
                }
            }
        }
        let left = self.cost_of_cut(base..gap, left_heads, literals)?;
        let right = self.cost_of_cut(next..tail, right_heads, literals)?;
        let trigger = tail - 1;
        let out = self.lf_tail(report, trigger, end, true, 0)?;
        // A strong trailing literal can be pulled into an infix by
        // ng_violet.cpp::replaceSuffixWithInfix after a clean split.
        if left.score.longest >= MIN_SUFFIX_LEN
            && right.score.longest + 1 >= MIN_SUFFIX_LEN
            && out.direct
            && !out.cyclic
            && right_heads == 1
        {
            let byte = next == gap + 1
                && self
                    .lf_edges(gap - 1)
                    .iter()
                    .any(|e| e.dest as usize == next)
                && (0..=255u8).all(|b| self.reach(gap / 64, b) & (1 << (gap % 64)) != 0);
            if byte || self.dot_gap(gap - 1, end) == Some(true) {
                return None;
            }
        }
        if !out.direct
            && !out.cyclic
            && (tail..end).any(|p| literals.get(self, p).is_some_and(|(b, _)| b.is_ascii()))
        {
            return None;
        }
        // LitComparator prefers the lowest total score and then the
        // earlier pivot. The shared left literal pays for the entire
        // loop, including alternative spellings of the second head.
        if left.score.valid && (!right.score.valid || left.score.total <= right.score.total) {
            // A consuming class with more spellings than getLiteralSet
            // permits prevents the right-hand literal from reaching all
            // accepts. Require single byte positions and a fixed left
            // trigger before projecting this split onto the cyclic merge.
            if !out.cyclic
                && right.score.longest >= MIN_SUFFIX_LEN
                && (out.direct
                    || tail == end
                    || next != gap + 1
                    || left.score.longest != gap - base
                    || left_heads != 1
                    || right_heads != 1
                    || right.score.longest != tail - next)
            {
                return None;
            }
            let (cyclic, mut s) = self.leading_suffix(report, base, gap, literals)?;
            if s.width + 5 + left.after_common > MAX_CYCLIC_VERTICES {
                return None;
            }
            s.key = self.suffix_key(base, gap - 1, literals, true)?;
            return Some((cyclic, s));
        }
        if !right.score.valid || (right.after_common != 0 && out.direct && !out.cyclic) {
            return None;
        }
        let key = self.suffix_key(next, trigger, literals, false)?;
        Some((
            out.cyclic,
            Suffix {
                report,
                alias: None,
                key,
                trigger,
                direct_role: false,
                leading: false,
                competing_head: true,
                width: end - tail,
                accelerated: out.accelerated,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reversed(bytes: &[u8]) -> Literal {
        let mut word = [0; MAX_MASK_WIDTH];
        for (dest, &b) in word.iter_mut().zip(bytes.iter().rev()) {
            *dest = EXACT | u16::from(b);
        }
        word
    }

    #[test]
    fn common_suffix_can_be_cheaper_than_both_spellings() {
        let words = [reversed(b"abcdef1"), reversed(b"xbcdef1")];
        let common = Cost::minimum(&words, 0);
        assert_eq!(common.longest, 6);
        assert_eq!(common.total, 1_000_000_000_000_000 / 6000u64.pow(3));
        let separate = [reversed(b"abc"), reversed(b"xbc")];
        assert_eq!(Cost::minimum(&separate, 0).longest, 3);
    }

    #[test]
    fn folded_byte_and_nul_contribute_to_the_score() {
        let mut word = reversed(b"A\0B");
        let exact = Cost::minimum(&[word], 0);
        assert!(exact.valid);
        word[0] = FOLD | u16::from(b'B');
        let folded = Cost::minimum(&[word], 0);
        assert!(folded.total > exact.total);
        assert_eq!(folded.longest, 3);
    }
}
