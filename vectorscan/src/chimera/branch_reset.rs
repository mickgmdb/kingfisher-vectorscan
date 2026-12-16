//! Capture numbering for PCRE's branch reset groups.
//!
//! A verifier register belongs to one syntactic group. Inside (?|...), PCRE
//! restarts numbering at each alternative. After the group it reserves as
//! many numbers as the longest arm. Preserve the verifier registers while
//! searching, then fold active captures back into those logical positions.

use super::Capture;
use std::{collections::HashMap, fmt::Write};

#[derive(Debug)]
pub(super) struct Layout {
    pub(super) logical: Box<[usize]>,
    pub(super) references: bool,
}

impl Layout {
    // Logical indices never exceed their physical indices. No second
    // register file is needed, even when a short arm leaves interior holes.
    pub(super) fn collect(&self, groups: &mut Vec<Capture>) {
        let mut filled = 1;
        for (physical, &slot) in self.logical.iter().enumerate().skip(1) {
            let next = groups[physical];
            if slot >= filled || next.flags != 0 && next.to >= groups[slot].to {
                groups[slot] = next;
            }
            filled = filled.max(slot + 1);
        }
        groups.truncate(filled);
    }
}

pub(super) struct Reset {
    base: usize,
    largest: usize,
}
impl Reset {
    pub(super) fn start(groups: usize) -> Self {
        Self {
            base: groups,
            largest: groups,
        }
    }
    pub(super) fn next(&mut self, groups: usize) -> usize {
        self.largest = self.largest.max(groups);
        self.base
    }
    pub(super) fn finish(self, groups: usize) -> usize {
        self.largest.max(groups)
    }
}

#[derive(Default)]
struct Slot<'a> {
    name: Option<&'a str>,
    first: usize,
}

#[derive(Clone, Copy)]
pub(super) enum Link {
    Backref,
    Call,
    Capture,
    Definition,
    Recursion,
}

pub(super) struct Numbering<'a> {
    slots: Vec<Slot<'a>>,
    links: Vec<(usize, &'a str, usize, Link)>,
    names: HashMap<&'a str, Vec<usize>>,
    logical: Vec<usize>,
    references: bool,
}

impl<'a> Numbering<'a> {
    pub(super) fn new() -> Self {
        Self {
            slots: vec![Slot::default()],
            links: Vec::new(),
            names: HashMap::new(),
            logical: vec![0],
            references: false,
        }
    }

    pub(super) fn physical(&self) -> usize {
        self.logical.len() - 1
    }

    pub(super) fn capture(
        &mut self,
        group: usize,
        name: Option<&'a str>,
        duplicates: bool,
    ) -> Result<(), &'static str> {
        if group == self.slots.len() {
            self.slots.push(Slot {
                name: None,
                first: self.logical.len(),
            });
        }
        if let Some(name) = name {
            if self.slots[group]
                .name
                .replace(name)
                .is_some_and(|n| n != name)
            {
                return Err("Invalid capture name.");
            }
            let aliases = self.names.entry(name).or_default();
            if !aliases.contains(&group) {
                if !duplicates && !aliases.is_empty() {
                    return Err("Duplicate capture name.");
                }
                aliases.push(group);
            }
        }
        self.logical.push(group);
        Ok(())
    }

    // Record the first physical definition. This is also the group PCRE1
    // consults when studying the minimum length of a backreference.
    // Duplicate names are separate registers in (?J) mode. A reference
    // selects the first active register, even if a later register's text
    // would match after backtracking. A condition tests any active register.
    fn named(
        &mut self,
        out: &mut String,
        name: &str,
        groups: usize,
        condition: bool,
    ) -> Result<(), &'static str> {
        let first = self.reference(name, groups)?;
        let Some(aliases) = self.names.get(name).filter(|slots| slots.len() > 1) else {
            if condition {
                write!(out, "(?({first})").unwrap();
            } else {
                write!(out, r"\k<{first}>").unwrap();
            }
            return Ok(());
        };
        let (last, rest) = aliases.split_last().unwrap();
        let last = self.slots[*last].first;
        if condition {
            out.push_str("(?(");
            for &i in rest {
                write!(out, "(?({}))|", self.slots[i].first).unwrap();
            }
            write!(out, "(?({last})))").unwrap();
        } else {
            for &i in rest {
                let index = self.slots[i].first;
                write!(out, r"(?({index})\k<{index}>|").unwrap();
            }
            write!(out, r"\k<{last}>").unwrap();
            for _ in rest {
                out.push(')');
            }
        }
        if out.len() > 1 << 20 {
            return Err("Regular expression too large.");
        }
        Ok(())
    }

    fn reference(&mut self, name: &str, groups: usize) -> Result<usize, &'static str> {
        let number = name
            .strip_prefix('+')
            .and_then(|n| groups.checked_add(n.parse::<usize>().ok()?))
            .or_else(|| name.parse::<usize>().ok())
            .or_else(|| (groups + 1).checked_sub(name.strip_prefix('-')?.parse::<usize>().ok()?))
            .or_else(|| self.names.get(name)?.first().copied())
            .ok_or("Invalid backreference.")?;
        self.references = true;
        self.slots
            .get(number)
            .filter(|s| s.first != 0)
            .map(|s| s.first)
            .ok_or("Invalid backreference.")
    }

    // References, calls and conditions can precede a definition. A
    // repeated arm may read a capture set by another arm. Resolve links
    // after numbering all branches and discovering duplicate names.
    pub(super) fn link(
        &mut self,
        out: &mut String,
        name: &'a str,
        groups: usize,
        kind: Link,
    ) -> usize {
        self.links.push((out.len(), name, groups, kind));
        out.push_str(r"\g<0>");
        self.links.len() - 1
    }

    // DEFINE has no false branch. Seeing one means this token must
    // resolve to a real capture named DEFINE, possibly declared later.
    pub(super) fn require_capture(&mut self, link: usize) {
        self.links[link].3 = Link::Capture;
    }

    pub(super) fn shift_links(&mut self, at: usize, added: usize) {
        for (pos, _, _, _) in self.links.iter_mut().rev() {
            if *pos < at {
                break;
            }
            *pos += added;
        }
    }

    // Encode a recursion test as one literal condition per logical
    // number. Duplicate names test all numbers sharing that name.
    fn recursion(&self, out: &mut String, name: &str) -> Result<(), &'static str> {
        out.push_str("(?(");
        if let Some(name) = name.strip_prefix("R&") {
            let aliases = self.names.get(name).ok_or("Unknown subroutine name.")?;
            for (i, group) in aliases.iter().enumerate() {
                if i != 0 {
                    out.push('|');
                }
                write!(out, "R{group}").unwrap();
            }
        } else {
            let target = name
                .strip_prefix('R')
                .ok_or("Invalid recursion condition.")?;
            let n = if target.is_empty() {
                0
            } else {
                target
                    .parse::<i32>()
                    .map_err(|_| "Invalid recursion number.")?
            };
            // A missing number or zero tests any recursion. PCRE1
            // reserves the all-ones operand for this case.
            if n == 0 || n as u16 == u16::MAX {
                out.push('R');
            } else {
                write!(out, "R{}", n as u16).unwrap();
            }
        }
        out.push(')');
        Ok(())
    }

    pub(super) fn finish(mut self, out: &mut String) -> Result<Option<Layout>, &'static str> {
        if !self.links.is_empty() {
            let mut linked = String::with_capacity(out.len());
            let mut start = 0;
            for (at, name, groups, kind) in std::mem::take(&mut self.links) {
                linked.push_str(&out[start..at]);
                match kind {
                    Link::Backref => self.named(&mut linked, name, groups, false)?,
                    Link::Call => {
                        let target = if name.bytes().all(|b| b == b'0') {
                            0
                        } else {
                            self.reference(name, groups)?
                        };
                        write!(linked, r"\g<{target}>").unwrap();
                    }
                    Link::Definition if !self.names.contains_key(name) => {
                        linked.push_str("(?(DEFINE)");
                    }
                    Link::Recursion if !self.names.contains_key(name) => {
                        self.recursion(&mut linked, name)?;
                    }
                    _ => self.named(&mut linked, name, groups, true)?,
                }
                if linked.len() > 1 << 20 {
                    return Err("Regular expression too large.");
                }
                start = at + r"\g<0>".len();
            }
            linked.push_str(&out[start..]);
            *out = linked;
        }
        Ok((self.logical.len() != self.slots.len()).then(|| Layout {
            logical: self.logical.into_boxed_slice(),
            references: self.references,
        }))
    }
}

#[cfg(test)]
mod tests {
    use crate::chimera::{Control, Database};
    use crate::{Flag, Pattern};

    fn captures(source: &[u8], input: &[u8]) -> Vec<Vec<Option<(u64, u64)>>> {
        let rule = Pattern::new(source.to_vec(), Flag::empty(), None);
        let db = Database::compile(vec![rule], true, 0).unwrap();
        let mut hits = vec![];
        db.scan(
            input,
            |_, _, _, groups| {
                hits.push(
                    groups
                        .iter()
                        .map(|c| (c.flags != 0).then_some((c.from, c.to)))
                        .collect(),
                );
                Control::Continue
            },
            |_, err| panic!("{err:?}"),
        );
        hits
    }

    #[test]
    fn longest_arm_reserves_numbers_for_later_captures() {
        assert_eq!(
            captures(br"(?|(a)(b)|c(d))([ef])", b"abecdf"),
            [
                vec![Some((0, 3)), Some((0, 1)), Some((1, 2)), Some((2, 3))],
                vec![Some((3, 6)), Some((4, 5)), None, Some((5, 6))],
            ]
        );
        assert_eq!(
            captures(br"(?|(a)(?|(b)|(c))|(d))(.)\3", b"acf f dgg"),
            [vec![Some((6, 9)), Some((6, 7)), None, Some((7, 8))],]
        );
    }

    #[test]
    fn calls_select_the_first_definition_after_numbering() {
        assert_eq!(
            captures(br"(?J)(?&x)(?<x>a)(?<x>b)", b"bab aab"),
            [vec![Some((4, 7)), Some((5, 6)), Some((6, 7))]]
        );
        assert_eq!(
            captures(br"(?|(?<x>a)|(?<x>b))(?+1)(c)(?&x)", b"bccb bcca"),
            [vec![Some((5, 9)), Some((5, 6)), Some((7, 8))]]
        );
    }

    #[test]
    fn recursion_conditions_test_the_innermost_call() {
        let expr = br"(?<x>a(?<y>b(?(R&x)c|d)))(?&x)(?&y)";
        assert_eq!(
            captures(expr, b"abdab cbd abdabcbd"),
            [vec![Some((10, 18)), Some((10, 13)), Some((11, 13))]]
        );
        // A reference to a duplicate name tests every matching number.
        let expr = br"(?J)(?<x>a(?(R&x)b|c))(?<x>d(?(R&x)b|c))(?2)";
        assert_eq!(
            captures(expr, b"acdcdc acdcdb"),
            [vec![Some((7, 13)), Some((7, 9)), Some((9, 11))]]
        );
    }

    #[test]
    fn assertion_conditions_retain_captures_and_commit_the_branch() {
        assert_eq!(
            captures(br"(?(?=(a))a|b)(*ACCEPT)", b"ab"),
            [vec![Some((0, 1)), Some((0, 1))], vec![Some((1, 2))]]
        );
        assert!(captures(br"(?(?=a)ax|a)(*ACCEPT)", b"a").is_empty());
    }

    #[test]
    fn repeated_arms_share_a_capture() {
        assert_eq!(
            captures(br"(?|a(b)|c(d))+\1", b"abcdd"),
            [vec![Some((0, 5)), Some((3, 4))],]
        );
        assert!(captures(br"(?|a(b)|c(d))+\1", b"abcdb").is_empty());
        assert_eq!(
            captures(br"(?|(?<x>a)|(?<x>b))+\k<x>", b"aabbabba"),
            [vec![Some((0, 7)), Some((5, 6))],]
        );
    }

    #[test]
    fn skipped_groups_keep_slots_across_branch_reset() {
        assert_eq!(
            captures(br"(?|(a){0}(b)|(c))(d)", b"bd cd"),
            [
                vec![Some((0, 2)), None, Some((0, 1)), Some((1, 2))],
                vec![Some((3, 5)), Some((3, 4)), None, Some((4, 5))],
            ]
        );
        assert_eq!(
            captures(br"(?|(a)|(b)){0}(c)", b"c"),
            [vec![Some((0, 1)), None, Some((0, 1))]]
        );
        assert_eq!(
            captures(br"(?:(x)){0,0}(?|(a)(b)|c(d))", b"ab cd"),
            [
                vec![Some((0, 2)), None, Some((0, 1)), Some((1, 2))],
                vec![Some((3, 5)), None, Some((4, 5))],
            ]
        );
    }

    #[test]
    fn forward_reference_can_read_the_previous_arm() {
        for source in [
            r"(?|\1(a)|(b))+(c)",
            r"(?|\g{1}(a)|(b))+(c)",
            r"(?|\k<x>(?<x>a)|(?<x>b))+(c)",
            r"(?|(?P=x)(?P<x>a)|(?P<x>b))+(c)",
        ] {
            assert_eq!(
                captures(source.as_bytes(), b"bbac"),
                [vec![Some((0, 4)), Some((2, 3)), Some((3, 4))]]
            );
        }
        // The second logical slot belongs to the capture after the
        // branch reset. Neither arm has set it yet.
        assert!(captures(br"(?|(a)|(b))\2(c)", b"abc bbc").is_empty());
        for source in [r"(?|\2(a)|(b))", r"(?|\k<missing>(a)|(b))"] {
            let rule = Pattern::new(source.as_bytes().to_vec(), Flag::empty(), None);
            assert!(Database::compile(vec![rule], true, 0).is_err());
        }
    }

    #[test]
    fn later_arm_overwrites_a_farther_lookahead_capture() {
        assert_eq!(
            captures(br"(?|(?=(a...))a|(b))+(c)", b"abcd"),
            [vec![Some((0, 3)), Some((1, 2)), Some((2, 3))]]
        );
        // A possessive repeat drops each completed arm's retry state.
        let input = [b"ab".repeat(1000), b"cd".to_vec()].concat();
        assert_eq!(
            captures(br"(?|(?=(a.))a|(b))++", &input),
            [vec![Some((0, 2000)), Some((1999, 2000))]]
        );
    }

    #[test]
    fn successful_assertion_can_overwrite_an_active_slot_on_retry() {
        // The fifth assertion succeeds even though neither arm can
        // consume the first b. The preceding iteration made slot 1 live.
        assert_eq!(
            captures(br"(?|(?=(...))a|(a))+", b"aaaabbb"),
            [vec![Some((0, 4)), Some((4, 7))]]
        );
        // A successful body inside a *negative* assertion writes an
        // offset even though it causes that assertion to fail.
        assert_eq!(
            captures(br"(?|(a)|(?!(..))a)+", b"aaacccc"),
            [vec![Some((0, 3)), Some((3, 5))]]
        );
        // The second slot was never visible on the surviving path.
        assert_eq!(
            captures(br"(?|(?=(.)())x|(a))+", b"aaabc"),
            [vec![Some((0, 3)), Some((3, 4))]]
        );
        assert_eq!(
            captures(br"(?|(?<=(..))x|(a))+", b"aabc"),
            [vec![Some((0, 2)), Some((0, 2))]]
        );
    }

    #[test]
    fn atomic_lazy_loop_does_not_try_the_next_iteration() {
        assert_eq!(
            captures(br"(?>(?|(?=(..))a|(b))+?)", b"abc"),
            [
                vec![Some((0, 1)), Some((0, 2))],
                vec![Some((1, 2)), Some((1, 2))]
            ]
        );
    }

    #[test]
    fn impossible_suffix_does_not_exhaust_recovery_budget() {
        assert!(captures(
            br"x?(?|(?|(.)|(?=(.))(b)){1,2}?|(.))+(x|c)",
            b"bbabaaaaaazzz"
        )
        .is_empty());
    }

    #[test]
    fn an_inactive_slot_can_be_visible_on_retry() {
        let pattern = br"(?|(?=(..))x|(a)?(b))+";
        // The first lookahead succeeds before either slot is visible.
        assert_eq!(
            captures(pattern, b"bb"),
            [vec![Some((0, 2)), None, Some((1, 2))]]
        );
        // After group 2 closes, the failed last arm can overwrite slot 1.
        assert_eq!(
            captures(pattern, b"bbccc"),
            [vec![Some((0, 2)), Some((2, 4)), Some((1, 2))]]
        );
    }

    #[test]
    fn possessive_copies_and_explicit_atomic_groups_commit_differently() {
        let input = b"babaa";
        assert_eq!(
            captures(br"(?:(?|a()|(?<=(..))a)++a|b(.))+", input),
            [vec![Some((0, 4)), Some((3, 5)), Some((3, 4))]]
        );
        assert!(captures(br"(?:(?|a()|(?<=(..))a)++a|b(.))+\1", input).is_empty());
        for pattern in [
            r"(?:(?|a()|(?<=(..))a){1,3}+a|b(.))+\1",
            r"(?:(?>(?|a()|(?<=(..))a)+)a|b(.))+\1",
        ] {
            assert_eq!(
                captures(pattern.as_bytes(), input),
                [vec![Some((0, 4)), Some((0, 2)), Some((1, 2))]]
            );
        }
        // An inner possessive capture also survives an outer retry.
        assert_eq!(
            captures(br"(?|(b)++|(a))+(?=.)", b"ab"),
            [vec![Some((0, 1)), Some((1, 2))]]
        );
    }

    #[test]
    fn conflicting_names_are_rejected() {
        for expr in [r"(?|(?<x>a)|(?<y>b))", r"(?|(?<x>a)|(.)(?<x>b))"] {
            assert!(Database::compile(
                vec![Pattern::new(expr.as_bytes().to_vec(), Flag::empty(), None)],
                true,
                0
            )
            .is_err());
        }
    }

    #[test]
    fn first_definition_sets_the_study_minimum() {
        assert_eq!(
            captures(br"(?|a(b)|c())\1", b"cc"),
            [vec![Some((0, 1)), Some((1, 1))],]
        );
    }
}
