//! A trailing word or line check consumes one byte of lookahead.
//! Confirm competing one-byte classes directly from their start rows.
//! The only report retained across callbacks is a dollar before the
//! final LF. Its EOD program runs at most one byte later.
use super::{Index, SHORT_WRITE};

// Independent block IDs never carry alias-ordering bits. Reuse those
// three bits without changing Index::source or the serialized program.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::rust) enum ClassRole {
    Other,
    Wide,
    Word,
    Line,
    Final,
    Run,
    Narrow,
    Literal,
}

impl Index {
    pub(in crate::rust) fn mark_class(&mut self, role: ClassRole) {
        self.0 = self.source() as u32 | (role as u32 * SHORT_WRITE);
    }

    pub(in crate::rust) fn project(self, same: bool) -> bool {
        matches!(self.role(), ClassRole::Wide | ClassRole::Run)
            || (same && matches!(self.role(), ClassRole::Narrow | ClassRole::Literal))
    }

    pub(in crate::rust) fn wide_class(self) -> bool {
        self.role() == ClassRole::Wide
    }

    pub(in crate::rust) fn guarded_class(self) -> bool {
        matches!(
            self.role(),
            ClassRole::Word | ClassRole::Line | ClassRole::Final
        )
    }

    pub(in crate::rust) fn literal_class(self) -> bool {
        self.role() == ClassRole::Literal
    }
    pub(in crate::rust) fn role(self) -> ClassRole {
        use ClassRole::*;
        match self.0 / SHORT_WRITE {
            1 => Wide,
            2 => Word,
            3 => Line,
            4 => Final,
            5 => Run,
            6 => Narrow,
            7 => Literal,
            _ => Other,
        }
    }
}

#[derive(Default)]
pub(in crate::rust) struct Deferred {
    final_lf: Option<(Index, u64)>,
    end: u64,
    projected: usize,
}

impl Deferred {
    #[inline]
    pub(in crate::rust) fn push(
        &mut self,
        current: Index,
        to: u64,
        data: &[u8],
        nfa: &crate::rust::limex::Limex,
        indices: &[Index],
        deliver: &mut impl FnMut(usize, u64, u64, bool) -> bool,
    ) -> bool {
        use ClassRole::*;
        let role = current.role();
        if let Some((_, at)) = self.final_lf {
            if (role == Line && at == to) || (role == Wide && (at == to || at + 1 == to)) {
                return deliver(current.source(), 0, to, false);
            }
            if self.flush(deliver) {
                return true;
            }
        }
        if matches!(role, Word | Line | Final) {
            if role == Final && to.checked_add(1) == Some(data.len() as u64) {
                self.final_lf = Some((current, to));
                return false;
            }
            // A normal class at this end was already confirmed before
            // consuming the lookahead. At the next end only earlier
            // members of the same outfix precede the guarded report.
            // Check each start only once per end, even for a bank
            // with many guarded reports on the same transition.
            if self.end != to {
                self.end = to;
                self.projected = 0;
                if to != 0
                    && nfa.visit_classes(
                        data[to as usize - 1],
                        to == 1,
                        indices,
                        0..indices.len(),
                        data.len(),
                        |i| deliver(i, 0, to, false),
                    )
                {
                    return true;
                }
            }
            let limit = current.source();
            if limit > self.projected {
                if let Some(&byte) = data.get(to as usize) {
                    if nfa.visit_classes(
                        byte,
                        false,
                        indices,
                        self.projected..limit,
                        data.len(),
                        |i| deliver(i, 0, to + 1, false),
                    ) {
                        return true;
                    }
                }
                self.projected = limit;
            }
        }
        deliver(current.source(), 0, to, false)
    }

    #[inline]
    pub(in crate::rust) fn flush(
        &mut self,
        deliver: &mut impl FnMut(usize, u64, u64, bool) -> bool,
    ) -> bool {
        self.final_lf
            .take()
            .is_some_and(|(index, to)| deliver(index.source(), 0, to, false))
    }
}

#[cfg(test)]
mod tests {
    use crate::rust::{report::Plan, BlockDatabase};
    use crate::{Flag, Pattern, Scan};

    fn bank(expr: [&str; 2], flags: Flag) -> BlockDatabase {
        let patterns = expr
            .iter()
            .enumerate()
            .map(|(i, s)| Pattern::new(s.as_bytes().to_vec(), flags, Some(90 - i as u32)))
            .collect();
        BlockDatabase::new(patterns).unwrap()
    }

    #[test]
    fn class_exhaustion_survives_guard_projection_until_reset() {
        let db = bank([r"[A-Z]", r"v\B"], Flag::SINGLEMATCH);
        let mut last = super::super::State::new(&db.0);
        assert_eq!(last.heap_bytes(), 1);
        for _ in 0..2 {
            assert!(!last.claimed(1));
            assert!(last.claim(1, 3, Flag::SINGLEMATCH));
            assert!(last.claimed(1));
            assert!(!last.claim(1, 2, Flag::SINGLEMATCH));
            assert!(!last.claimed(0));
            last.reset();
        }
    }

    #[test]
    fn adjacent_class_reports_stop_and_resume_in_fresh_blocks() {
        for (expressions, input, expected) in [
            ([r"[A-Z]", r"v\B"], "vK", &[(90, 2), (89, 1)][..]),
            ([r"v\B", r"[a-zA-Z]"], "vK", &[(89, 1), (90, 1), (89, 2)]),
            ([r"[!-~]", r"v\b"], "v!", &[(90, 1), (90, 2), (89, 1)]),
            (
                [r"[\x01-\x7f]", r"(?m:q$)"],
                "q\n",
                &[(90, 1), (90, 2), (89, 1)],
            ),
            ([r"^[a-z]+$", r"(?m:[a-z]+$)"], "abc\n", &[(89, 3), (90, 3)]),
            ([r"^[a-z]+$", r"(?m:[a-z]+$)"], "abc", &[(90, 3), (89, 3)]),
        ] {
            for flags in [
                Flag::empty(),
                Flag::UTF8,
                Flag::SINGLEMATCH,
                Flag::UTF8 | Flag::SINGLEMATCH,
            ] {
                let live = bank(expressions, flags);
                let bytes = live.serialize().unwrap();
                assert_eq!(&bytes[4..8], &2u32.to_le_bytes());
                let restored = BlockDatabase::deserialize(&bytes).unwrap();
                let mut want = expected.to_vec();
                if flags.contains(Flag::SINGLEMATCH) {
                    let mut seen = Vec::new();
                    want.retain(|&(id, _)| {
                        if seen.contains(&id) {
                            return false;
                        }
                        seen.push(id);
                        true
                    });
                }
                for db in [&live, &restored] {
                    assert!(matches!(db.0.reports, Plan::Classes));
                    assert_eq!(db.serialize().unwrap(), bytes);
                    let mut scanner = db.create_scanner().unwrap();
                    for stop in 1..=want.len() + 1 {
                        let mut actual = Vec::new();
                        let status = scanner
                            .scan(input.as_bytes(), |id, from, to, flags| {
                                assert_eq!((from, flags), (0, 0));
                                actual.push((id, to));
                                if actual.len() == stop {
                                    Scan::Terminate
                                } else {
                                    Scan::Continue
                                }
                            })
                            .unwrap();
                        assert_eq!(matches!(status, Scan::Terminate), stop <= want.len());
                        assert_eq!(actual, want[..stop.min(want.len())]);
                    }
                }
            }
        }
    }

    #[test]
    fn ignore_enumerable_or_repeating_and_quiet_classes() {
        for (expr, flags) in [
            ([r"[A-T]", r"v\B"], Flag::empty()),
            ([r"[A-Z]+", r"v\B"], Flag::empty()),
            ([r"[A-Z]", r"v\B"], Flag::QUIET),
        ] {
            assert!(!matches!(bank(expr, flags).0.reports, Plan::Classes));
        }
    }
}
