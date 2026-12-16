// Copyright (c) 2015-2020, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! A floating Rose role with a repeat in its leftfix. As in
//! rose_program_runtime.h, search for terminal literals and confirm the
//! prefix only at their offsets. For a byte repeat, the valid prefix ends
//! form an interval. Its lower and upper bounds can only move forward.

pub(super) mod anchored;
mod stream;
pub(in super::super) use stream::Stream;

use super::super::{
    hwlm::Matcher,
    repeat::byte_class,
    shufti::{DoubleShufti, Shufti},
    Literal, Noodle,
};
use regex_syntax::hir::{Class, Hir, HirKind, Look};

#[derive(Clone, Debug)]
enum Atom {
    Empty,
    Literal(Noodle, usize),
    Class(Shufti),
    Run(Shufti, usize),
    Pair(DoubleShufti),
    // A broad class adjacent to a literal is cheaper to check on a hit
    // than to include in the vector search key.
    Adjacent {
        literal: Noodle,
        width: usize,
        class: Shufti,
        before: bool,
    },
}

fn pair(first: &[bool; 256], second: &Shufti, singles: &[u8]) -> Option<DoubleShufti> {
    let mut candidates = Vec::new();
    for a in (0..=255u8).filter(|&b| first[b as usize]) {
        for b in (0..=255u8).filter(|&b| second.contains(b)) {
            if candidates.len() == 128 {
                return None;
            }
            candidates.push([a, b]);
        }
    }
    DoubleShufti::new(singles, &candidates)
}

impl Atom {
    fn new(parts: &[Hir]) -> Option<Self> {
        if let [h] = parts {
            if let HirKind::Repetition(r) = h.kind() {
                if r.max == Some(r.min) && r.min != 0 {
                    return Some(Self::Run(Shufti::new(&byte_class(&r.sub)?), r.min as usize));
                }
            }
            if let Some(class) = byte_class(h) {
                if !matches!(h.kind(), HirKind::Literal(_)) {
                    return Some(Self::Class(Shufti::new(&class)));
                }
            }
        }
        let mut literal = Literal::default();
        for part in parts {
            match part.kind() {
                HirKind::Literal(lit) => literal.append(&Literal::new(&lit.0, false)),
                HirKind::Class(Class::Bytes(c)) => match c.ranges() {
                    [a, b]
                        if a.start() == a.end()
                            && b.start() == b.end()
                            && a.start().eq_ignore_ascii_case(&b.start()) =>
                    {
                        literal.push(a.start(), true)
                    }
                    _ => {
                        let [a, b] = parts else { return None };
                        for (key, other, before) in [(a, b, false), (b, a, true)] {
                            if let HirKind::Literal(lit) = key.kind() {
                                let class = byte_class(other)?;
                                if lit.0.len() == 1 && class.iter().filter(|&&b| b).count() <= 8 {
                                    break;
                                }
                                return Some(Self::Adjacent {
                                    literal: Noodle::new(&Literal::new(&lit.0, false))?,
                                    width: 1 + lit.0.len(),
                                    class: Shufti::new(&class),
                                    before,
                                });
                            }
                        }
                        return Some(Self::Pair(pair(
                            &byte_class(a)?,
                            &Shufti::new(&byte_class(b)?),
                            &[],
                        )?));
                    }
                },
                _ => return None,
            }
            if literal.as_bytes().len() > 8 {
                return None;
            }
        }
        Some(Self::Literal(
            Noodle::new(&literal)?,
            literal.as_bytes().len(),
        ))
    }

    fn width(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::Literal(_, n) => *n,
            Self::Class(_) => 1,
            Self::Run(_, width) => *width,
            Self::Pair(_) => 2,
            Self::Adjacent { width, .. } => *width,
        }
    }

    fn scan(&self, data: &[u8], mut report: impl FnMut(usize) -> bool) -> bool {
        match self {
            Self::Empty => (0..=data.len()).any(report),
            Self::Literal(lit, _) => lit.scan(data, 0, report),
            Self::Run(class, width) => {
                // Every extra byte of a run supplies another overlapping
                // endpoint. Short runs benefit from the vector find path.
                let mut i = 0;
                while i + width <= data.len() {
                    let candidate = if *width >= 16 {
                        class.first_run(&data[i..], *width)
                    } else {
                        class.find(&data[i..])
                    };
                    let Some(delta) = candidate else { break };
                    let start = i + delta;
                    i = start;
                    if *width >= 16 {
                        i += width;
                        if report(i) {
                            return true;
                        }
                    }
                    while i < data.len() && class.contains(data[i]) {
                        i += 1;
                        if i - start >= *width && report(i) {
                            return true;
                        }
                    }
                    i += 1;
                }
                false
            }
            Self::Class(class) => {
                let mut i = 0;
                while let Some(delta) = class.find(&data[i..]) {
                    i += delta + 1;
                    if report(i) {
                        return true;
                    }
                }
                false
            }
            Self::Pair(pair) => pair.scan_pairs(data, |i| report(i + 2)),
            Self::Adjacent {
                literal,
                width,
                class,
                before,
            } => {
                if data.len() < *width {
                    return false;
                }
                if *before {
                    literal.scan(data, 1, |end| {
                        class.contains(data[end - width]) && report(end)
                    })
                } else {
                    literal.scan(&data[..data.len() - 1], 0, |end| {
                        class.contains(data[end]) && report(end + 1)
                    })
                }
            }
        }
    }
}

// An independent floating literal may also report one byte later when
// followed by an optional class. Resolve coincident matches in SOM order.
#[derive(Clone, Debug)]
struct Alternative {
    key: Noodle,
    width: usize,
    optional: Option<Shufti>,
}

impl Alternative {
    fn build(hir: &Hir) -> Option<Box<Self>> {
        let (lit, optional) = match hir.kind() {
            HirKind::Literal(l) => (l, None),
            HirKind::Concat(parts) => {
                let [a, b] = parts.as_slice() else {
                    return None;
                };
                let HirKind::Literal(l) = a.kind() else {
                    return None;
                };
                let HirKind::Repetition(r) = b.kind() else {
                    return None;
                };
                if r.min != 0 || r.max != Some(1) {
                    return None;
                }
                (l, Some(Shufti::new(&byte_class(&r.sub)?)))
            }
            _ => return None,
        };
        Some(Box::new(Self {
            key: Noodle::new(&Literal::new(&lit.0, false))?,
            width: lit.0.len(),
            optional,
        }))
    }

    fn scan(
        &self,
        data: &[u8],
        after: usize,
        som: bool,
        mut report: impl FnMut(usize, usize) -> bool,
    ) -> bool {
        let overlap = self.width - 1 + usize::from(self.optional.is_some());
        let mut previous = after;
        self.key.scan(data, after.saturating_sub(overlap), |end| {
            let origin = if som { end - self.width } else { 0 };
            if end > previous && report(origin, end) {
                return true;
            }
            previous = end;
            if end < data.len()
                && self
                    .optional
                    .as_ref()
                    .is_some_and(|c| c.contains(data[end]))
            {
                previous += 1;
                return report(origin, previous);
            }
            false
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Anywhere,
    Absolute,
    FinalLf,
    Line,
}

impl End {
    fn trailing(parts: &mut &[Hir]) -> Self {
        let Some((last, rest)) = parts.split_last() else {
            return Self::Anywhere;
        };
        let end = match last.kind() {
            HirKind::Look(Look::End) => Self::Absolute,
            HirKind::Look(Look::EndLF) => Self::Line,
            HirKind::Capture(c)
                if c.name
                    .as_deref()
                    .is_some_and(|n| n.starts_with("__kfv_eod")) =>
            {
                match c.sub.kind() {
                    HirKind::Look(Look::End) => Self::FinalLf,
                    HirKind::Look(Look::EndLF) => Self::Line,
                    _ => return Self::Anywhere,
                }
            }
            _ => return Self::Anywhere,
        };
        *parts = rest;
        end
    }

    #[inline]
    fn matches(self, data: &[u8], end: usize) -> bool {
        self == Self::Anywhere
            || end == data.len()
            || (self == Self::Line || (self == Self::FinalLf && end + 1 == data.len()))
                && data[end] == b'\n'
    }
}

// When both ends are fixed, a run on either side of a fixed-width
// role reduces to an interval of offsets. Only the intersection can
// contain the selected literal. Report once for each legal end.
#[derive(Clone, Debug)]
struct Run {
    reject: Option<Shufti>,
    min: usize,
    max: usize,
}

impl Run {
    fn build(hir: &Hir) -> Option<Self> {
        let HirKind::Repetition(r) = hir.kind() else {
            return None;
        };
        let accept = byte_class(&r.sub)?;
        Some(Self {
            reject: (!accept.iter().all(|&b| b)).then(|| Shufti::new(&accept.map(|b| !b))),
            min: r.min as usize,
            max: r.max.map_or(usize::MAX, |n| n as usize),
        })
    }
}

// A repeated byte class ending at a word assertion yields an interval
// of candidate offsets. Earlier triggers have earlier (or equal) SOM.
// Never revisit the overlap, even if a later trigger itself lies there.
#[derive(Clone, Debug)]
struct Suffix {
    run: Run,
    boundary: bool,
}

impl Suffix {
    fn trailing(parts: &mut &[Hir]) -> Option<Box<Self>> {
        let [rest @ .., repeat, look] = *parts else {
            return None;
        };
        let boundary = match look.kind() {
            HirKind::Look(Look::WordAscii) => true,
            HirKind::Look(Look::WordAsciiNegate) => false,
            _ => return None,
        };
        let run = Run::build(repeat)?;
        *parts = rest;
        Some(Box::new(Self { run, boundary }))
    }

    fn scan(
        &self,
        data: &[u8],
        start: usize,
        next: &mut usize,
        mut report: impl FnMut(usize) -> bool,
    ) -> bool {
        let first = (*next).max(start.saturating_add(self.run.min));
        let mut last = data.len().min(start.saturating_add(self.run.max));
        if last < first {
            return false;
        }
        if let Some(reject) = &self.run.reject {
            let from = start.max(next.saturating_sub(1));
            if let Some(i) = reject.find(&data[from..last]) {
                last = from + i;
            }
        }
        *next = last + 1;
        if last < first {
            return false;
        }
        let word = |&b: &u8| b.is_ascii_alphanumeric() || b == b'_';
        let mut previous = first > 0 && word(&data[first - 1]);
        for end in first..=last {
            let following = data.get(end).is_some_and(word);
            if (previous != following) == self.boundary && report(end) {
                return true;
            }
            previous = following;
        }
        false
    }
}

#[derive(Clone, Debug)]
pub(super) struct Anchored {
    before: Run,
    after: Run,
    final_lf: bool,
    middle: super::Role,
    literal: Matcher,
    width: usize,
    offset: usize,
}

impl Anchored {
    pub(super) fn build(hir: &Hir) -> Option<Box<Self>> {
        let HirKind::Concat(parts) = hir.kind() else {
            return None;
        };
        let mut parts = parts.as_slice();
        let final_lf = match End::trailing(&mut parts) {
            End::Absolute => false,
            End::FinalLf => true,
            _ => return None,
        };
        let [start, first, inner @ .., last] = parts else {
            return None;
        };
        if !matches!(start.kind(), HirKind::Look(Look::Start)) {
            return None;
        }
        let before = Run::build(first)?;
        let after = Run::build(last)?;
        let mut middle = super::Role::default();
        for part in inner {
            middle.push(part, 1)?;
        }
        let (literal, delay) = middle.take_literal()?;
        middle.checks.shrink_to_fit();
        let width = literal.len();
        let offset = middle.width - delay - width;
        Some(Box::new(Self {
            before,
            after,
            final_lf,
            middle,
            literal: Matcher::new(&[&literal]),
            width,
            offset,
        }))
    }

    fn matches(&self, data: &[u8], end: usize) -> bool {
        let Some(space) = end.checked_sub(self.middle.width) else {
            return false;
        };
        if space < self.before.min + self.after.min {
            return false;
        }
        let mut first = self.before.min.max(space.saturating_sub(self.after.max));
        let mut last = self.before.max.min(space - self.after.min);
        if first > last {
            return false;
        }
        if let Some(reject) = &self.before.reject {
            if let Some(i) = reject.find(&data[..last]) {
                last = i;
            }
        }
        if let Some(reject) = &self.after.reject {
            if let Some(i) = reject.rfind(&data[first + self.middle.width..end]) {
                first += i + 1;
            }
        }
        first <= last
            && self.literal.scan(
                &data[first + self.offset..last + self.offset + self.width],
                |_, to| self.middle.matches(data, first + to - self.width),
            )
    }

    pub(super) fn scan(
        &self,
        data: &[u8],
        mut report: impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        let mut check = |end| self.matches(data, end) && report(0, 0, end as u64);
        (self.final_lf && data.last() == Some(&b'\n') && check(data.len() - 1)) || check(data.len())
    }

    pub(super) fn heap_bytes(&self) -> usize {
        std::mem::size_of_val(self) + self.middle.heap_bytes() + self.literal.heap_bytes()
    }
}

// A terminal literal can only advance. All three cursors are monotone,
// so a rejected gap or prefix is never scanned again in full.
#[derive(Default, Clone, Copy)]
struct Window {
    checked: usize,
    floor: usize,
    start: usize,
    found: bool,
}

#[derive(Clone, Debug)]
struct Gap {
    prefix: Option<Atom>,
    reject: Shufti,
    min: usize,
    max: usize,
    dotall: bool,
}

impl Gap {
    fn build(
        prefix: &[Hir],
        rep: &regex_syntax::hir::Repetition,
        accept: &[bool; 256],
    ) -> Option<Self> {
        Some(Self {
            prefix: if prefix.is_empty() {
                None
            } else {
                Some(Atom::new(prefix)?)
            },
            reject: Shufti::new(&accept.map(|b| !b)),
            min: rep.min as usize,
            max: rep.max.map_or(usize::MAX, |n| n as usize),
            dotall: accept.iter().all(|&b| b),
        })
    }

    fn origin(
        &self,
        data: &[u8],
        suffix: usize,
        window: &mut Window,
        last_escape: Option<usize>,
    ) -> Option<usize> {
        let prefix_len = self.prefix.as_ref().map_or(0, Atom::width);
        if suffix < self.min + prefix_len {
            return None;
        }
        // The prefix must end after every rejection of the repeated
        // class and between min and max bytes before the terminal.
        let earliest = suffix.saturating_sub(self.max);
        let lo = window.checked.max(earliest);
        if let Some(last) = last_escape {
            window.floor = last;
        } else if !self.dotall {
            if let Some(i) = self.reject.rfind(&data[lo..suffix]) {
                window.floor = lo + i + 1;
            }
        }
        window.checked = suffix;
        let left = earliest.max(window.floor);
        let right = suffix - self.min;
        if left > right {
            return None;
        }
        let Some(prefix) = &self.prefix else {
            return Some(left);
        };
        if window.found && window.start + prefix_len >= left {
            return Some(window.start);
        }
        window.found = false;
        let start = window.start.max(left.saturating_sub(prefix_len));
        if start > right - prefix_len {
            return None;
        }
        let mut offset = 0;
        if !prefix.scan(&data[start..right], |e| {
            offset = e - prefix_len;
            true
        }) {
            window.start = right - prefix_len + 1;
            return None;
        }
        window.start = start + offset;
        window.found = true;
        Some(window.start)
    }
}

// Teddy has one bucket per role. Give each bucket its own window so
// unequal suffix widths cannot make the leftfix move backwards.
const BUCKETS: usize = 8;

#[derive(Clone, Debug)]
struct Role {
    gap: Gap,
    id: usize,
    width: usize,
    end: End,
    som: bool,
}

#[derive(Clone, Debug)]
pub(super) struct Bank {
    matcher: Matcher,
    roles: Box<[Role]>,
}

impl Bank {
    pub(super) fn build(patterns: &[(&Hir, bool)]) -> Option<Box<Self>> {
        // A byte DFA can handle sets without SOM or assertions more
        // cheaply, even when there are frequent terminal literals.
        if patterns.len() > BUCKETS
            || !patterns
                .iter()
                .any(|(hir, som)| *som || !hir.properties().look_set().is_empty())
        {
            return None;
        }
        let mut roles = Vec::new();
        let mut literals = Vec::new();
        for (id, &(hir, som)) in patterns.iter().enumerate() {
            let HirKind::Concat(parts) = hir.kind() else {
                return None;
            };
            let mut parts = parts.as_slice();
            let anchor = End::trailing(&mut parts);
            let [prefix @ .., repeat, last] = parts else {
                return None;
            };
            let HirKind::Repetition(r) = repeat.kind() else {
                return None;
            };
            let gap = Gap::build(prefix, r, &byte_class(&r.sub)?)?;
            let tail = match last.kind() {
                HirKind::Capture(c) => &*c.sub,
                _ => last,
            };
            let branches = match tail.kind() {
                HirKind::Alternation(branches) => branches.as_slice(),
                _ => std::slice::from_ref(tail),
            };
            if roles.len() + branches.len() > BUCKETS {
                return None;
            }
            let first = roles.len();
            for branch in branches {
                let mut parts = match branch.kind() {
                    HirKind::Concat(items) => items.as_slice(),
                    _ => std::slice::from_ref(branch),
                };
                let end = match End::trailing(&mut parts) {
                    End::Anywhere => anchor,
                    e if anchor == End::Anywhere => e,
                    _ => return None,
                };
                let [literal] = parts else { return None };
                let HirKind::Literal(lit) = literal.kind() else {
                    return None;
                };
                let key = lit.0.as_ref();
                // Two branches sharing an endpoint would require a SOM
                // merge. Leave such alternatives on the position graph.
                if key.len() < 2
                    || literals[first..]
                        .iter()
                        .any(|&other: &&[u8]| key.ends_with(other) || other.ends_with(key))
                {
                    return None;
                }
                literals.push(key);
                roles.push(Role {
                    gap: gap.clone(),
                    id,
                    width: key.len(),
                    end,
                    som,
                });
            }
        }
        if roles.len() < 2 {
            return None;
        }
        Some(Box::new(Self {
            matcher: Matcher::new(&literals),
            roles: roles.into_boxed_slice(),
        }))
    }

    pub(super) fn scan(
        &self,
        data: &[u8],
        report: &mut dyn FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        let mut windows = [Window::default(); BUCKETS];
        self.matcher.scan(data, |i, end| {
            let role = &self.roles[i];
            role.end.matches(data, end)
                && role
                    .gap
                    .origin(data, end - role.width, &mut windows[i], None)
                    .is_some_and(|start| {
                        report(role.id, if role.som { start as u64 } else { 0 }, end as u64)
                    })
        })
    }

    pub(super) fn heap_bytes(&self) -> usize {
        std::mem::size_of_val(self)
            + std::mem::size_of_val(&*self.roles)
            + self.matcher.heap_bytes()
    }
}

#[derive(Clone, Debug)]
pub(super) struct Leftfix {
    gap: Gap,
    long: Option<Shufti>,
    suffix: Atom,
    trailing: Option<Box<Suffix>>,
    pairs: Option<DoubleShufti>,
    paired_reject: bool,
    anchored: bool,
    end: End,
    alternative: Option<Box<Alternative>>,
}

impl Leftfix {
    pub(super) fn build(hir: &Hir) -> Option<Box<Self>> {
        let (hir, alternative) = match hir.kind() {
            HirKind::Alternation(parts) => {
                let [a, b] = parts.as_slice() else {
                    return None;
                };
                if let Some(alt) = Alternative::build(b) {
                    (a, Some(alt))
                } else {
                    (b, Some(Alternative::build(a)?))
                }
            }
            _ => (hir, None),
        };
        let HirKind::Concat(parts) = hir.kind() else {
            return None;
        };
        let mut parts = parts.as_slice();
        let anchored = matches!(parts.first()?.kind(), HirKind::Look(Look::Start));
        if anchored {
            parts = &parts[1..];
        }
        let end = End::trailing(&mut parts);
        let trailing = if end == End::Anywhere && alternative.is_none() {
            Suffix::trailing(&mut parts)
        } else {
            None
        };
        let at = parts
            .iter()
            .position(|h| matches!(h.kind(), HirKind::Repetition(r) if r.max != Some(r.min)))
            .or_else(|| {
                parts
                    .iter()
                    .position(|h| matches!(h.kind(), HirKind::Repetition(_)))
            })?;
        let HirKind::Repetition(r) = parts[at].kind() else {
            return None;
        };
        let accept = byte_class(&r.sub)?;
        let gap = Gap::build(&parts[..at], r, &accept)?;
        let suffix = if anchored && at + 1 == parts.len() && (gap.prefix.is_some() || r.min > 0) {
            Atom::Empty
        } else {
            Atom::new(&parts[at + 1..])?
        };
        let mut pairs = None;
        let mut paired_reject = false;
        if anchored || matches!(end, End::Absolute | End::FinalLf) {
            // Fixed edges restrict the search to a single bounded window.
        } else if let Atom::Class(c) = &suffix {
            // Use the final mandatory repeat byte and the terminal class as
            // one double-Shufti mask. Do not replace a selective prefix
            // accelerator with a frequent one-byte suffix.
            if r.min == 0 {
                return None;
            }
            pairs = Some(pair(&accept, c, &[])?);
        } else if let Atom::Run(class, 2..=8) = &suffix {
            let bytes = std::array::from_fn(|i| class.contains(i as u8));
            // Include sparse escapes (such as LF in dot-star) in the
            // terminal scan so we need not re-read the gap. A reject may
            // advance the lower bound immediately only if it cannot be
            // part of a terminal run.
            let escapes: Vec<_> = (0..=255u8)
                .filter(|&b| !accept[b as usize])
                .take(3)
                .collect();
            if escapes.len() <= 2 && escapes.iter().all(|&b| !class.contains(b)) {
                pairs = pair(&bytes, class, &escapes);
                paired_reject = pairs.is_some();
            }
            if pairs.is_none() {
                pairs = pair(&bytes, class, &[]);
            }
        } else if suffix.width() == 1 && gap.prefix.is_some() {
            return None;
        }
        Some(Box::new(Self {
            gap,
            long: (r.min >= 32).then(|| Shufti::new(&accept)),
            suffix,
            trailing,
            pairs,
            paired_reject,
            anchored,
            end,
            alternative,
        }))
    }

    pub(super) fn heap_bytes(&self) -> usize {
        std::mem::size_of_val(self)
            + self.alternative.as_deref().map_or(0, std::mem::size_of_val)
            + self.trailing.as_deref().map_or(0, std::mem::size_of_val)
    }

    pub(super) fn scan(
        &self,
        data: &[u8],
        som: bool,
        report: &mut dyn FnMut(usize, usize) -> bool,
    ) -> bool {
        if let Some(suffix) = &self.trailing {
            let mut next = 0;
            return self.role(data, som, |from, to| {
                suffix.scan(data, to, &mut next, |end| report(from, end))
            });
        }
        let Some(alt) = self.alternative.as_deref() else {
            return self.role(data, som, report);
        };
        // Interleave the alternative in endpoint order and merge SOM at
        // a shared endpoint before issuing its one callback.
        let mut cursor = 0;
        if self.role(data, som, |mut origin, end| {
            if alt.scan(&data[..end], cursor, som, |start, to| {
                if to == end {
                    origin = origin.min(start);
                    return false;
                }
                report(start, to)
            }) {
                return true;
            }
            cursor = end;
            report(origin, end)
        }) {
            return true;
        }
        alt.scan(data, cursor, som, report)
    }

    fn role(&self, data: &[u8], som: bool, mut report: impl FnMut(usize, usize) -> bool) -> bool {
        let mut report = |from, end| self.end.matches(data, end) && report(from, end);
        let prefix_len = self.gap.prefix.as_ref().map_or(0, Atom::width);
        let first = prefix_len + self.gap.min;
        let width = self.suffix.width();
        if data.len() < first + width {
            return false;
        }
        if self.anchored {
            // The only start is zero. Once a rejection is found, no
            // later byte can restart this repeat. Bound both searches.
            if self
                .gap
                .prefix
                .as_ref()
                .is_some_and(|prefix| !prefix.scan(&data[..prefix_len], |_| true))
            {
                return false;
            }
            let mut last = (data.len() - width).min(prefix_len.saturating_add(self.gap.max));
            if !self.gap.dotall {
                // For short windows use one full vector when the block
                // supplies it, ignoring lanes beyond the repeat limit.
                let limit = last.max((prefix_len + 16).min(data.len()));
                if let Some(i) = self.gap.reject.find(&data[prefix_len..limit]) {
                    last = last.min(prefix_len + i);
                }
            }
            if last < first {
                return false;
            }
            let start = if matches!(self.end, End::Absolute | End::FinalLf) {
                first.max(data.len().saturating_sub(width + 1))
            } else {
                first
            };
            if start > last {
                return false;
            }
            if let Atom::Literal(literal, _) = &self.suffix {
                if last - start < 16 {
                    if let Some((window, _)) = data[start..].split_first_chunk::<23>() {
                        return literal
                            .scan_window(window, last - start, |end| report(0, start + end));
                    }
                }
            }
            let stop = last + width;
            let end = if matches!(&self.suffix, Atom::Literal(..)) {
                stop.max((start + width + 15).min(data.len()))
            } else {
                stop
            };
            return self.suffix.scan(&data[start..end], |end| {
                start + end <= stop && report(0, start + end)
            });
        }
        if self
            .long
            .as_ref()
            .is_some_and(|class| class.first_run(data, self.gap.min).is_none())
        {
            return false;
        }
        if let Some(Atom::Run(class, width)) = &self.gap.prefix {
            if *width >= 32 && class.first_run(data, *width).is_none() {
                return false;
            }
        }
        let mut window = Window::default();
        let mut origin = |end: usize, last_escape: usize| {
            let start = self.gap.origin(
                data,
                end - width,
                &mut window,
                self.paired_reject.then_some(last_escape),
            )?;
            Some(if som { start } else { 0 })
        };
        if matches!(self.end, End::Absolute | End::FinalLf) {
            let start = data.len().saturating_sub(width + 1);
            return self.suffix.scan(&data[start..], |end| {
                let end = start + end;
                self.end.matches(data, end) && origin(end, 0).is_some_and(|from| report(from, end))
            });
        }
        if let Some(pairs) = &self.pairs {
            if let Atom::Run(class, width) = &self.suffix {
                let mut last_escape = 0;
                return pairs.scan_pairs(data, |i| {
                    if self.paired_reject && self.gap.reject.contains(data[i]) {
                        last_escape = i + 1;
                        return false;
                    }
                    let end = i + 2;
                    end >= *width
                        && class.all(&data[end - width..i])
                        && origin(end, last_escape).is_some_and(|from| report(from, end))
                });
            }
            // The final two bytes are sufficient evidence for this case.
            if !som && self.gap.prefix.is_none() && self.gap.min == 1 {
                return pairs.scan_pairs(data, |i| report(0, i + 2));
            }
            pairs.scan_pairs(data, |i| {
                origin(i + 2, 0).is_some_and(|from| report(from, i + 2))
            })
        } else {
            self.suffix.scan(data, |end| {
                origin(end, 0).is_some_and(|from| report(from, end))
            })
        }
    }
}

// Successive disjoint byte classes have a unique split. A terminal
// literal outside both classes bounds the backwards walk at the previous
// candidate, including when two literal occurrences overlap.
#[derive(Clone, Debug)]
pub(super) struct Chain {
    key: Noodle,
    kinds: [u8; 256],
    first: (usize, usize),
    second: (usize, usize),
    som: bool,
}

impl Chain {
    pub(super) fn build(hir: &Hir, som: bool) -> Option<Box<Self>> {
        use crate::rust::repeat::Pure;
        let HirKind::Concat(parts) = hir.kind() else {
            return None;
        };
        let [left, right, last] = parts.as_slice() else {
            return None;
        };
        let HirKind::Literal(literal) = last.kind() else {
            return None;
        };
        let key = Noodle::exact(&literal.0)?;
        let a = Pure::from_hir(left)?;
        let b = Pure::from_hir(right)?;
        if a.min == 0 || b.min == 0 || a.anchored || b.anchored {
            return None;
        }
        let kinds = std::array::from_fn(|i| a.class[i] as u8 | ((b.class[i] as u8) << 1));
        if kinds.contains(&3) || kinds[literal.0[0] as usize] != 0 {
            return None;
        }
        let limits = |run: &Pure| (run.min as usize, run.max.map_or(usize::MAX, |m| m as usize));
        Some(Box::new(Self {
            key,
            kinds,
            first: limits(&a),
            second: limits(&b),
            som,
        }))
    }
    pub(super) fn scan(
        &self,
        data: &[u8],
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        self.key.scan(data, 0, |end| {
            let last = end - self.key.exact_bytes().len();
            let mut mid = last;
            while mid != 0 && self.kinds[data[mid - 1] as usize] == 2 {
                mid -= 1;
            }
            if last - mid < self.second.0 || last - mid > self.second.1 {
                return false;
            }
            let mut start = mid;
            let limit = mid.saturating_sub(self.first.1);
            while start > limit && self.kinds[data[start - 1] as usize] == 1 {
                start -= 1;
            }
            mid - start >= self.first.0
                && report(0, if self.som { start as u64 } else { 0 }, end as u64)
        })
    }
}
