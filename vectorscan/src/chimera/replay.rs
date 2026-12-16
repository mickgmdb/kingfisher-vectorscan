//! PCRE1 priority and capture recovery for nullable repeated groups.
//!
//! The normal verifier finds the earliest candidate start. Its regular
//! expression optimizer may collapse nested repeats, which changes captures
//! and even the selected end when an earlier alternative matches zero bytes.
//! For these regular sublanguages, replay just that start in PCRE order.
//! A repeated empty group exits as soon as its mandatory copies are matched.
//! Captures from that iteration, including empty captures, remain active.
//!
//! A branch-reset backreference cannot use the verifier's registers. Each
//! definition writes the same logical slot, possibly on a different branch
//! every iteration. Search the candidate starts here for those references
//! and for caseless references between scalars of different byte lengths.

use super::{
    branch_reset::Layout,
    limits::{Budget, Settings},
    Flag, ScanError,
};
use fancy_regex::{Assertion, Expr, LookAround};
use regex_syntax::hir::{Class, HirKind};

#[derive(Debug)]
enum Atom {
    Literal(String),
    Byte,
    Any(bool),
    Newline(bool),
    Set(Box<[(char, char)]>),
    Start,
    End,
    FinalLf,
    LineEnd,
}

impl Atom {
    fn new(expr: &Expr) -> Option<Self> {
        Some(match expr {
            Expr::Literal { val, casei: false } => Self::Literal(val.clone()),
            Expr::Literal { val, casei: true } if val.chars().count() == 1 => {
                Self::class(&regex_syntax::escape(val), true)?
            }

            Expr::Any {
                newline,
                crlf: false,
            } => Self::Any(*newline),
            Expr::GeneralNewline { unicode } => Self::Newline(*unicode),
            Expr::Delegate { inner, casei } => Self::class(inner, *casei)?,
            Expr::Assertion(Assertion::StartText) => Self::Start,
            Expr::Assertion(Assertion::EndText) => Self::End,
            Expr::Assertion(Assertion::EndTextIgnoreTrailingNewlines { crlf: false }) => {
                Self::FinalLf
            }
            Expr::Assertion(Assertion::EndLine { crlf: false }) => Self::LineEnd,
            _ => return None,
        })
    }

    fn class(inner: &str, casei: bool) -> Option<Self> {
        let hir = regex_syntax::ParserBuilder::new()
            .case_insensitive(casei)
            .build()
            .parse(inner)
            .ok()?;
        match hir.kind() {
            HirKind::Class(Class::Unicode(c)) => {
                Some(Self::Set(c.iter().map(|r| (r.start(), r.end())).collect()))
            }
            HirKind::Literal(l) => {
                let value = std::str::from_utf8(&l.0).ok()?;
                if casei && value.chars().count() == 1 {
                    let c = value.chars().next()?;
                    Some(Self::Set(Box::new([(c, c)])))
                } else {
                    Some(Self::Literal(value.to_owned()))
                }
            }
            _ => None,
        }
    }

    fn advance(&self, input: &str, at: usize) -> Option<usize> {
        // A \C atom can leave the cursor on a UTF-8 continuation byte.
        // Retain valid &str boundaries for scalar decoding and use byte
        // slices for operations that can span just part of a scalar.
        let tail = input.as_bytes().get(at..)?;
        match self {
            Self::Literal(l) => tail.starts_with(l.as_bytes()).then_some(at + l.len()),
            Self::Byte => (!tail.is_empty()).then_some(at + 1),
            Self::Any(newline) => {
                let b = *tail.first()?;
                (*newline || b != b'\n').then(|| next_boundary(input, at))
            }
            Self::Newline(unicode) => {
                if tail.starts_with(b"\r\n") {
                    return Some(at + 2);
                }
                let (c, size) = scalar(input, at)?;
                (matches!(c, '\r' | '\n')
                    || *unicode
                        && matches!(c, '\x0b' | '\x0c' | '\u{85}' | '\u{2028}' | '\u{2029}'))
                .then_some(at + size)
            }
            Self::Set(ranges) => {
                let (c, size) = scalar(input, at)?;
                let i = ranges.partition_point(|&(_, hi)| hi < c);
                (ranges.get(i)?.0 <= c).then_some(at + size)
            }
            Self::Start => (at == 0).then_some(at),
            Self::End => tail.is_empty().then_some(at),
            Self::FinalLf => (tail.is_empty() || tail == b"\n").then_some(at),
            Self::LineEnd => (tail.is_empty() || tail.starts_with(b"\n")).then_some(at),
        }
    }
}

// PCRE advances an unanchored candidate or a dot to the next scalar
// boundary. An explicit byte atom and a class at a continuation byte
// consume exactly that byte. An empty end match exits at len+1.
pub(super) fn next_boundary(input: &str, at: usize) -> usize {
    let mut next = at + 1;
    while next < input.len() && !input.is_char_boundary(next) {
        next += 1;
    }
    next
}

fn scalar(input: &str, at: usize) -> Option<(char, usize)> {
    if let Some(tail) = input.get(at..) {
        let c = tail.chars().next()?;
        Some((c, c.len_utf8()))
    } else {
        Some((char::from(*input.as_bytes().get(at)?), 1))
    }
}

// A forward condition is legal only if the complete expression defines
// that capture. Check this before either matcher indexes its registers.
pub(super) fn check_conditions(source: &str, groups: usize) -> Result<(), &'static str> {
    let tree = Expr::parse_tree(source).map_err(|_| "Invalid conditional expression.")?;
    if tree.expr.has_descendant(|expr| {
        matches!(expr, Expr::BackrefExistsCondition {group, ..} if *group == 0 || *group >= groups)
    }) {
        return Err("Invalid conditional capture.");
    }
    Ok(())
}

// A call starts either at the root or at a capture body. A nested group
// entered normally inherits the innermost call. Keep those two cases
// separate so (?(R)...) can guard an otherwise non-consuming cycle.
struct Invocation<'a> {
    body: &'a Expr,
    minimum: usize,
    reachable: bool,
    edges: Vec<usize>,
}

impl<'a> Invocation<'a> {
    fn new(body: &'a Expr) -> Self {
        Self {
            body,
            minimum: 0,
            reachable: false,
            edges: Vec::new(),
        }
    }
}

struct Progress<'a> {
    groups: Vec<Invocation<'a>>,
    layout: Option<&'a Layout>,
    pending: Vec<usize>,
    early_return: bool,
    remaining: usize,
}

#[derive(Clone, Copy)]
enum Pass {
    Number,
    Study,
    Root,
    Call(usize),
}

impl<'a> Progress<'a> {
    // Number all physical captures in source order first, including those
    // inside DEFINE and unselected branches. Then visit only reachable
    // calls. Each target body gets one visit in its own recursion context.
    // Record an edge when no scalar was required before reaching a call.
    fn visit(&mut self, expr: &'a Expr, pass: Pass, empty: bool) -> Result<usize, &'static str> {
        self.remaining = self
            .remaining
            .checked_sub(1)
            .ok_or("Call graph too large.")?;
        Ok(match expr {
            Expr::Group(body) if matches!(pass, Pass::Number) => {
                let id = self.groups.len();
                self.groups.push(Invocation::new(body));
                let minimum = self.visit(body, pass, empty)?;
                self.groups[id].minimum = minimum;
                minimum
            }
            Expr::Group(body) => self.visit(body, pass, empty)?,
            Expr::SubroutineCall(id) => {
                if !matches!(pass, Pass::Number | Pass::Study) {
                    let target = self.groups.get_mut(*id).ok_or("Invalid subroutine call.")?;
                    if !target.reachable {
                        target.reachable = true;
                        self.pending.push(*id);
                    }
                    if let Pass::Call(parent) = pass {
                        if empty {
                            self.groups[parent].edges.push(*id);
                        }
                    }
                }
                // A callee may return at (*ACCEPT) before consuming its
                // required suffix. Do not count that suffix as progress.
                if self.early_return {
                    0
                } else {
                    self.groups.get(*id).map_or(0, |g| g.minimum)
                }
            }
            Expr::Concat(parts) => {
                let mut minimum = 0usize;
                for part in parts {
                    minimum =
                        minimum.saturating_add(self.visit(part, pass, empty && minimum == 0)?);
                }
                minimum
            }
            Expr::Alt(parts) => {
                let mut minimum = usize::MAX;
                for part in parts {
                    minimum = minimum.min(self.visit(part, pass, empty)?);
                }
                minimum
            }
            Expr::Conditional {
                condition,
                true_branch,
                false_branch,
            } => {
                if !matches!(pass, Pass::Number | Pass::Study) {
                    if let Some(targets) = recursion_test(condition) {
                        let active = match pass {
                            Pass::Call(id) => {
                                let logical = match self.layout {
                                    Some(layout) => {
                                        *layout.logical.get(id).ok_or("Invalid subroutine call.")?
                                    }
                                    None => id,
                                };
                                targets.is_empty() || targets.contains(&logical)
                            }
                            _ => false,
                        };
                        return self.visit(
                            if active { true_branch } else { false_branch },
                            pass,
                            empty,
                        );
                    }
                }
                // Capture tests and lookarounds depend on the subject.
                // Require progress along both paths for those conditions.
                self.visit(condition, pass, empty)?;
                let yes = self.visit(true_branch, pass, empty)?;
                let no = self.visit(false_branch, pass, empty)?;
                yes.min(no)
            }
            Expr::Literal { val, .. } => val.chars().count(),
            Expr::Any { .. } | Expr::Delegate { .. } | Expr::GeneralNewline { .. } => 1,
            Expr::Repeat { hi: 0, .. } | Expr::DefineGroup { .. }
                if !matches!(pass, Pass::Number) =>
            {
                0
            }
            Expr::Repeat { child, lo, .. } => self.visit(child, pass, empty)?.saturating_mul(*lo),
            Expr::AtomicGroup(body) => self.visit(body, pass, empty)?,
            _ => {
                for child in expr.children_iter() {
                    self.visit(child, pass, empty)?;
                }
                0
            }
        })
    }
}

pub(super) fn recursive_groups(
    source: &str,
    layout: Option<&Layout>,
    verbs: &[Verb],
    settings: &Settings,
) -> Result<Option<(usize, usize)>, &'static str> {
    let tree = Expr::parse_tree(source).map_err(|_| "Invalid recursive expression.")?;
    if !tree.contains_subroutines {
        return Ok(None);
    }
    let mut graph = Progress {
        groups: vec![Invocation::new(&tree.expr)],
        layout,
        pending: Vec::new(),
        early_return: verbs.contains(&Verb::Accept),
        // Bound visits to nested bodies independently of their call depth.
        remaining: 1 << 20,
    };
    graph.visit(&tree.expr, Pass::Number, true)?;
    graph.visit(&tree.expr, Pass::Root, true)?;
    let study = settings.custom && settings.start_opt && !graph.early_return;
    let mut targets = Vec::new();
    while let Some(id) = graph.pending.pop() {
        let minimum = graph.visit(graph.groups[id].body, Pass::Call(id), true)?;
        if study && minimum > graph.groups[id].minimum {
            targets.push((id, minimum));
        }
    }
    // A recursion guard can give a subroutine a different minimum
    // from its enclosing group. Use that stronger bound only after
    // all cycle edges have been recorded. The optional final pass
    // shares the same visit budget and never expands calls.
    let minimum = if study {
        for (id, minimum) in targets {
            graph.groups[id].minimum = minimum;
        }
        // PCRE's length study retains both conditional arms. Choosing
        // the outer call's branch here could suppress a limit error.
        graph.visit(&tree.expr, Pass::Study, true).unwrap_or(0)
    } else {
        0
    };
    // Removing all vertices with no incoming edge must empty the graph.
    let groups = graph.groups;
    let mut incoming = vec![0usize; groups.len()];
    for group in &groups {
        for &next in &group.edges {
            incoming[next] += 1;
        }
    }
    let mut pending: Vec<_> = (0..groups.len()).filter(|&id| incoming[id] == 0).collect();
    while let Some(id) = pending.pop() {
        for &next in &groups[id].edges {
            incoming[next] -= 1;
            if incoming[next] == 0 {
                pending.push(next);
            }
        }
    }
    if incoming.iter().any(|&n| n > 0) {
        return Err("Recursive subroutine call may not consume input.");
    }
    Ok(Some((groups.len(), minimum)))
}

// PCRE1 measures a lookbehind in characters. Direct alternatives may
// have different widths, but each must itself have a single fixed width.
fn width(expr: &Expr, fixed: &[Option<usize>]) -> Option<usize> {
    match expr {
        Expr::Literal { val, .. } => Some(val.chars().count()),
        Expr::Delegate { .. } | Expr::Any { .. } => Some(1),
        Expr::Assertion(_)
        | Expr::Empty
        | Expr::LookAround(..)
        | Expr::KeepOut
        | Expr::BacktrackingControlVerb(_) => Some(0),
        Expr::SubroutineCall(target) => *fixed.get(*target)?,
        Expr::Group(body) => width(body, fixed),
        Expr::AtomicGroup(body) => width(body, fixed),
        Expr::Concat(parts) => parts
            .iter()
            .try_fold(0usize, |n, part| n.checked_add(width(part, fixed)?)),
        Expr::Alt(parts) => {
            let first = width(parts.first()?, fixed)?;
            parts
                .iter()
                .skip(1)
                .all(|e| width(e, fixed) == Some(first))
                .then_some(first)
        }
        Expr::Repeat { lo, hi, child, .. } if lo == hi => width(child, fixed)?.checked_mul(*lo),
        Expr::Conditional {
            true_branch,
            false_branch,
            ..
        } => {
            let a = width(true_branch, fixed)?;
            (width(false_branch, fixed)? == a).then_some(a)
        }
        _ => None,
    }
}

// A lookbehind may call a fixed-width group, including one that appears
// later in the expression. Visit these dependencies on an explicit stack.
// Cycles cannot establish a fixed width and retain their initial None.
fn group_widths(root: &Expr, mut verbs: &[Verb]) -> Option<Vec<Option<usize>>> {
    struct Definition<'a> {
        body: &'a Expr,
        dependencies: Vec<usize>,
        raw_bytes: bool,
    }
    fn collect<'a>(
        expr: &'a Expr,
        mut id: usize,
        defs: &mut Vec<Definition<'a>>,
        verbs: &mut &[Verb],
    ) -> Option<bool> {
        match expr {
            Expr::Group(body) => {
                let next = defs.len();
                defs[id].dependencies.push(next);
                defs.push(Definition {
                    body,
                    dependencies: Vec::new(),
                    raw_bytes: false,
                });
                id = next;
            }
            Expr::SubroutineCall(target) => defs[id].dependencies.push(*target),
            Expr::BacktrackingControlVerb(_) => {
                let (verb, rest) = verbs.split_first()?;
                *verbs = rest;
                return Some(*verb == Verb::Byte);
            }
            _ => {}
        }
        let mut raw = false;
        for child in expr.children_iter() {
            raw |= collect(child, id, defs, verbs)?;
        }
        // UTF-8 byte atoms cannot be measured in characters. A nested
        // lookahead consumes nothing, even if its own body uses bytes.
        match expr {
            Expr::LookAround(_, LookAround::LookBehind | LookAround::LookBehindNeg) if raw => {
                return None
            }
            Expr::LookAround(..) | Expr::DefineGroup { .. } => return Some(false),
            Expr::Group(_) => defs[id].raw_bytes = raw,
            _ => {}
        }
        Some(raw)
    }
    let mut defs = vec![Definition {
        body: root,
        dependencies: Vec::new(),
        raw_bytes: false,
    }];
    collect(root, 0, &mut defs, &mut verbs)?;
    let mut widths = vec![None; defs.len()];
    let mut stack = vec![0];
    let mut seen = vec![false; defs.len()];
    seen[0] = true;
    while let Some(&id) = stack.last() {
        if let Some(target) = defs[id].dependencies.pop() {
            if target < defs.len() && !seen[target] {
                seen[target] = true;
                stack.push(target);
            }
        } else {
            if !defs[id].raw_bytes {
                widths[id] = width(defs[id].body, &widths);
            }
            stack.pop();
        }
    }
    Some(widths)
}

pub(super) fn validate_lookbehinds(source: &str, verbs: &[Verb]) -> Result<(), &'static str> {
    fn check(expr: &Expr, fixed: &[Option<usize>]) -> bool {
        if let Expr::LookAround(body, LookAround::LookBehind | LookAround::LookBehindNeg) = expr {
            let valid = match body.as_ref() {
                Expr::Alt(parts) => parts.iter().all(|p| width(p, fixed).is_some()),
                _ => width(body, fixed).is_some(),
            };
            if !valid {
                return false;
            }
        }
        expr.children_iter().all(|part| check(part, fixed))
    }
    if Expr::parse_tree(source).is_ok_and(|tree| {
        let fixed = if source.contains(r"\g<") || verbs.contains(&Verb::Byte) {
            let Some(fixed) = group_widths(&tree.expr, verbs) else {
                return true;
            };
            fixed
        } else {
            Vec::new()
        };
        !check(&tree.expr, &fixed)
    }) {
        return Err("lookbehind assertion is not fixed length");
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Verb {
    Byte,
    Possessive,
    Fail,
    Accept,
    Commit,
    Prune,
    Skip,
    SkipTo(usize),
    Mark(usize),
    Then,
}

impl Verb {
    pub(super) fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "F" | "FAIL" => Self::Fail,
            "ACCEPT" => Self::Accept,
            "COMMIT" => Self::Commit,
            "PRUNE" => Self::Prune,
            "SKIP" => Self::Skip,
            "THEN" => Self::Then,
            _ => return None,
        })
    }
}

// Compilation context for the nearest enclosing alternation, assertion
// and captures. None of these vectors are part of the stream state.
#[derive(Default)]
struct Flow<'a> {
    verbs: &'a [Verb],
    hidden: &'a [(usize, usize)],
    checked: Option<(usize, usize)>,
    possessive_group: bool,
    // Only a repeated ancestor can revisit an ordinary capture
    // after committing it and failing the rest of that branch.
    repeated: bool,
    auto_possess: bool,
    group_limits: bool,
    committed_condition: bool,
    copies: Vec<usize>,
    retries: Vec<RunRetry>,
    open: Vec<(usize, usize)>,
    targets: Vec<(usize, usize)>,
    fixed: Vec<Option<usize>>,
    arm: Option<usize>,
    assertion: Option<(usize, Vec<usize>)>,
    negative: Option<(usize, Option<usize>)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Branches {
    Ordinary,
    Behind,
    Bounded,
    Checked(usize, usize),
}

#[derive(Debug)]
enum Op {
    Enter,
    TailCall(bool),
    CheckedCopy(usize, usize),
    ContinueRepeat(usize),
    OptionalCopy {
        frame: bool,
        count: usize,
        lo: usize,
        hi: usize,
    },
    Test(Atom),
    Fail,
    Cut(Verb, Option<usize>, Option<usize>),
    Accept {
        groups: Box<[(usize, usize)]>,
        to: usize,
    },
    EnterLook {
        temp: usize,
        commit: bool,
        fail: Option<usize>,
        alternation: bool,
    },
    Rewind(usize),
    LeaveLook {
        temp: usize,
        commit: bool,
        negative: bool,
        first: usize,
    },
    RestoreCondition,
    Save(usize, usize),
    Close(usize, usize),
    BeginAtomic(usize),
    SaveDepth {
        slot: usize,
        enter: bool,
    },
    RestoreDepth(usize),
    Commit(usize, bool),
    Backref(usize, bool),
    IfUnset(usize, usize),
    IfNoneSet(Box<[usize]>, usize),
    IfNotCalled(Box<[usize]>, usize),
    Call {
        group: usize,
        begin: usize,
        end: usize,
        frames: usize,
    },
    Run {
        atom: Atom,
        lo: usize,
        hi: usize,
        floor: Option<usize>,
    },
    Shorten(usize),
    ShortenClass(usize),
    ShortenCopy {
        slot: usize,
        class: bool,
        guards: Box<[CopyGuard]>,
        fallback: bool,
    },
    LazyByte(usize, usize),
    SearchStart,
    Split(usize),
    Jump(usize),
    Reset(usize),
    PossessiveGroup {
        count: usize,
        lo: usize,
        after: usize,
    },
    Repeat {
        count: usize,
        lo: usize,
        hi: usize,
        greedy: bool,
        invocation: bool,
        scalar: bool,
        after: usize,
    },
}

#[derive(Debug)]
pub(super) struct Program {
    code: Vec<Op>,
    slots: usize,
    groups: usize,
    pub(super) recheck: bool,
    pub(super) skip_pair: bool,
    pub(super) caseless_ref: bool,
    pub(super) direct: bool,
    pub(super) prefilter: bool,
    history: bool,
    shared_offsets: bool,
    pub(super) minimum: usize,
    first: Option<Initial>,
    required: Option<StudyByte>,
    custom: bool,
    alternation: bool,
    then: bool,
    calls: usize,
    depth: usize,
    utf8: bool,
}

// Each studied PCRE byte carries its own case flag. Only byte classes
// contained entirely in ASCII are eligible for this representation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StudyByte {
    byte: u8,
    folded: bool,
}

impl StudyByte {
    fn new(byte: u8, casei: bool) -> Self {
        Self {
            byte,
            folded: casei && byte.is_ascii_alphabetic(),
        }
    }
    fn find(self, bytes: &[u8]) -> Option<usize> {
        if self.folded {
            bytes
                .iter()
                .position(|b| b.eq_ignore_ascii_case(&self.byte))
        } else {
            bytes.iter().position(|&b| b == self.byte)
        }
    }
}

// Like PCRE's first-byte optimization, skip positions where an initial
// literal cannot match. A control inside a leading lookbehind should not
// execute at those skipped positions.
#[derive(Clone, Copy, Debug)]
enum Initial {
    Single(StudyByte),
    Set(u128),
}
impl Initial {
    fn mask(self) -> u128 {
        match self {
            Self::Single(c) if c.folded => {
                (1 << c.byte.to_ascii_lowercase()) | (1 << c.byte.to_ascii_uppercase())
            }
            Self::Single(c) => 1 << c.byte,
            Self::Set(mask) => mask,
        }
    }

    fn find(self, text: &str) -> Option<usize> {
        match self {
            Self::Single(c) if !c.folded => text.find(char::from(c.byte)),
            Self::Single(c) => c.find(text.as_bytes()),
            Self::Set(mask) => text
                .bytes()
                .position(|b| b.is_ascii() && mask & (1 << b) != 0),
        }
    }
}

fn first_literal(expr: &Expr) -> Option<Initial> {
    match expr {
        Expr::Group(body) => first_literal(body),
        Expr::Concat(parts) => first_literal(
            parts
                .iter()
                .find(|e| !matches!(e, Expr::LookAround(..) | Expr::Assertion(_)))?,
        ),
        Expr::Alt(arms) => {
            let mut mask = 0;
            for arm in arms {
                mask |= first_literal(arm)?.mask();
            }
            (mask != 0).then_some(Initial::Set(mask))
        }
        Expr::Literal { val, casei: false } => val
            .chars()
            .next()
            .filter(char::is_ascii)
            .map(|c| Initial::Single(StudyByte::new(c as u8, false))),
        _ => None,
    }
}

// PCRE's study may discover a common leading or trailing byte on both
// sides of a conditional. Lookarounds, including their optional wrappers,
// are transparent here. A missing byte rules out a start before either
// custom limit is charged. Skip this analysis for control verbs and \C.
#[derive(Clone, Copy, Default)]
struct Boundary {
    first: Option<u8>,
    last: Option<u8>,
    repeated: Option<u8>,
}

// None means that the whole expression is zero-width. Unknown consuming
// expressions return a Boundary with neither literal set. Traverse each
// subtree once, even for nested nullable alternatives.
fn boundaries(expr: &Expr) -> Option<Boundary> {
    fn common(a: Option<Boundary>, b: Option<Boundary>) -> Option<Boundary> {
        match (a, b) {
            (None, None) => None,
            (Some(a), Some(b)) => Some(Boundary {
                first: a.first.filter(|c| Some(*c) == b.first),
                last: a.last.filter(|c| Some(*c) == b.last),
                repeated: a.repeated.filter(|c| Some(*c) == b.repeated),
            }),
            _ => Some(Boundary::default()),
        }
    }
    match expr {
        Expr::Empty
        | Expr::Assertion(_)
        | Expr::LookAround(..)
        | Expr::Repeat { hi: 0, .. }
        | Expr::BacktrackingControlVerb(_)
        | Expr::DefineGroup { .. } => None,
        Expr::Literal { val, casei: false } => Some(Boundary {
            first: val.as_bytes().first().copied().filter(u8::is_ascii),
            last: val.as_bytes().last().copied().filter(u8::is_ascii),
            repeated: None,
        }),
        Expr::Group(inner) => boundaries(inner),
        Expr::AtomicGroup(inner) => boundaries(inner),
        // Required copies retain both literal constraints even
        // when there are additional optional copies. A repeat that
        // can be skipped provides neither constraint.
        Expr::Repeat { child, lo, .. } => boundaries(child).map(|b| {
            if *lo == 0 {
                Boundary::default()
            } else {
                Boundary {
                    repeated: if *lo >= 2 {
                        b.last.or(b.first)
                    } else {
                        b.repeated
                    },
                    ..b
                }
            }
        }),
        Expr::Concat(parts) => {
            let mut seq = parts.iter().filter_map(|e| boundaries(e).map(|b| (e, b)));
            let (_, first) = seq.next()?;
            let Some((end, last)) = seq.next_back() else {
                return Some(first);
            };
            // A final subroutine call leaves an earlier required byte
            // intact. Never use the leading literal itself a second time.
            let last = if matches!(end, Expr::SubroutineCall(_)) && first.first.is_some() {
                seq.next_back()
                    .map_or(first.last, |(_, b)| b.last)
                    .filter(|b| Some(*b) != first.first)
            } else {
                last.last
            };
            Some(Boundary {
                first: first.first,
                last,
                repeated: first.repeated,
            })
        }
        Expr::Alt(parts) => parts.iter().map(boundaries).reduce(common)?,
        Expr::Conditional {
            true_branch,
            false_branch,
            ..
        } => common(boundaries(true_branch), boundaries(false_branch)),
        _ => Some(Boundary::default()),
    }
}

// PCRE1's pcre_study.c includes positive assertion branches in its
// start bitmap. Study the first consumed byte of these branches here. A caseless
// scalar is useful only when its entire fold class fits the ASCII map.
fn asserted_mask(expr: &Expr) -> Option<u128> {
    match expr {
        Expr::Group(body) => asserted_mask(body),
        Expr::Concat(parts) => asserted_mask(parts.iter().find(|e| {
            !matches!(
                e,
                Expr::Empty | Expr::Repeat { hi: 0, .. } | Expr::Assertion(_)
            )
        })?),
        Expr::Alt(arms) => arms
            .iter()
            .try_fold(0, |mask, arm| Some(mask | asserted_mask(arm)?)),
        Expr::Literal { val, casei: true } => {
            let c = val.chars().next()?;
            let Atom::Set(ranges) = Atom::class(&regex_syntax::escape(&c.to_string()), true)?
            else {
                return None;
            };
            let mut mask = 0;
            for &(lo, hi) in ranges.iter() {
                if !hi.is_ascii() {
                    return None;
                }
                for b in lo as u8..=hi as u8 {
                    mask |= 1u128 << b;
                }
            }
            Some(mask)
        }
        _ => Some(first_literal(expr)?.mask()),
    }
}

// With no single first byte PCRE can use a bitmap from the consuming
// alternatives. Include optional lookahead branches in this bitmap,
// since a failed trial still charges work at these candidate starts.
fn optional_starts(expr: &Expr) -> Option<Initial> {
    let parts = match expr {
        Expr::LookAround(body, LookAround::LookAhead) => {
            return Some(Initial::Set(asserted_mask(body)?))
        }
        Expr::Group(body) => return optional_starts(body),
        Expr::AtomicGroup(body) => return optional_starts(body),
        Expr::Alt(arms) => {
            let mut mask = 0;
            for arm in arms {
                mask |= first_literal(arm).or_else(|| optional_starts(arm))?.mask();
            }
            return (mask != 0).then_some(Initial::Set(mask));
        }
        Expr::Concat(parts) => parts,
        _ => return None,
    };
    let mut mask = 0;
    for part in parts {
        let look = match part {
            Expr::Repeat {
                lo: 0,
                hi: 1,
                child,
                ..
            } => match child.as_ref() {
                Expr::Concat(p) => match p.as_slice() {
                    [assertion, Expr::Repeat { hi: 0, .. }] => Some(assertion),
                    _ => None,
                },
                _ => None,
            },
            Expr::AtomicGroup(child) => match child.as_ref() {
                Expr::Alt(p) => match p.as_slice() {
                    [Expr::BacktrackingControlVerb(_), assertion, Expr::Empty] => Some(assertion),
                    _ => None,
                },
                _ => None,
            },
            _ => None,
        };
        if let Some(Expr::LookAround(body, LookAround::LookAhead | LookAround::LookAheadNeg)) = look
        {
            mask |= first_literal(body)?.mask();
            continue;
        }
        if mask == 0 {
            return optional_starts(part);
        }
        let next = match part {
            Expr::AtomicGroup(body) => asserted_mask(body).map(Initial::Set),
            _ => first_literal(part),
        }?;
        return Some(Initial::Set(mask | next.mask()));
    }
    None
}

// The syntax adapter represents (?(R)...) as the literal R. Named
// conditions become one or more numbered alternatives after linking.
fn recursion_test(condition: &Expr) -> Option<Box<[usize]>> {
    fn number(arm: &Expr) -> Option<usize> {
        let Expr::Concat(parts) = arm else {
            return None;
        };
        let (mark, digits) = parts.split_first()?;
        if !matches!(mark, Expr::Literal { val, .. } if val == "R") {
            return None;
        }
        digits.iter().try_fold(0usize, |n, part| {
            let Expr::Literal { val, .. } = part else {
                return None;
            };
            n.checked_mul(10)?.checked_add(val.parse::<usize>().ok()?)
        })
    }
    match condition {
        Expr::Literal { val, .. } if val == "R" => Some(Box::default()),
        Expr::Alt(arms) => arms.iter().map(number).collect(),
        _ => Some(Box::new([number(condition)?])),
    }
}

// PCRE1 charges attempts in capture groups before the first successful
// match as well as attempts that fail altogether. The regular verifier
// only exposes its final captures. Replay capture sequences under custom
// limits when we can recover the start-byte and required-byte checks.
// Only a positive lookahead can provide bytes to search for. A
// lookbehind tests the prefix independently of the current byte.
struct CaptureStudy {
    // Some start paths cross a skipped capture or a nullable loop.
    // The start-byte search can follow them. A scalar retry cannot.
    opaque: bool,
    // A required positive assertion can rule out the end of the input
    // even when the whole expression consumes zero bytes.
    guarded: bool,
    starts: Option<u128>,
    first: Option<StudyByte>,
    required: Option<StudyByte>,
    nullable: bool,
}

// PCRE1 compiles bounded groups as separate copies, while the replay
// program shares the body. A run at the end of each copy can have a
// different successor, so its auto-possessification depends on the count.
#[derive(Debug)]
struct CopyGuard {
    // Distance from the innermost group during planning. Replaced by
    // the counter slot when lowering the run.
    count: usize,
    before: usize,
    retry: bool,
}

enum RunRetry {
    Normal,
    Possessive,
    Copies(Vec<CopyGuard>, bool),
}

#[derive(Clone, Copy, Default)]
struct Follow<'a> {
    bytes: u128,
    // A path can reach a group close or the end of the pattern before
    // consuming a byte. PCRE1 keeps a lazy run lazy on such paths.
    closes: bool,
    parent: Option<&'a RepeatedGroup<'a>>,
}

struct RepeatedGroup<'a> {
    possessive: bool,
    starts: u128,
    nullable: bool,
    lo: usize,
    hi: usize,
    suffix: Follow<'a>,
}

impl Follow<'_> {
    fn retry(self, mask: u128, greedy: bool) -> RunRetry {
        if !greedy && self.closes {
            return RunRetry::Normal;
        }
        let mut guards = vec![];
        let mut next = self;
        let mut depth = 0;
        let fallback = loop {
            if mask & next.bytes != 0 {
                break true;
            }
            let Some(group) = next.parent else {
                break false;
            };
            if group.possessive {
                // A run can retry before the final possessive copy.
                // Earlier disjoint mandatory copies still cut it off.
                if mask & group.starts == 0 && !group.nullable && group.lo > 2 {
                    guards.push(CopyGuard {
                        count: depth,
                        before: group.lo - 1,
                        retry: false,
                    });
                }
                guards.push(CopyGuard {
                    count: depth,
                    before: group.lo,
                    retry: true,
                });
                break false;
            }
            // An overlapping next copy can consume a byte the run
            // gives up. A mandatory, disjoint copy stops the search
            // unless it can match the empty string.
            if mask & group.starts != 0 {
                if group.hi == usize::MAX {
                    break true;
                }
                guards.push(CopyGuard {
                    count: depth,
                    before: group.hi,
                    retry: true,
                });
            } else if group.lo > 1 && !group.nullable {
                guards.push(CopyGuard {
                    count: depth,
                    before: group.lo,
                    retry: false,
                });
            }
            // The loop edge of an unbounded repeat is opaque to PCRE1.
            if group.hi == usize::MAX {
                break true;
            }
            next = group.suffix;
            depth += 1;
        };
        while guards.last().is_some_and(|g| g.retry == fallback) {
            guards.pop();
        }
        if !guards.is_empty() && greedy {
            RunRetry::Copies(guards, fallback)
        } else if fallback || !guards.is_empty() {
            RunRetry::Normal
        } else {
            RunRetry::Possessive
        }
    }
}

fn plain_scalar(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Literal { .. } | Expr::Any { .. } | Expr::Delegate { .. }
    )
}

// Quantified assertions use direct replay. PCRE1 commits the final
// scalar run when the assertion is followed by one simple capture.
fn trailing_capture_run(expr: &Expr) -> bool {
    let Expr::Concat(parts) = expr else {
        return false;
    };
    let [_, Expr::Group(tail)] = parts.as_slice() else {
        return false;
    };
    matches!(tail.as_ref(), Expr::Repeat { child, .. } if plain_scalar(child))
}

// A capture condition can select either continuation. The start
// study stays conservative, but the last successful copy of a
// possessive group can commit if the test and both branches need no
// further retries. The translator appends .{0} to its last arm.
fn committed_condition(expr: &Expr) -> bool {
    fn scalar(e: &Expr) -> bool {
        matches!(
            e,
            Expr::Literal { casei: false, .. }
                | Expr::Any { .. }
                | Expr::Delegate { casei: false, .. }
        )
    }
    fn sequence(e: &Expr) -> bool {
        scalar(e) || matches!(e, Expr::Concat(parts) if parts.iter().all(scalar))
    }
    let Expr::Concat(parts) = expr else {
        return false;
    };
    let [Expr::AtomicGroup(body), Expr::Conditional {
        condition,
        true_branch,
        false_branch,
    }] = parts.as_slice()
    else {
        return false;
    };
    let Expr::Repeat {
        child,
        hi: usize::MAX,
        lo: 0 | 1,
        ..
    } = body.as_ref()
    else {
        return false;
    };
    let Expr::Group(inner) = child.as_ref() else {
        return false;
    };
    let Expr::Concat(last) = false_branch.as_ref() else {
        return false;
    };
    let [arm @ .., Expr::Repeat {
        child: marker,
        lo: 0,
        hi: 0,
        ..
    }] = last.as_slice()
    else {
        return false;
    };
    matches!(marker.as_ref(), Expr::Any { .. })
        && matches!(
            condition.as_ref(),
            Expr::BackrefExistsCondition {
                group: 1,
                relative_recursion_level: None
            }
        )
        && !arm.is_empty()
        && arm.iter().all(scalar)
        && sequence(true_branch)
        && (sequence(inner)
            || matches!(inner.as_ref(), Expr::Alt(parts) if parts.iter().all(sequence)))
}

impl CaptureStudy {
    fn sequence(parts: &[Expr]) -> Option<Self> {
        let mut iter = parts.iter();
        let head = iter.next()?;
        let mut study = Self::build(head)?;
        let mut leading = matches!(head, Expr::LookAround(..));
        let mut asserted = study.guarded;
        for part in iter {
            let next = Self::build(part)?;
            study.guarded |= next.guarded;
            if leading && !matches!(part, Expr::LookAround(..)) {
                leading = false;
                if next.first.is_some() {
                    // An enclosing alternative can discard our
                    // common first byte but still use the bitmap.
                    if !asserted {
                        study.add_starts(&next);
                    }
                    study.first = next.first;
                    // An explicit first byte takes precedence over
                    // the assertion. A second mandatory group copy
                    // only supplies a required byte if none was set.
                    let repeated = matches!(
                        part,
                        Expr::Repeat { child, lo, .. } if *lo > 1 && matches!(**child, Expr::Group(_))
                    );
                    study.required = if repeated {
                        study.required.or(next.required)
                    } else {
                        next.required.or(study.required)
                    };
                    study.nullable = next.nullable;
                    continue;
                }
            }
            // Stop collecting starts at the first nonempty
            // assertion, even though it consumes no input.
            if study.nullable && !asserted {
                study.add_starts(&next);
                asserted = next.guarded;
            }
            study.required = next.required.or(next.first).or(study.required);
            study.nullable &= next.nullable;
        }
        Some(study)
    }

    fn add_starts(&mut self, other: &Self) {
        self.opaque |= other.opaque;
        self.starts = self.starts.zip(other.starts).map(|(a, b)| a | b);
    }

    // Collect retry decisions in reverse emission order. Walking backwards
    // lets a nullable suffix inherit the possible starts of its continuation.
    fn retries<'a>(
        expr: &Expr,
        suffix: Follow<'a>,
        plan: &mut Vec<RunRetry>,
    ) -> Option<Follow<'a>> {
        match expr {
            Expr::Concat(parts) => parts
                .iter()
                .rev()
                .try_fold(suffix, |set, part| Self::retries(part, set, plan)),
            Expr::AtomicGroup(body) => {
                let Expr::Repeat { child, lo, hi, .. } = body.as_ref() else {
                    return Self::retries(
                        body,
                        Follow {
                            closes: true,
                            ..Follow::default()
                        },
                        plan,
                    );
                };
                if !matches!(**child, Expr::Group(_)) {
                    return Self::retries(body, suffix, plan);
                }
                let item = Self::build(child)?;
                let starts = if item.opaque {
                    u128::MAX
                } else {
                    item.starts.unwrap_or(u128::MAX)
                };
                // PCRE1 wraps bounded copies in an atomic group. An
                // unbounded possessive loop instead commits each iteration
                // of the last copy. Neither can retry against the suffix.
                let end = Follow {
                    closes: true,
                    ..Follow::default()
                };
                let unbounded = *hi == usize::MAX;
                let group = RepeatedGroup {
                    possessive: unbounded,
                    starts,
                    nullable: item.nullable,
                    lo: *lo,
                    hi: if unbounded { (*lo).max(1) } else { *hi },
                    suffix: end,
                };
                let tail = Follow {
                    parent: (group.hi > 1).then_some(&group),
                    ..end
                };
                Self::retries(child, tail, plan)?;
                if unbounded && (*lo < 2 || item.nullable) {
                    return Some(Follow {
                        bytes: u128::MAX,
                        ..end
                    });
                }
                Some(Follow {
                    bytes: if item.nullable {
                        starts | suffix.bytes
                    } else {
                        starts
                    },
                    closes: *lo == 0 || item.nullable && suffix.closes,
                    parent: if item.nullable { suffix.parent } else { None },
                })
            }
            Expr::Empty => Some(suffix),
            Expr::LookAround(body, _) => {
                // Evaluate the assertion independently. Its continuation
                // cannot justify a possessive repeat on either side.
                Self::retries(
                    body,
                    Follow {
                        closes: true,
                        ..Follow::default()
                    },
                    plan,
                )?;
                Some(Follow {
                    bytes: u128::MAX,
                    closes: true,
                    parent: None,
                })
            }
            Expr::Group(body) => Self::retries(
                body,
                Follow {
                    closes: true,
                    ..suffix
                },
                plan,
            ),
            Expr::Alt(parts) => {
                let mut starts = Follow::default();
                for arm in parts.iter().rev() {
                    let f = Self::retries(arm, suffix, plan)?;
                    starts.bytes |= f.bytes;
                    starts.parent = starts.parent.or(f.parent);
                    starts.closes |= f.closes;
                }
                Some(starts)
            }
            Expr::Repeat {
                child,
                lo,
                hi,
                greedy,
            } => {
                let item = Self::build(child)?;
                let mut mask = if item.opaque {
                    u128::MAX
                } else {
                    item.starts.unwrap_or(u128::MAX)
                };
                let mut closes = false;
                if matches!(**child, Expr::Group(_)) {
                    let group = RepeatedGroup {
                        possessive: false,
                        starts: mask,
                        nullable: item.nullable,
                        lo: *lo,
                        hi: *hi,
                        suffix,
                    };
                    let tail = if *hi > 1 {
                        Follow {
                            bytes: 0,
                            parent: Some(&group),
                            closes: true,
                        }
                    } else {
                        suffix
                    };
                    closes = Self::retries(child, tail, plan)?.closes;
                    if *hi == usize::MAX && item.nullable {
                        mask = u128::MAX;
                    }
                } else if matches!(**child, Expr::AtomicGroup(_)) {
                    Self::retries(
                        child,
                        Follow {
                            closes: true,
                            ..Follow::default()
                        },
                        plan,
                    )?;
                } else {
                    plan.push(if lo == hi {
                        RunRetry::Normal
                    } else {
                        suffix.retry(mask, *greedy)
                    });
                }
                if *hi == 0 {
                    // PCRE1 omits a zero-count scalar but retains a skipped
                    // capture definition. Its skip blocks auto-possessification
                    // of a preceding run even though it consumes no byte.
                    return Some(if matches!(**child, Expr::Group(_)) {
                        Follow {
                            bytes: u128::MAX,
                            closes: true,
                            parent: None,
                        }
                    } else {
                        suffix
                    });
                }
                let empty = *lo == 0 || item.nullable;
                Some(Follow {
                    bytes: mask | if empty { suffix.bytes } else { 0 },
                    parent: if empty { suffix.parent } else { None },
                    closes: closes || (*lo == 0 && suffix.closes),
                })
            }
            _ => Some(Follow {
                bytes: Self::build(expr)?.starts.unwrap_or(u128::MAX),
                ..Follow::default()
            }),
        }
    }

    // Only use an asserted first byte after studying the entire
    // expression. A lookahead inside a group must not supply a required
    // byte to its parent or override a consuming first byte.
    fn asserted_first(expr: &Expr) -> Option<StudyByte> {
        match expr {
            Expr::Group(body) => Self::asserted_first(body),
            Expr::Concat(parts) => Self::asserted_first(
                parts
                    .iter()
                    .find(|part| !matches!(part, Expr::LookAround(_, LookAround::LookAheadNeg)))?,
            ),
            Expr::Alt(parts) => {
                let mut iter = parts.iter();
                let byte = Self::asserted_first(iter.next()?)?;
                iter.all(|part| Self::asserted_first(part) == Some(byte))
                    .then_some(byte)
            }
            Expr::Repeat { child, lo, .. } if *lo > 0 => Self::asserted_first(child),
            Expr::LookAround(body, LookAround::LookAhead) => {
                let head = match body.as_ref() {
                    Expr::Concat(parts) => parts.first()?,
                    expr => expr,
                };
                let atom = match head {
                    Expr::Repeat { child, lo, .. } if *lo > 0 => child,
                    expr => expr,
                };
                match atom {
                    Expr::Literal { val, casei } if val.is_ascii() => {
                        Some(StudyByte::new(*val.as_bytes().first()?, *casei))
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn assertion(body: &Expr, direction: &LookAround) -> Option<Self> {
        let positive = matches!(direction, LookAround::LookAhead);
        let item = Self::build(body)?;
        let study = Self {
            starts: if positive { item.starts } else { Some(0) },
            first: None,
            required: if positive && item.first.is_some() {
                item.required
            } else {
                None
            },
            nullable: true,
            opaque: true,
            // A nested positive assertion can itself require a byte
            // even when the enclosing assertion consumes no input.
            guarded: positive && (!item.nullable || item.guarded),
        };
        Some(study)
    }

    fn build(expr: &Expr) -> Option<Self> {
        match expr {
            Expr::Literal { val, casei } if val.is_ascii() => {
                // Verify the full folded class, including any Unicode
                // partners outside the start bitmap, before narrowing.
                let starts = asserted_mask(expr)?;
                let first = StudyByte::new(*val.as_bytes().first()?, *casei);
                Some(Self {
                    opaque: false,
                    guarded: false,
                    starts: Some(starts),
                    first: Some(first),
                    required: val.as_bytes()[1..]
                        .last()
                        .map(|&b| StudyByte::new(b, *casei)),
                    nullable: false,
                })
            }
            Expr::Any { .. } => Some(Self {
                opaque: false,
                guarded: false,
                starts: None,
                first: None,
                required: None,
                nullable: false,
            }),
            Expr::Delegate { .. } => {
                let Atom::Set(ranges) = Atom::new(expr)? else {
                    return None;
                };
                let mut mask = 0;
                for &(lo, hi) in ranges.iter() {
                    if !hi.is_ascii() {
                        return None;
                    }
                    for c in lo as u8..=hi as u8 {
                        mask |= 1u128 << c;
                    }
                }
                Some(Self {
                    opaque: false,
                    guarded: false,
                    starts: Some(mask),
                    first: None,
                    required: None,
                    nullable: false,
                })
            }
            Expr::Empty => Some(Self {
                opaque: false,
                guarded: false,
                starts: Some(0),
                first: None,
                required: None,
                nullable: true,
            }),
            Expr::LookAround(body, direction) => Self::assertion(body, direction),
            Expr::AtomicGroup(body) => match body.as_ref() {
                // Skip the syntax translator's zero-count frame marker
                // for start analysis. Keep it in the retry and cost plans.
                Expr::Concat(parts) => {
                    let [Expr::Repeat { lo: 0, hi: 0, .. }, rest @ ..] = parts.as_slice() else {
                        return None;
                    };
                    if !rest.iter().all(plain_scalar) {
                        return None;
                    }
                    Self::sequence(rest)
                }
                Expr::Repeat { .. } => Self::build(body),
                _ => None,
            },
            Expr::Group(body) => Self::build(body),
            Expr::Alt(parts) => {
                let mut iter = parts.iter();
                let mut study = Self::build(iter.next()?)?;
                for part in iter {
                    let next = Self::build(part)?;
                    study.add_starts(&next);
                    // An alternative contributes a zero-width path to
                    // the following token only if some arm can be empty
                    // without first requiring its own input byte.
                    study.guarded =
                        (!study.nullable || study.guarded) && (!next.nullable || next.guarded);
                    study.nullable |= next.nullable;
                    study.guarded &= study.nullable;
                    if study.first != next.first {
                        // When alternatives lose a common first byte,
                        // either arm may still require that byte, as in
                        // (ab|b) or (a|ba).
                        study.required = study.required.or(study.first);
                        if study.required != next.required.or(next.first) {
                            study.required = None;
                        }
                        study.first = None;
                    } else if study.required != next.required {
                        study.required = None;
                    }
                }
                Some(study)
            }
            Expr::Concat(parts) => Self::sequence(parts),
            // A lazy atomic loop can enter the continuation before its
            // next copy. Its retries need the full replay cost model.
            Expr::Repeat {
                child,
                hi: usize::MAX,
                greedy: false,
                ..
            } if matches!(**child, Expr::AtomicGroup(_)) => None,
            Expr::Repeat { child, lo, hi, .. }
                if matches!(
                    **child,
                    Expr::Group(_)
                        | Expr::AtomicGroup(_)
                        | Expr::Literal { .. }
                        | Expr::Any { .. }
                        | Expr::Delegate { .. }
                ) =>
            {
                let mut study = Self::build(child)?;
                if matches!(**child, Expr::Group(_))
                    && (*hi == 0 || *hi == usize::MAX && study.nullable)
                {
                    study.opaque = true;
                }
                if *lo == 0 {
                    if *hi == 0 {
                        study.starts = Some(0);
                    }
                    study.first = None;
                    study.required = None;
                    study.guarded = false;
                    study.nullable = true;
                } else if *lo >= 2 {
                    study.required = study.required.or(study.first);
                }
                Some(study)
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Compile {
    Optional,
    Direct,
    GroupLimits,
}

// The verifier can factor equal unbounded runs separated by an
// optional expression. For a+b?a+ that can make the second a+
// optional, changing the language. Even if one edge is optional,
// the split between two captured runs is observable. Keep both
// repeats as independent instructions in the replay program.
fn shared_repeat_edges(expr: &Expr) -> bool {
    fn run(expr: &Expr) -> Option<&Expr> {
        match expr {
            Expr::Repeat {
                child,
                lo: 0 | 1,
                hi: usize::MAX,
                greedy: true,
            } => Some(child),
            _ => None,
        }
    }
    fn same(left: &Expr, right: &Expr) -> bool {
        matches!((run(left), run(right)), (Some(a), Some(b)) if a == b)
    }
    if let Expr::Concat(parts) = expr {
        for window in parts.windows(3) {
            if matches!(window[1], Expr::Repeat { lo: 0, hi: 1.., .. })
                && same(&window[0], &window[2])
            {
                return true;
            }
        }
    }
    // The factored shape can itself be present in the source. Moving
    // the outer repetition into its optional tail changes how many
    // separators can be consumed, e.g. (?:a+(?:ba+)?)+ on ababa.
    if let Some(Expr::Concat(parts)) = run(expr) {
        if let [left, Expr::Repeat {
            child,
            lo: 0,
            hi: 1,
            greedy: true,
        }] = parts.as_slice()
        {
            if let Expr::Concat(tail) = child.as_ref() {
                if matches!(tail.as_slice(), [_, right] if same(left, right)) {
                    return true;
                }
            }
        }
    }
    expr.children_iter().any(shared_repeat_edges)
}

pub(super) fn requires_direct_captures(source: &str) -> bool {
    source.contains("(?((?!") || source.contains("(?((?<!") || source.contains("(?(DEFINE)")
}

impl Program {
    pub(super) fn compile(
        source: &str,
        flags: Flag,
        groups: usize,
        layout: Option<&Layout>,
        settings: &Settings,
        verbs: &[Verb],
        mode: Compile,
    ) -> Option<Self> {
        let utf8 = flags.contains(Flag::UTF8);
        // A verifier sees only the captures after an atomic commit.
        // Under custom limits count the failed alternatives as well.
        let direct = mode == Compile::Direct
            || (settings.custom && (settings.quantified_assertions || settings.atomic_groups));
        let skip = !direct
            && mode != Compile::GroupLimits
            && layout.is_none()
            && !source.contains(r"\g<")
            && !source.contains("(?(")
            && !source.contains(r"\K")
            && !(groups > 1 && (source.contains('\\') || source.contains("(?P=")))
            && !source
                .as_bytes()
                .windows(2)
                .any(|pair| matches!(pair, [b')', b'*' | b'+' | b'{']));
        // Avoid an AST parse for ordinary literals and short expressions.
        if skip
            && source
                .bytes()
                .filter(|b| matches!(b, b'+' | b'*' | b'{' | b'?'))
                .nth(2)
                .is_none()
        {
            return None;
        }
        let mut syntax = String::from("(?");
        for (flag, ch) in [
            (Flag::MULTILINE, 'm'),
            (Flag::DOTALL, 's'),
            (Flag::CASELESS, 'i'),
        ] {
            if flags.contains(flag) {
                syntax.push(ch);
            }
        }
        syntax.push(':');
        let hidden = if mode == Compile::GroupLimits {
            settings.noncapturing.as_slice()
        } else {
            &[]
        };
        // The regex parser flattens noncapturing groups. For the regular
        // subset accepted by CaptureStudy, give them explicit nodes so
        // replay can charge each branch entry. Only rewrite openers marked
        // by the translator, never escapes or text inside classes. Decline
        // if a subsequent syntax transformation changed an offset.
        let mut start = 0;
        for &(at, _) in hidden {
            syntax.push_str(source.get(start..at)?);
            if !source.get(at..)?.starts_with("(?:") {
                return None;
            }
            syntax.push('(');
            start = at + 3;
        }
        syntax.push_str(source.get(start..)?);
        syntax.push(')');
        let tree = Expr::parse_tree(&syntax).ok()?;
        let mut prefilter = false;
        let capture_study = if mode == Compile::GroupLimits {
            // A regular filter can reject empty arms, lookbehinds and
            // alternative-specific assertions before entering PCRE. Keep
            // the existing PCRE-only limit accounting for simple leading
            // lookaheads. Native cannot prefilter a branch reset.
            fn needs_filter(expr: &Expr, in_arm: bool) -> bool {
                match expr {
                    Expr::Empty
                    | Expr::LookAround(_, LookAround::LookBehind | LookAround::LookBehindNeg) => {
                        true
                    }
                    Expr::LookAround(..) if in_arm => true,
                    _ => {
                        let branch = in_arm || matches!(expr, Expr::Alt(_));
                        expr.children_iter()
                            .any(|child| needs_filter(child, branch))
                    }
                }
            }
            prefilter = layout.is_none()
                && (settings.top_alternation
                    || settings.nested_frames != 0
                    || needs_filter(&tree.expr, false));
            if !settings.custom {
                // A standalone unbounded branch-reset loop can accept as
                // soon as the next iteration fails. With a continuation,
                // an ambiguous loop might have to retry the entire prefix.
                // Keep the verifier's fast rejection for those searches.
                let root = match &tree.expr {
                    Expr::AtomicGroup(body) => body.as_ref(),
                    expr => expr,
                };
                if !matches!(root, Expr::Repeat { child, lo: 0 | 1, hi: usize::MAX, .. }
                    if matches!(**child, Expr::Group(_)))
                {
                    return None;
                }
            }
            Some(CaptureStudy::build(&tree.expr)?)
        } else {
            None
        };
        // The verifier normally charges the depth of repeated captures.
        // A direct run must retain those charges even at default limits.
        let separate_repeats = shared_repeat_edges(&tree.expr);
        let direct = direct || capture_study.is_some() || separate_repeats;
        if skip && !direct {
            return None;
        }
        let mut out = Self {
            code: Vec::new(),
            slots: 2 * groups,
            groups: 1,
            recheck: false,
            skip_pair: false,
            caseless_ref: false,
            minimum: 0,
            first: if settings.start_opt {
                first_literal(&tree.expr)
            } else {
                None
            },
            required: None,
            utf8,
            direct,
            prefilter,
            history: false,
            shared_offsets: false,
            custom: settings.custom || separate_repeats || capture_study.is_some(),
            alternation: matches!(tree.expr, Expr::Alt(_)) && settings.top_alternation,
            then: verbs.contains(&Verb::Then),
            calls: settings.calls,
            depth: settings.depth,
        };
        let mut flow = Flow {
            verbs,
            hidden,
            auto_possess: settings.auto_possess,
            group_limits: capture_study.is_some(),
            committed_condition: settings.custom
                && groups == 2
                && layout.is_none()
                && committed_condition(&tree.expr),
            targets: vec![(0, 0)],
            fixed: if (source.contains(r"\g<") || verbs.contains(&Verb::Byte))
                && (source.contains("(?<=") || source.contains("(?<!"))
            {
                group_widths(&tree.expr, verbs)?
            } else {
                Vec::new()
            },
            ..Flow::default()
        };
        if capture_study.is_some() && flow.auto_possess {
            CaptureStudy::retries(
                &tree.expr,
                Follow {
                    closes: true,
                    ..Follow::default()
                },
                &mut flow.retries,
            )?;
        }
        out.minimum = out.lower(&tree.expr, layout, &mut vec![0; groups], &mut flow)?;
        if settings.custom
            && settings.auto_possess
            && settings.quantified_assertions
            && !settings.atomic_groups
            && groups == 2
            && trailing_capture_run(&tree.expr)
        {
            out.atomic_suffix(0);
        }
        if !flow.retries.is_empty() {
            return None;
        }
        if !settings.start_opt {
            out.minimum = 0;
        }
        if verbs.contains(&Verb::Accept) {
            out.minimum = 0;
            // ACCEPT can end a branch before its mandatory suffix.
            // PCRE disables its studied start-byte set in this case.
            if matches!(out.first, Some(Initial::Set(_)))
                || (settings.custom
                    && out
                        .code
                        .iter()
                        .any(|op| matches!(op, Op::Accept { to: usize::MAX, .. })))
            {
                out.first = None;
            }
        }
        // Link calls only after numbering every group. Forward and whole-
        // pattern recursion share the same bytecode with ordinary calls.
        flow.targets[0].1 = out.code.len();
        for op in &mut out.code {
            if let Op::Call {
                group, begin, end, ..
            } = op
            {
                (*begin, *end) = *flow.targets.get(*group)?;
                if let Some(layout) = layout {
                    *group = *layout.logical.get(*group)?;
                }
                out.direct = true;
            }
        }
        if (!out.direct && !out.recheck && !out.caseless_ref)
            || out.groups != groups
            || !flow.hidden.is_empty()
            || !flow.verbs.is_empty()
        {
            return None;
        }
        if let Some(study) = capture_study.filter(|_| settings.start_opt) {
            // A nullable expression can still try the final empty offset.
            // A bitmap preserves that attempt unless a required byte
            // already rules it out.
            let first = if !study.nullable || study.required.is_some() {
                study
                    .first
                    .or_else(|| CaptureStudy::asserted_first(&tree.expr))
            } else {
                None
            };
            out.first = match first {
                _ if study.nullable && !study.guarded => None,
                Some(c) => Some(Initial::Single(c)),
                None => study.starts.map(Initial::Set),
            };
            out.required = study.required;
        } else if out.direct
            && settings.custom
            && settings.start_opt
            && verbs
                .iter()
                .all(|v| matches!(v, Verb::Fail | Verb::Possessive))
        {
            if let Some(bytes) = boundaries(&tree.expr) {
                out.first = out.first.or_else(|| {
                    bytes
                        .first
                        .map(|b| Initial::Single(StudyByte::new(b, false)))
                });
                if out.minimum >= 2 || !matches!(out.first, Some(Initial::Single(_))) {
                    // A second mandatory copy supplies a required
                    // byte even when a later conditional has no common
                    // suffix. Its position differs from the first byte.
                    out.required = bytes
                        .last
                        .or(bytes.repeated)
                        .map(|b| StudyByte::new(b, false));
                }
            }
            if out.first.is_none() && settings.quantified_assertions {
                out.first = optional_starts(&tree.expr);
            }
        }
        out.code.shrink_to_fit();
        Some(out)
    }

    // A terminal greedy scalar in an atomic group cannot backtrack.
    // PCRE1 makes just the last compiled copy possessive. Our counted
    // loop shares one body, so keep retries on earlier iterations.
    fn atomic_suffix(&mut self, start: usize) {
        use Op::*;
        let mut end = self.code.len();
        let mut copy = None;
        while end > start {
            let index = end - 1;
            match self.code[index] {
                Close(..) => (),
                Jump(entry) if copy.is_none() && entry >= start && entry < index => {
                    let Repeat {
                        count, hi, after, ..
                    } = self.code[entry]
                    else {
                        break;
                    };
                    if hi == usize::MAX || after != end {
                        break;
                    }
                    copy = Some((count, hi));
                }
                Shorten(slot) => {
                    self.code[index] = match copy {
                        Some((count, hi)) => ShortenCopy {
                            slot,
                            class: false,
                            guards: Box::new([CopyGuard {
                                count,
                                before: hi,
                                retry: true,
                            }]),
                            fallback: false,
                        },
                        None => Jump(end),
                    };
                    break;
                }
                _ => break,
            }
            end = index;
        }
    }

    fn lower_arm(
        &mut self,
        part: &Expr,
        layout: Option<&Layout>,
        widths: &mut [usize],
        flow: &mut Flow,
        behind: bool,
    ) -> Option<usize> {
        if !behind {
            return self.lower(part, layout, widths, flow);
        }
        let rewind = self.code.len();
        self.code.push(Op::Rewind(width(part, &flow.fixed)?));
        let before = flow.verbs;
        let consumed = self.lower(part, layout, widths, flow)?;
        // ACCEPT ends this branch before the remaining fixed suffix.
        if before[..before.len() - flow.verbs.len()].contains(&Verb::Accept) {
            self.code[rewind] = Op::Rewind(consumed);
        }
        Some(consumed)
    }

    fn alternatives(
        &mut self,
        parts: &[Expr],
        layout: Option<&Layout>,
        widths: &mut [usize],
        flow: &mut Flow,
        kind: Branches,
    ) -> Option<usize> {
        use Op::*;
        let outer = flow.arm;
        let behind = kind == Branches::Behind;
        if self.then {
            flow.arm = Some(self.slots);
            self.slots += 1;
        }
        // In pcre_exec.c, the final OP_BRA branch can tail-call
        // the matcher. The last arm of a leading group reuses
        // the current frame unless THEN can unwind to this group.
        let tail = (kind == Branches::Bounded || self.code.is_empty()) && !self.then;
        let mut exits = Vec::new();
        let mut minimum = usize::MAX;
        for (i, part) in parts.iter().enumerate() {
            let last = i + 1 == parts.len();
            let branch = self.code.len();
            if !last {
                self.code.push(Split(0));
            }
            if let Some(slot) = flow.arm {
                self.code.push(BeginAtomic(slot));
            }
            if self.custom {
                self.code.push(match kind {
                    Branches::Checked(count, lo) if last => CheckedCopy(count, lo),
                    _ if tail && last => TailCall(false),
                    _ => Enter,
                });
            }
            minimum = minimum.min(self.lower_arm(part, layout, widths, flow, behind)?);
            if !last {
                exits.push(self.code.len());
                self.code.push(Jump(0));
                self.code[branch] = Split(self.code.len());
            }
        }
        for i in exits {
            self.code[i] = Jump(self.code.len());
        }
        flow.arm = outer;
        Some(minimum)
    }

    // Each body is emitted once, even for large mandatory counts. Study
    // the minimum subject length in the same pass. PCRE1 uses the first
    // definition's width at an aliased reference, even if a later arm
    // captures fewer characters. It tests the length before each start.
    fn lower(
        &mut self,
        expr: &Expr,
        layout: Option<&Layout>,
        widths: &mut [usize],
        flow: &mut Flow,
    ) -> Option<usize> {
        use Op::*;
        let groups = widths.len();
        let slot = |i| {
            if i >= groups {
                return None;
            }
            Some(
                2 * match layout {
                    Some(l) => *l.logical.get(i)?,
                    None => i,
                },
            )
        };
        let byte = |expr: &Expr| {
            flow.verbs.first() == Some(&Verb::Byte)
                && matches!(expr, Expr::AtomicGroup(body) if matches!(**body, Expr::BacktrackingControlVerb(_)))
        };
        if byte(expr) {
            flow.verbs = &flow.verbs[1..];
            self.code.push(Test(Atom::Byte));
            return Some(1);
        }
        // PCRE handles a repeated scalar in one interpreter instruction.
        // Retain just the minimum offset for a greedy retry. A possessive
        // run needs no retry state, no matter how long the input is.
        let (unit, atomic) = match expr {
            Expr::AtomicGroup(inner) => (inner.as_ref(), true),
            _ => (expr, false),
        };
        if let Expr::Repeat {
            child,
            lo,
            hi,
            greedy,
        } = unit
        {
            let raw = byte(child);
            let scalar = matches!(
                **child,
                Expr::Any { .. } | Expr::Literal { .. } | Expr::Delegate { .. }
            );
            let retry = if flow.group_limits && flow.auto_possess && scalar {
                flow.retries.pop()?
            } else {
                RunRetry::Normal
            };
            let atomic = atomic || matches!(retry, RunRetry::Possessive);
            if (*greedy || matches!(retry, RunRetry::Possessive))
                && (raw || scalar && width(child, &flow.fixed) == Some(1))
            {
                // PCRE1 splits .{1,n}+ into a mandatory dot and a
                // bounded run inside an atomic group, with a call at
                // entry and another at the committed continuation.
                let framed = flow.group_limits
                    && matches!(expr, Expr::AtomicGroup(_))
                    && matches!(**child, Expr::Any { .. })
                    && *lo == 1
                    && *hi > 1
                    && *hi < usize::MAX;
                if framed {
                    self.code.push(Enter);
                }
                let floor = (!atomic && lo != hi).then_some(self.slots);
                self.code.push(Run {
                    atom: if raw {
                        flow.verbs = &flow.verbs[1..];
                        Atom::Byte
                    } else {
                        Atom::new(child)?
                    },
                    lo: *lo,
                    hi: *hi,
                    floor,
                });
                if let Some(slot) = floor {
                    self.slots += 1;
                    let class = flow.group_limits && matches!(**child, Expr::Delegate { .. });
                    self.code
                        .push(if let RunRetry::Copies(mut guards, fallback) = retry {
                            for guard in &mut guards {
                                guard.count = *flow.copies.iter().rev().nth(guard.count)?;
                            }
                            ShortenCopy {
                                slot,
                                class,
                                guards: guards.into_boxed_slice(),
                                fallback,
                            }
                        } else if class {
                            ShortenClass(slot)
                        } else {
                            Shorten(slot)
                        });
                }
                if framed {
                    self.code.push(Enter);
                }
                return Some(*lo);
            }
        }
        Some(match expr {
            Expr::Empty => 0,
            Expr::Concat(parts) => {
                let mut width = 0usize;
                let mut accepted = false;
                for p in parts {
                    let stop = matches!(p, Expr::BacktrackingControlVerb(_))
                        && flow.verbs.first() == Some(&Verb::Accept);
                    let n = self.lower(p, layout, widths, flow)?;
                    if !accepted {
                        width = width.saturating_add(n);
                    }
                    accepted |= stop;
                }
                width
            }
            Expr::Alt(parts) => {
                self.alternatives(parts, layout, widths, flow, Branches::Ordinary)?
            }
            Expr::BacktrackingControlVerb(_) => {
                let (&verb, tail) = flow.verbs.split_first()?;
                flow.verbs = tail;
                match verb {
                    Verb::Byte | Verb::Possessive => return None,
                    Verb::Fail => self.code.push(Fail),
                    Verb::Accept => {
                        let base = if let Some((depth, pending)) = &mut flow.assertion {
                            pending.push(self.code.len());
                            *depth
                        } else {
                            0
                        };
                        self.code.push(Accept {
                            groups: flow.open[base..].into(),
                            to: usize::MAX,
                        });
                    }
                    _ => {
                        // A cut fires only on backtracking. A later match,
                        // successful lookaround or atomic group discards it.
                        if self.custom {
                            self.code.push(Enter);
                        }
                        let pc = self.code.len();
                        let negative = flow.negative.and_then(|(depth, outer)| {
                            (verb != Verb::Then || flow.arm == outer).then_some(depth)
                        });
                        self.code.extend([
                            Split(pc + 2),
                            Jump(pc + 3),
                            Cut(verb, flow.arm, negative),
                        ]);
                    }
                }
                0
            }
            Expr::Group(body)
                if flow
                    .hidden
                    .first()
                    .is_some_and(|&(_, n)| n + 1 == self.groups) =>
            {
                // A noncapturing OP_BRA reuses the caller's frame on its
                // last arm and never allocates a capture slot.
                flow.hidden = &flow.hidden[1..];
                let checked = flow.checked.take();
                if let Expr::Alt(parts) = body.as_ref() {
                    let kind =
                        checked.map_or(Branches::Bounded, |(slot, lo)| Branches::Checked(slot, lo));
                    self.alternatives(parts, layout, widths, flow, kind)?
                } else {
                    self.code
                        .push(checked.map_or(TailCall(false), |(slot, lo)| CheckedCopy(slot, lo)));
                    self.lower(body, layout, widths, flow)?
                }
            }
            Expr::Group(body) => {
                let group = self.groups;
                let pos = slot(group)?;
                let open = self.slots;
                self.slots += 1;
                self.groups += 1;
                // The previous value remains visible to references in the
                // body until this invocation closes the group.
                flow.targets.push((self.code.len(), 0));
                if self.custom && !matches!(**body, Expr::Alt(_)) {
                    self.code.push(Enter);
                }
                self.code.push(Save(open, pos));
                flow.open.push((pos, open));
                let width = self.lower(body, layout, widths, flow)?;
                flow.open.pop();
                self.code.push(Close(pos, open));
                flow.targets[group].1 = self.code.len();
                *widths.get_mut(group)? = width;
                width
            }
            Expr::Backref { group, casei } => {
                // UTF-8 backreferences can change byte length when folded,
                // as with the Kelvin sign and ASCII k. A fixed byte count
                // would skip valid starts and truncate the match.
                self.caseless_ref |= *casei;
                self.code.push(Backref(slot(*group)?, *casei));
                *widths.get(*group)?
            }
            Expr::ContinueFromPreviousMatchEnd => {
                self.code.push(SearchStart);
                0
            }
            Expr::DefineGroup { definitions } => {
                // Definitions are entry points, never ordinary matches.
                // Their captures still reserve slots even when the
                // verifier would remove an unreferenced definition.
                self.direct = true;
                let skip = self.code.len();
                self.code.push(Jump(0));
                self.lower(definitions, layout, widths, flow)?;
                self.code[skip] = Jump(self.code.len());
                0
            }
            Expr::SubroutineCall(target) => {
                self.code.push(Call {
                    group: *target,
                    begin: 0,
                    end: 0,
                    // Whole-pattern recursion also enters the root branch.
                    frames: 1 + flow.open.len() + usize::from(*target == 0),
                });
                *widths.get(*target)?
            }
            Expr::KeepOut => {
                // PCRE preserves \K in positive assertions even when the
                // reported start falls beyond the enclosing match end.
                self.direct |= flow.assertion.is_some();
                self.code.push(Save(0, 0));
                0
            }
            Expr::AtomicGroup(body) => {
                let temp = self.slots;
                self.slots += 1;
                self.code.push(BeginAtomic(temp));
                let before = self.groups;
                let trial = match body.as_ref() {
                    Expr::Alt(arms) if flow.verbs.first() == Some(&Verb::Possessive) => {
                        match arms.as_slice() {
                            [Expr::BacktrackingControlVerb(_), look @ Expr::LookAround(..), Expr::Empty] => {
                                Some(look)
                            }
                            _ => None,
                        }
                    }
                    _ => None,
                };
                let width = if let Some(look) = trial {
                    // Charge the possessive frame, its optional trial,
                    // and the chosen continuation. A failed trial gives
                    // up its nesting level before the continuation.
                    flow.verbs = &flow.verbs[1..];
                    self.code.push(Enter);
                    let split = self.code.len();
                    self.code.extend([Split(0), Enter]);
                    self.lower(look, layout, widths, flow)?;
                    self.code[split] = Split(self.code.len());
                    self.code.push(Enter);
                    0
                } else {
                    // A capture-free atomic group is an independent
                    // call. On commit its backtracking frames are gone.
                    let frame = self.code.len();
                    if self.custom {
                        // Select the entry once the body has numbered
                        // its captures. An alternation can reuse its own.
                        self.code.push(Jump(frame + 1));
                    }
                    flow.possessive_group = (flow.group_limits || flow.committed_condition)
                        && matches!(
                            body.as_ref(),
                            Expr::Repeat { child, hi: usize::MAX, .. }
                                if matches!(**child, Expr::Group(_) | Expr::AtomicGroup(_))
                        );
                    // A repeated capture or branch reset can overwrite
                    // earlier offsets. The unbounded possessive form
                    // commits them at the end of each successful arm.
                    flow.possessive_group |= !self.custom
                        && (layout.is_some() || flow.repeated)
                        && matches!(body.as_ref(), Expr::Repeat { child, hi: usize::MAX, .. }
                            if matches!(**child, Expr::Alt(_) | Expr::Group(_) | Expr::AtomicGroup(_)));
                    let width = self.lower(body, layout, widths, flow)?;
                    if self.custom
                        && before == self.groups
                        && !(flow.group_limits && matches!(body.as_ref(), Expr::Repeat { .. }))
                    {
                        let depth = self.slots;
                        self.slots += 1;
                        let enter = !matches!(body.as_ref(), Expr::Alt(_) | Expr::Repeat { .. });
                        self.code[frame] = SaveDepth { slot: depth, enter };
                        if flow.auto_possess {
                            self.atomic_suffix(frame + 1);
                        }
                        self.code.push(RestoreDepth(depth));
                    } else if self.custom
                        && !matches!(
                            body.as_ref(),
                            Expr::Repeat { lo, hi: usize::MAX, .. }
                                if !flow.group_limits || *lo <= 1
                        )
                    {
                        // A capturing atomic group calls its branch and
                        // then the continuation after committing. An
                        // alternation has already charged the branch.
                        if !matches!(body.as_ref(), Expr::Alt(_)) {
                            self.code[frame] = Enter;
                        }
                        if flow.auto_possess {
                            self.atomic_suffix(frame + 1);
                        }
                        self.code.push(Enter);
                    }
                    width
                };
                self.code.push(Commit(temp, before == self.groups));
                width
            }
            Expr::Conditional {
                condition,
                true_branch,
                false_branch,
            } => {
                // A verifier result cannot recover the path of a
                // failed test or the call consumed by its selected arm.
                self.direct |= self.custom;
                // Save the false branch only while testing an assertion.
                // A positive result retains captures made by that assertion
                // and commits the decision before entering the true branch.
                let assertion = matches!(condition.as_ref(), Expr::LookAround(..));
                let branch = if assertion {
                    let temp = self.slots;
                    self.slots += 1;
                    self.code.push(BeginAtomic(temp));
                    let branch = self.code.len();
                    self.code.push(Split(0));
                    if self.custom {
                        self.code.push(Enter);
                    }
                    self.lower(condition, layout, widths, flow)?;
                    if groups > 1
                        && matches!(
                            condition.as_ref(),
                            Expr::LookAround(
                                _,
                                LookAround::LookBehindNeg | LookAround::LookAheadNeg
                            )
                        )
                    {
                        self.history = true;
                        self.direct = true;
                        self.code.push(RestoreCondition);
                    }
                    self.code.push(Commit(temp, false));
                    branch
                } else {
                    let branch = self.code.len();
                    self.code.push(Jump(0));
                    branch
                };
                if self.custom {
                    self.code.push(TailCall(assertion));
                }
                let yes = self.lower(true_branch, layout, widths, flow)?;
                let end = self.code.len();
                self.code.push(Jump(0));
                self.code[branch] = match condition.as_ref() {
                    Expr::LookAround(..) => Split(self.code.len()),
                    Expr::BackrefExistsCondition {
                        group,
                        relative_recursion_level: None,
                    } => IfUnset(slot(*group)?, self.code.len()),
                    Expr::Alt(arms)
                        if arms
                            .iter()
                            .all(|arm| matches!(arm, Expr::BackrefExistsCondition { .. })) =>
                    {
                        let mut slots = Vec::new();
                        for arm in arms {
                            if let Expr::BackrefExistsCondition { group, .. } = arm {
                                slots.push(slot(*group)?);
                            }
                        }
                        IfNoneSet(slots.into_boxed_slice(), self.code.len())
                    }
                    condition => {
                        let groups = recursion_test(condition)?;
                        self.direct = true;
                        IfNotCalled(groups, self.code.len())
                    }
                };
                if self.custom {
                    self.code.push(TailCall(false));
                }
                let no = self.lower(false_branch, layout, widths, flow)?;
                self.code[end] = Jump(self.code.len());
                yes.min(no)
            }
            Expr::Repeat {
                lo,
                hi,
                greedy,
                child,
            } => {
                let count = self.slots;
                // An atomic group containing a lazy loop must try its
                // continuation before another branch-reset iteration.
                let possessive =
                    std::mem::take(&mut flow.possessive_group) && (layout.is_none() || *greedy);
                // The fifth slot marks offsets when this program commits
                // captures. A later instruction can enable tracking.
                self.slots += if possessive { 5 } else { 2 };
                let repeated = flow.repeated;
                flow.repeated |= *hi > 1;
                self.code.push(Reset(count));
                let entry = self.code.len();
                self.code.push(Jump(0));
                let raw = byte(child);
                if flow.group_limits
                    && !greedy
                    && *hi == usize::MAX
                    && matches!(**child, Expr::Group(_))
                {
                    // After the initial group, a lazy unbounded repeat
                    // returns to a nonempty body via a tail call on
                    // each retry. An empty-match check keeps a frame.
                    self.code.push(OptionalCopy {
                        frame: CaptureStudy::build(child)?.nullable,
                        count,
                        lo: (*lo).max(1),
                        hi: *hi,
                    });
                } else if self.custom
                    && !raw
                    && *hi != usize::MAX
                    && hi.saturating_sub(*lo) > 1
                    && matches!(
                        child.as_ref(),
                        Expr::Group(_)
                            | Expr::Alt(_)
                            | Expr::Concat(_)
                            | Expr::AtomicGroup(_)
                            | Expr::Conditional { .. }
                    )
                {
                    self.code.push(OptionalCopy {
                        frame: false,
                        count,
                        lo: *lo,
                        hi: *hi,
                    });
                }
                // A concatenation in a repeat comes from a noncapturing
                // group. Its single branch reuses the caller's frame.
                // The adapter also groups a bare assertion with an empty
                // atom, which introduces no such native branch.
                if self.custom {
                    if let Expr::Concat(parts) = child.as_ref() {
                        if !matches!(
                            parts.as_slice(),
                            [Expr::LookAround(..), Expr::Repeat { hi: 0, .. }]
                        ) {
                            self.code.push(TailCall(false));
                        }
                    }
                }
                let first_group = self.groups;
                let width = if raw {
                    flow.verbs = &flow.verbs[1..];
                    self.code.push(LazyByte(count, *lo));
                    1
                } else if let Expr::Alt(parts) = child.as_ref() {
                    // A bounded copy ends in a plain group close. A
                    // repeating close must keep its frame for the loop.
                    let kind = if *hi == usize::MAX {
                        Branches::Ordinary
                    } else {
                        Branches::Bounded
                    };
                    self.alternatives(parts, layout, widths, flow, kind)?
                } else if flow.group_limits && *hi > 1 && matches!(child.as_ref(), Expr::Group(_)) {
                    // Only the final compiled copy has an empty-match
                    // guard. Earlier mandatory copies can still tail-call.
                    if *hi == usize::MAX
                        && flow
                            .hidden
                            .first()
                            .is_some_and(|&(_, n)| n + 1 == self.groups)
                        && (possessive || CaptureStudy::build(child)?.nullable)
                    {
                        flow.checked = Some((count, *lo));
                    }
                    flow.copies.push(count);
                    let w = self.lower(child, layout, widths, flow)?;
                    flow.copies.pop();
                    w
                } else {
                    self.lower(child, layout, widths, flow)?
                };
                // In a repeated branch a committed capture can leave an
                // overwrite after a later instruction fails. The verifier
                // cannot recover these offsets from successful spans.
                flow.repeated = repeated;
                if possessive && (layout.is_some() || repeated) && self.groups != first_group {
                    self.shared_offsets = true;
                    self.recheck |= repeated;
                }
                // A decrease or repeat in physical-to-logical numbering
                // marks a branch reset inside this repeat. Captures from
                // different iterations may both be live. A lookaround
                // can end past a later write, so comparing offsets cannot
                // identify the last capture. Replay in execution order.
                self.recheck |= width == 0 && *hi == usize::MAX
                    || *hi > 1
                        && layout.is_some_and(|l| {
                            l.logical[first_group..self.groups]
                                .windows(2)
                                .any(|pair| pair[0] >= pair[1])
                        });
                self.code.push(Jump(entry));
                if possessive {
                    self.code[entry] = PossessiveGroup {
                        count,
                        lo: *lo,
                        after: self.code.len(),
                    };
                    return Some(width.saturating_mul(*lo));
                }
                self.code[entry] = Repeat {
                    count,
                    lo: *lo,
                    hi: *hi,
                    greedy: *greedy,
                    invocation: matches!(**child, Expr::SubroutineCall(_)),
                    scalar: raw
                        || matches!(
                            **child,
                            Expr::Any { .. } | Expr::Literal { .. } | Expr::Delegate { .. }
                        ),
                    after: self.code.len(),
                };
                if self.custom && *greedy && *hi == usize::MAX {
                    self.code.push(ContinueRepeat(count));
                }
                width.saturating_mul(*lo)
            }
            Expr::LookAround(part, direction) => {
                let temp = self.slots;
                let start_group = self.groups;
                let track = flow.repeated || layout.is_some();
                self.slots += 3 + usize::from(track);
                let negative = matches!(
                    direction,
                    LookAround::LookBehindNeg | LookAround::LookAheadNeg
                );
                let behind = matches!(
                    direction,
                    LookAround::LookBehind | LookAround::LookBehindNeg
                );
                let entry = self.code.len();
                self.code.push(Jump(0));
                let first = slot(self.groups).unwrap_or(2 * groups);
                let outer = flow.assertion.replace((flow.open.len(), Vec::new()));
                let prior = flow.negative;
                if negative {
                    flow.negative = Some((temp + 1, flow.arm));
                }
                // Only the outermost alternatives of a lookbehind may
                // differ in width. Each branch rewinds from the saved
                // assertion offset, even when an earlier branch failed.
                match part.as_ref() {
                    Expr::Alt(parts) if behind => {
                        self.alternatives(parts, layout, widths, flow, Branches::Behind)?;
                    }
                    expr => {
                        self.lower_arm(expr, layout, widths, flow, behind)?;
                    }
                }
                flow.negative = prior;
                let (_, pending) = flow.assertion.take()?;
                flow.assertion = outer;
                let end = self.code.len();
                for i in pending {
                    if let Accept { to, .. } = &mut self.code[i] {
                        *to = end;
                    }
                }
                let commit = track && self.groups != start_group;
                self.shared_offsets |= commit;
                self.recheck |= commit && flow.repeated;
                self.code.push(LeaveLook {
                    temp,
                    commit,
                    negative,
                    first,
                });
                self.code[entry] = EnterLook {
                    temp,
                    commit,
                    fail: negative.then_some(self.code.len()),
                    alternation: matches!(part.as_ref(), Expr::Alt(_)),
                };
                0
            }
            _ => {
                self.code.push(Test(Atom::new(expr)?));
                match expr {
                    Expr::Assertion(_) => 0,
                    Expr::Literal { val, .. } => val.chars().count(),
                    _ => 1,
                }
            }
        })
    }

    pub(super) fn assertion_history(&self) -> Option<History> {
        self.history.then(|| History {
            offsets: vec![0; self.groups * 2].into_boxed_slice(),
            stop: None,
        })
    }

    pub(super) fn run<'s>(
        &self,
        input: &str,
        mut start: usize,
        search: bool,
        history: Option<&mut History>,
        state: &'s mut Stack,
    ) -> Result<Option<&'s [usize]>, ScanError> {
        use Op::*;
        let search_start = start;
        let mut required_end = 0;
        let mut short_suffix = None;
        let mut pc = 0;
        let mut at = start;
        // For capture recovery the verifier already charged the successful
        // path against both ceilings. Recovery executes multiple bytecode
        // instructions per PCRE frame and has an independent safety bound.
        // Direct custom limits count matcher entries, not individual
        // bytecode instructions. Retain an independent VM safety bound.
        let (depth, mut budget) = if search {
            (
                self.depth.max(super::limits::DEFAULT_DEPTH),
                self.calls.max(super::limits::DEFAULT_CALLS),
            )
        } else {
            (super::limits::DEFAULT_DEPTH, super::limits::DEFAULT_CALLS)
        };
        let alias_top = (self.shared_offsets && history.is_none()).then_some(self.slots);
        let extra = if history.is_some() {
            self.groups
        } else {
            usize::from(self.shared_offsets)
        };
        state.reset(self.slots + extra, depth, search);
        if let Some(top) = alias_top {
            state.slots[top] = 2;
        }
        let mut stop = (input.len() + 1).saturating_sub(self.minimum);
        // Byte mode expands each original byte into one scalar. Check
        // the true remaining subject length before charging a failed
        // attempt. Cache the bound when captures persist across scans.
        let last_start = || {
            input
                .char_indices()
                .nth_back(self.minimum - 1)
                .map_or(0, |(pos, _)| pos + 1)
        };
        if !self.utf8 && self.minimum > 1 && self.custom && history.is_none() {
            stop = last_start();
        }
        let mut captures = history.map(|history| {
            if !self.utf8 && self.minimum > 1 {
                stop = *history.stop.get_or_insert_with(last_start);
            }
            let top = self.slots;
            state.slots[top] = 2;
            AssertionCaptures {
                saved: &mut history.offsets,
                top,
                observed: 2,
            }
        });
        loop {
            if budget == 0 {
                return Err(ScanError::MatchLimit);
            }
            budget -= 1;
            if state.calls.last().is_some_and(|frame| frame.end == pc) {
                pc = state.finish_call()?;
                continue;
            }
            if search && pc == 0 && state.calls.is_empty() {
                if let Some(c) = self.first {
                    if !input.is_char_boundary(start) {
                        start = next_boundary(input, start);
                    }
                    if let Some(skip) = c.find(&input[start..]) {
                        start += skip;
                    } else if self.custom && self.minimum == 0 && matches!(c, Initial::Set(_)) {
                        // A bitmap never excludes the final empty offset.
                        start = input.len();
                    } else {
                        return Ok(None);
                    }
                    at = start;
                }
                if self.skip_pair
                    && start != search_start
                    && input.as_bytes().get(start - 1..=start) == Some(b"\r\n")
                {
                    start += 1;
                    at = start;
                }
                if start >= stop {
                    return Ok(None);
                }
                if let Some(byte) = self.required {
                    // PCRE1 scans for its required byte only inside a
                    // short suffix. Reuse the last successful search while
                    // subsequent starts remain before that occurrence.
                    const LIMIT: usize = 1000;
                    let remaining = input.len() - start;
                    // Expanded byte subjects use at most three bytes for
                    // each original scalar. Resolve the threshold at most
                    // once, only near the end of the input.
                    let short = remaining < LIMIT
                        || (!self.utf8
                            && remaining < 3 * LIMIT
                            && start
                                >= *short_suffix.get_or_insert_with(|| {
                                    input
                                        .char_indices()
                                        .nth_back(LIMIT - 1)
                                        .map_or(0, |(at, _)| at + 1)
                                }));
                    if short {
                        let from =
                            start + usize::from(matches!(self.first, Some(Initial::Single(_))));
                        if from >= required_end {
                            let Some(offset) =
                                input.as_bytes().get(from..).and_then(|s| byte.find(s))
                            else {
                                return Ok(None);
                            };
                            required_end = from + offset + 1;
                        }
                    }
                }
                if self.custom {
                    state.work = Budget {
                        calls: self.calls,
                        depth: self.depth,
                    };
                    if !self.alternation {
                        state.work.charge(1, usize::from(self.then))?;
                    }
                    state.work.charge(1, 1)?;
                }
            }
            let Some(op) = self.code.get(pc) else {
                if state.slots[0] == usize::MAX {
                    state.slots[0] = start;
                }
                state.slots[1] = at;
                if let Some(captures) = &mut captures {
                    let end = state.slots[captures.top];
                    for slot in 2..end {
                        state.slots[slot] = captures.get(state, slot);
                    }
                    state.slots.truncate(end);
                    captures.saved[..state.slots.len()].copy_from_slice(&state.slots);
                    captures.saved[state.slots.len()..].fill(usize::MAX);
                } else {
                    state.slots.truncate(2 * self.groups);
                }
                return Ok(Some(&state.slots));
            };
            pc += 1;
            let mut skip = None;
            match *op {
                Enter => {
                    state.work.charge(1, 1)?;
                    continue;
                }
                CheckedCopy(slot, lo) => {
                    state.work.charge(1, usize::from(state.slots[slot] >= lo))?;
                    continue;
                }
                TailCall(restore) => {
                    // The assertion frame survives only its test. A failed
                    // test already regained that depth by backtracking.
                    state.work.depth += usize::from(restore);
                    state.work.charge(1, 0)?;
                    continue;
                }
                OptionalCopy {
                    count,
                    lo,
                    hi,
                    frame,
                } => {
                    // PCRE1 nests the remaining optional group copies in
                    // noncapturing brackets. The final copy is bare. A
                    // lazy quantifier pays only on retry into the body.
                    let n = state.slots[count];
                    if n > lo && n < hi {
                        state.work.charge(1, usize::from(frame))?;
                    }
                    continue;
                }
                ContinueRepeat(count) => {
                    // The retry was saved after pre-incrementing the
                    // iteration count. Only a nonempty prior iteration
                    // needs the extra tail call to the continuation.
                    if state.slots[count] > 1 {
                        state.work.charge(1, 0)?;
                    }
                    continue;
                }
                Fail => {}
                Accept { ref groups, to } => {
                    for &(slot, open) in groups.iter() {
                        state.close(slot, open, at, &mut captures, alias_top, &mut budget)?;
                    }
                    // A called capture can be defined inside an assertion
                    // that is not active in the caller. Its lexical exit
                    // is then outside this call, so return to the caller.
                    pc = if state.calls.last().is_some_and(|frame| to >= frame.end) {
                        state.finish_call()?
                    } else {
                        to
                    };
                    continue;
                }
                // A mark is visible only while its branch remains on the
                // backtrack stack. Positive assertions and atomic groups
                // discard their marks when committing a successful path.
                Cut(Verb::Mark(_), _, _) => {}
                // A subroutine returns failure to its caller when a cut
                // escapes its body. Preserve the caller's alternatives.
                Cut(_, _, None) if !state.calls.is_empty() => {
                    state.paths.truncate(state.calls.last().unwrap().paths);
                }
                Cut(Verb::SkipTo(name), _, negative) => {
                    let mut found = false;
                    for path in state.paths.iter().rev() {
                        budget = budget.checked_sub(1).ok_or(ScanError::MatchLimit)?;
                        if matches!(self.code.get(path.pc), Some(Cut(Verb::Mark(id), _, _)) if name == *id)
                        {
                            found = true;
                            if let Some(slot) = negative {
                                state.paths.truncate(state.slots[slot].saturating_add(1));
                            } else {
                                skip = (path.at > start).then_some(path.at);
                                state.paths.clear();
                            }
                            break;
                        }
                    }
                    if !found && self.custom {
                        // PCRE retries the same start with this unmatched
                        // SKIP ignored. Its entry no longer consumes work.
                        state.work.calls = state.work.calls.saturating_add(1);
                    }
                }
                // A cut inside a negative assertion abandons its body.
                // Resume the assertion's own success continuation.
                Cut(_, _, Some(slot)) => state.paths.truncate(state.slots[slot].saturating_add(1)),
                Cut(verb, arm, None) => match (verb, arm) {
                    (Verb::Commit, _) => return Ok(None),
                    (Verb::Then, Some(slot)) => state.paths.truncate(state.slots[slot]),
                    _ => {
                        if verb == Verb::Skip && at > start {
                            skip = Some(at);
                        }
                        state.paths.clear();
                    }
                },
                Test(ref atom) => {
                    if let Some(next) = atom.advance(input, at) {
                        at = next;
                        continue;
                    }
                }
                EnterLook {
                    temp,
                    commit,
                    fail,
                    alternation,
                } => {
                    state.write(temp, at)?;
                    state.write(temp + 1, state.paths.len())?;
                    if commit {
                        // Only touch writes made by this assertion. Earlier
                        // checkpoints must still undo their own captures.
                        state.write(temp + 3, state.changes.len())?;
                    }
                    if self.custom {
                        state.write(temp + 2, state.work.depth)?;
                    }
                    if let Some(after) = fail {
                        state.defer(after, at)?;
                    }
                    // Alternatives already charge each attempted arm.
                    if self.custom && !alternation {
                        state.work.charge(1, 1)?;
                    }
                    continue;
                }
                Rewind(rewind) => {
                    if rewind == 0 {
                        continue;
                    }
                    let end = if input.is_char_boundary(at) {
                        at
                    } else {
                        next_boundary(input, at)
                    };
                    if let Some((prev, _)) = input[..end].char_indices().nth_back(rewind - 1) {
                        at = prev;
                        continue;
                    }
                }
                RestoreCondition => {
                    if let Some(captures) = &captures {
                        if state.slots[captures.top] < captures.observed {
                            state.write(captures.top, captures.observed)?;
                        }
                    }
                    continue;
                }
                LeaveLook {
                    temp,
                    commit,
                    negative,
                    first,
                } => {
                    if let Some(captures) = &mut captures {
                        captures.observe(state, first, &mut budget)?;
                    }
                    // A successful positive assertion retains its captures
                    // and commits its choice. A successful body of a negative
                    // assertion must invalidate the deferred success path.
                    state.paths.truncate(state.slots[temp + 1]);
                    if let (true, Some(top)) = (commit, alias_top) {
                        // The assertion body succeeded even if this
                        // negative assertion now fails.
                        state.commit_offsets(state.slots[temp + 3], top, &mut budget)?;
                    }
                    at = state.slots[temp];
                    if self.custom {
                        state.work.depth = state.slots[temp + 2];
                    }
                    if !negative {
                        continue;
                    }
                }
                Backref(slot, casei) => {
                    let (a, b) = if let Some(captures) = &captures {
                        (captures.get(state, slot), captures.get(state, slot + 1))
                    } else {
                        (state.slots[slot], state.slots[slot + 1])
                    };
                    if let Some(next) = backref(input, at, a, b, casei, self.utf8) {
                        at += next;
                        continue;
                    }
                }
                Run {
                    ref atom,
                    lo,
                    hi,
                    floor,
                } => {
                    let mut n = 0;
                    let mut min = at;
                    while n < hi {
                        let Some(next) = atom.advance(input, at) else {
                            break;
                        };
                        if next == at {
                            break;
                        }
                        at = next;
                        n += 1;
                        if n == lo {
                            min = at;
                        }
                    }
                    if n >= lo {
                        if let Some(slot) = floor {
                            state.write(slot, min)?;
                        }
                        continue;
                    }
                }
                LazyByte(count, lo) => {
                    if let Some((_, size)) = scalar(input, at) {
                        // Mandatory \C atoms consume bytes. A lazy retry
                        // consumes one scalar or one raw continuation.
                        at += if state.slots[count] <= lo { 1 } else { size };
                        continue;
                    }
                }
                ShortenCopy {
                    ref guards,
                    fallback,
                    ..
                } if !guards
                    .iter()
                    .find(|g| state.slots[g.count] < g.before)
                    .map_or(fallback, |g| g.retry) =>
                {
                    continue
                }
                Shorten(slot) | ShortenClass(slot) | ShortenCopy { slot, .. } => {
                    let retry = at > state.slots[slot];
                    if retry {
                        let mut prev = at - 1;
                        // PCRE1 backs off a greedy run to a character
                        // boundary, including one built from \C bytes.
                        while !input.is_char_boundary(prev) {
                            prev -= 1;
                        }
                        state.defer(pc - 1, prev)?;
                    }
                    if self.custom {
                        // PCRE1 retries the last class continuation in a new
                        // frame. Literal and dot runs use a tail call at the floor.
                        let frame = retry
                            || matches!(
                                self.code[pc - 1],
                                ShortenClass(_) | ShortenCopy { class: true, .. }
                            );
                        state.work.charge(1, usize::from(frame))?;
                    }
                    continue;
                }
                Call {
                    group,
                    begin,
                    end,
                    frames,
                } => {
                    let capture = usize::from(matches!(self.code.get(begin), Some(Save(..))));
                    state.enter_call(pc, end, frames, capture)?;
                    // Save the caller's depth before entering the root
                    // branch. A successful return releases this frame
                    // just like the Enter inside a named capture.
                    if self.custom && group == 0 && !self.alternation {
                        state.work.charge(1, 1)?;
                    }
                    pc = begin;
                    continue;
                }
                SearchStart => {
                    if at == search_start {
                        continue;
                    }
                }
                IfNoneSet(ref slots, no) => {
                    if slots.iter().all(|&slot| state.unset(slot, &captures)) {
                        pc = no;
                    }
                    continue;
                }
                IfNotCalled(ref groups, no) => {
                    // A PCRE recursion test sees the innermost invocation.
                    // Its return address already identifies the call site.
                    let active = state.calls.last().is_some_and(|frame| {
                        groups.is_empty()
                            || matches!(
                                self.code[frame.resume - 1],
                                Call { group, .. } if groups.contains(&group)
                            )
                    });
                    if !active {
                        pc = no;
                    }
                    continue;
                }
                IfUnset(slot, no) => {
                    if state.unset(slot, &captures) {
                        pc = no;
                    }
                    continue;
                }
                SaveDepth { slot, enter } => {
                    state.write(slot, state.work.depth)?;
                    if enter {
                        state.work.charge(1, 1)?;
                    }
                    continue;
                }
                RestoreDepth(slot) => {
                    state.work.depth = state.slots[slot];
                    continue;
                }
                BeginAtomic(temp) => {
                    state.write(temp, state.paths.len())?;
                    continue;
                }
                Commit(temp, capture_free) => {
                    // PCRE1 executes a capture-free atomic group in its
                    // own frame. Its successful return supersedes an
                    // earlier assertion's capture count.
                    if capture_free {
                        if let Some(captures) = &mut captures {
                            captures.observed = state.slots[captures.top];
                        }
                    }
                    state.paths.truncate(state.slots[temp]);
                    if !state.search && state.paths.is_empty() && state.calls.is_empty() {
                        state.changes.clear();
                    }
                    continue;
                }
                Close(slot, open) => {
                    state.close(slot, open, at, &mut captures, alias_top, &mut budget)?;
                    continue;
                }
                Save(slot, capture) => {
                    if let Some(captures) = &captures {
                        if capture != 0 {
                            state.write(captures.top + capture / 2, at)?;
                        }
                    }
                    state.write(slot, at)?;
                    continue;
                }
                Split(other) => {
                    state.defer(other, at)?;
                    continue;
                }
                Jump(next) => {
                    pc = next;
                    continue;
                }
                Reset(count) => {
                    state.write(count, 0)?;
                    continue;
                }
                PossessiveGroup { count, lo, after } => {
                    // The first lo-1 copies may backtrack. On entry to
                    // the final copy, save the caller's stack and depth.
                    // After each success drop its retries and restore the
                    // depth. A failed attempt takes the deferred exit,
                    // and a successful empty iteration exits immediately.
                    let n = state.slots[count];
                    if n == lo.saturating_sub(1) {
                        state.write(count + 2, state.paths.len())?;
                        state.write(count + 3, state.work.depth)?;
                    } else if n >= lo {
                        state.paths.truncate(state.slots[count + 2]);
                        if let Some(top) = alias_top {
                            // Unbounded possessive groups commit the final
                            // mandatory copy and each additional iteration.
                            state.commit_offsets(state.slots[count + 4], top, &mut budget)?;
                        }
                        state.compact_committed_changes();
                        state.work.depth = state.slots[count + 3];
                        if at == state.slots[count + 1] {
                            pc = after;
                            continue;
                        }
                    }
                    if n >= lo {
                        state.defer_at_depth(after, at, state.work.depth)?;
                    }
                    if alias_top.is_some() && n >= lo.saturating_sub(1) {
                        state.write(count + 4, state.changes.len())?;
                    }
                    state.write(count, n + 1)?;
                    state.write(count + 1, at)?;
                    continue;
                }
                Repeat {
                    count,
                    lo,
                    hi,
                    greedy,
                    invocation,
                    scalar,
                    after,
                } => {
                    let n = state.slots[count];
                    let remaining = state.work.depth;
                    if !invocation
                        && n >= lo
                        && n != 0
                        && hi == usize::MAX
                        && state.slots[count + 1] == at
                    {
                        pc = after
                            + usize::from(
                                matches!(self.code.get(after), Some(ContinueRepeat(slot)) if *slot==count),
                            );
                        continue;
                    }
                    if self.custom && !scalar {
                        if n != 0 && n == hi && invocation {
                            state.work.charge(1, 1)?;
                        }
                        if n < hi {
                            if n >= lo {
                                state.work.charge(1, 1)?;
                            }
                            if invocation {
                                state.work.charge(1, 1)?;
                            }
                        }
                    }
                    // A lazy scalar calls its continuation even when it
                    // just consumed the final optional repetition.
                    if self.custom && scalar && !greedy && n == hi && lo < hi {
                        state.work.charge(1, 1)?;
                    }
                    if n == hi
                        || n >= lo && n != 0 && hi == usize::MAX && state.slots[count + 1] == at
                    {
                        pc = after;
                        continue;
                    }
                    state.write(count, n + 1)?;
                    state.write(count + 1, at)?;
                    if n >= lo {
                        if greedy {
                            // A failed greedy attempt resumes outside
                            // the optional frame, keeping the call but
                            // reclaiming its nesting level.
                            state.defer_at_depth(after, at, remaining)?;
                        } else {
                            // A lazy optional tries its continuation first.
                            // A retry enters the body at the original depth.
                            state.defer_at_depth(
                                pc,
                                at,
                                if invocation {
                                    state.work.depth
                                } else {
                                    remaining
                                },
                            )?;
                            if self.custom && scalar {
                                state.work.charge(1, 1)?;
                            }
                            pc = after;
                        }
                    }
                    continue;
                }
            }
            if let Some(next) = state.resume() {
                (pc, at) = next;
            } else if search && start < input.len() {
                start = skip.unwrap_or_else(|| next_boundary(input, start));
                at = start;
                pc = 0;
                // PCRE gives each starting position its own call budget.
                // Undo only registers actually touched by this attempt.
                budget = self.calls.max(super::limits::DEFAULT_CALLS);
                state.calls.clear();
                state.undo(0);
                if let Some(captures) = &mut captures {
                    captures.observed = 2;
                }
            } else {
                return Ok(None);
            }
        }
    }
}

fn backref(
    input: &str,
    at: usize,
    from: usize,
    to: usize,
    casei: bool,
    utf8: bool,
) -> Option<usize> {
    let bytes = input.as_bytes().get(from..to)?;
    if !casei || !utf8 {
        let actual = input.as_bytes().get(at..)?.get(..bytes.len())?;
        return (actual == bytes || casei && actual.eq_ignore_ascii_case(bytes))
            .then_some(bytes.len());
    }
    // In UTF-8 mode PCRE folds one scalar at a time. A byte capture
    // can stop partway through its final scalar or start at a raw byte.
    let mut left = from;
    let mut right = at;
    while left < to {
        let (expected, n) = scalar(input, left)?;
        let (actual, m) = scalar(input, right)?;
        left += n;
        right += m;
        if expected != actual && !expected.eq_ignore_ascii_case(&actual) {
            if expected.is_ascii() && actual.is_ascii() {
                return None;
            }
            if !crate::rust::case_equivalents(expected, expected).any(|c| c == actual) {
                return None;
            }
        }
    }
    Some(right - at)
}

// PCRE1's negative assertion conditions can expose offsets from an
// earlier attempt. The live capture count rolls back with the enclosing
// path, but the last successful assertion body's count does not. Its
// newly closed captures remain in the offset vector. Entries for outer
// captures revert to the last match, initially zero in a fresh scratch.
// Keep history local to a single expression and scan. Do not expose
// values from another rule or a previous subject.
pub(super) struct History {
    offsets: Box<[usize]>,
    stop: Option<usize>,
}

struct AssertionCaptures<'a> {
    saved: &'a mut [usize],
    top: usize,
    observed: usize,
}

impl AssertionCaptures<'_> {
    fn observe(
        &mut self,
        state: &Stack,
        first: usize,
        budget: &mut usize,
    ) -> Result<(), ScanError> {
        self.observed = state.slots[self.top];
        if first < self.observed {
            *budget = budget
                .checked_sub(self.observed - first)
                .ok_or(ScanError::MatchLimit)?;
            for slot in first..self.observed {
                if state.slots[slot] != usize::MAX {
                    self.saved[slot] = state.slots[slot];
                }
            }
        }
        Ok(())
    }

    // A later iteration may update an assertion capture even while the
    // corresponding branch is discarded. Resolve through the shared
    // offsets only when the slot is visible and has no live assignment.
    fn get(&self, state: &Stack, slot: usize) -> usize {
        let value = state.slots[slot];
        if value == usize::MAX
            && slot < state.slots[self.top]
            && state.slots[self.top + slot / 2] == usize::MAX
        {
            self.saved[slot]
        } else {
            value
        }
    }
}

// Keep a single set of registers. Every deferred path records its undo
// position instead of taking a copy of all captures and repeat counts.
struct CallFrame {
    resume: usize,
    end: usize,
    paths: usize,
    changes: usize,
    nesting: usize,
    remaining: usize,
}

struct Retry {
    pc: usize,
    at: usize,
    changes: usize,
    calls: usize,
    remaining: usize,
}

// A scan advances only one rule at a time. Reuse the stack storage
// between advances. The returned offsets borrow the current registers
// only until the next match is queued.
pub(super) struct Stack {
    slots: Vec<usize>,
    depth: usize,
    search: bool,
    work: Budget,
    changes: Vec<(usize, usize)>,
    paths: Vec<Retry>,
    calls: Vec<CallFrame>,
}

impl Stack {
    pub(super) fn new() -> Self {
        Self {
            depth: 0,
            search: false,
            work: Budget {
                calls: usize::MAX,
                depth: usize::MAX,
            },
            slots: Vec::new(),
            changes: Vec::new(),
            paths: Vec::new(),
            calls: Vec::new(),
        }
    }
    fn reset(&mut self, n: usize, depth: usize, search: bool) {
        self.depth = depth;
        self.search = search;
        self.work = Budget {
            calls: usize::MAX,
            depth: usize::MAX,
        };
        self.slots.clear();
        self.slots.resize(n, usize::MAX);
        self.changes.clear();
        self.paths.clear();
        self.calls.clear();
    }
    // After a possessive iteration commits, only the original value of
    // each register can still be restored by the caller. Preserve the log
    // up to the newest live checkpoint and retain the first write per
    // register after it. A long match then uses bounded undo space.
    fn compact_committed_changes(&mut self) {
        if self.changes.len() < 64 {
            return;
        }
        let retry = self.paths.last().map_or(0, |p| p.changes);
        let call = self.calls.last().map_or(0, |p| p.changes);
        let base = retry.max(call);
        if self.changes.len() - base < (self.slots.len() * 4).clamp(64, 1 << 17) {
            return;
        }
        let mut words = [0u64; 4];
        let mut heap;
        let seen: &mut [u64] = if self.slots.len() <= 256 {
            &mut words
        } else {
            heap = vec![0; self.slots.len().div_ceil(64)];
            &mut heap
        };
        let mut end = base;
        for i in base..self.changes.len() {
            let (slot, old) = self.changes[i];
            let word = &mut seen[slot / 64];
            let bit = 1u64 << (slot % 64);
            if *word & bit == 0 {
                *word |= bit;
                self.changes[end] = (slot, old);
                end += 1;
            }
        }
        self.changes.truncate(end);
    }

    // A successful assertion or possessive copy can overwrite a visible
    // capture, including an inactive slot below PCRE1's offset_top. Drop
    // those undo entries, so a later commit to the same slot also survives
    // the retry. Retain the first exposure of a slot and every VM register.
    // All paths created by this body have already been discarded.
    fn commit_offsets(
        &mut self,
        mark: usize,
        top: usize,
        budget: &mut usize,
    ) -> Result<(), ScanError> {
        let Some(path) = self.paths.last() else {
            return Ok(());
        };
        // A subroutine always restores the caller's capture vector.
        if !self.calls.is_empty() {
            return Ok(());
        }
        let base = mark.max(path.changes);
        let count = self.changes.len().saturating_sub(base);
        if count == 0 {
            return Ok(());
        }
        *budget = budget.checked_sub(count).ok_or(ScanError::MatchLimit)?;
        let mut visible = self.slots[top];
        let mut out = base;
        for i in base..self.changes.len() {
            let (slot, old) = self.changes[i];
            if slot == top {
                visible = visible.min(old);
            } else if (2..visible).contains(&slot) {
                continue;
            }
            self.changes[out] = (slot, old);
            out += 1;
        }
        self.changes.truncate(out);
        Ok(())
    }

    fn write(&mut self, slot: usize, value: usize) -> Result<(), ScanError> {
        if self.search || !self.paths.is_empty() || !self.calls.is_empty() {
            if self.changes.len() >= 1 << 18 {
                return Err(ScanError::MatchLimit);
            }
            self.changes.push((slot, self.slots[slot]));
        }
        self.slots[slot] = value;
        Ok(())
    }
    fn unset(&self, slot: usize, captures: &Option<AssertionCaptures<'_>>) -> bool {
        match captures {
            Some(captures) => captures.get(self, slot + 1) == usize::MAX,
            None => self.slots[slot + 1] == usize::MAX,
        }
    }
    fn close(
        &mut self,
        slot: usize,
        open: usize,
        at: usize,
        captures: &mut Option<AssertionCaptures<'_>>,
        alias_top: Option<usize>,
        budget: &mut usize,
    ) -> Result<(), ScanError> {
        if let Some(top) = alias_top {
            let old = self.slots[top];
            if slot >= old {
                *budget = budget
                    .checked_sub(slot - old)
                    .ok_or(ScanError::MatchLimit)?;
                // Log the boundary before any newly visible slots. A
                // retry before this close must also clear later writes
                // to skipped groups between the old and new boundaries.
                self.write(top, slot + 2)?;
                for gap in old..slot {
                    self.write(gap, usize::MAX)?;
                }
            }
        }
        if let Some(captures) = captures {
            let previous = self.slots[captures.top];
            if slot >= previous {
                // A later group fills intervening holes with inactive
                // offsets, even if this path is subsequently abandoned.
                *budget = budget
                    .checked_sub(slot - previous)
                    .ok_or(ScanError::MatchLimit)?;
                for group in previous / 2..slot / 2 {
                    // An enclosing capture is still open and will restore
                    // its previous offsets when the enclosing path fails.
                    if self.slots[captures.top + group] == usize::MAX {
                        captures.saved[2 * group..2 * group + 2].fill(usize::MAX);
                    }
                }
                self.write(captures.top, slot + 2)?;
            }
            self.write(captures.top + slot / 2, usize::MAX)?;
        }
        self.write(slot, self.slots[open])?;
        self.write(slot + 1, at)
    }
    // Both retries and calls retain interpreter frames. Keep the two
    // depths separately so that committing either can discard a suffix.
    fn call_depth(&self) -> usize {
        self.calls.last().map_or(0, |f| f.nesting)
    }
    fn enter_call(
        &mut self,
        resume: usize,
        end: usize,
        frames: usize,
        capture: usize,
    ) -> Result<(), ScanError> {
        let nesting = self.call_depth() + frames;
        if self.paths.len() + nesting + capture >= self.depth || self.calls.len() >= 1 << 18 {
            return Err(ScanError::RecursionLimit);
        }
        self.calls.push(CallFrame {
            resume,
            end,
            nesting,
            remaining: self.work.depth,
            paths: self.paths.len(),
            changes: self.changes.len(),
        });
        Ok(())
    }
    // PCRE1 subroutines commit their first successful path and restore
    // the caller's captures, including groups untouched by the caller.
    fn finish_call(&mut self) -> Result<usize, ScanError> {
        let frame = self.calls.pop().unwrap();
        // \K updates the overall match start outside the capture vector.
        let start = self.slots[0];
        self.work.depth = frame.remaining;
        self.undo(frame.changes);
        self.paths.truncate(frame.paths);
        if self.slots[0] != start {
            self.write(0, start)?;
        }
        Ok(frame.resume)
    }
    fn defer(&mut self, pc: usize, at: usize) -> Result<(), ScanError> {
        self.defer_at_depth(pc, at, self.work.depth)
    }
    fn defer_at_depth(&mut self, pc: usize, at: usize, remaining: usize) -> Result<(), ScanError> {
        if self.paths.len() + self.call_depth() >= self.depth || self.paths.len() >= 1 << 18 {
            return Err(ScanError::RecursionLimit);
        }
        self.paths.push(Retry {
            pc,
            at,
            changes: self.changes.len(),
            calls: self.calls.len(),
            remaining,
        });
        Ok(())
    }
    fn resume(&mut self) -> Option<(usize, usize)> {
        let path = self.paths.pop()?;
        self.calls.truncate(path.calls);
        self.work.depth = path.remaining;
        self.undo(path.changes);
        Some((path.pc, path.at))
    }
    fn undo(&mut self, base: usize) {
        while self.changes.len() > base {
            let (slot, old) = self.changes.pop().unwrap();
            self.slots[slot] = old;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn capture(pattern: &str, input: &str, groups: usize) -> Vec<usize> {
        let program = Program::compile(
            pattern,
            Flag::empty(),
            groups,
            None,
            &Settings::new(0, 0),
            &[],
            Compile::Optional,
        )
        .unwrap();
        program
            .run(input, 0, false, None, &mut Stack::new())
            .unwrap()
            .unwrap()
            .to_vec()
    }

    #[test]
    fn bounded_copies_share_code_and_charge_only_the_visited_branches() {
        let compile = |pattern, calls| {
            Program::compile(
                pattern,
                Flag::empty(),
                2,
                None,
                &Settings::new(calls, 9),
                &[],
                Compile::Direct,
            )
            .unwrap()
        };
        let short = compile(r"(a){0,4}(?(1)a|b)", 16);
        let long = compile(r"(a){0,2000}(?(1)a|b)", 16);
        assert_eq!(short.code.len(), long.code.len());
        assert_eq!(short.slots, long.slots);
        let mut state = Stack::new();
        assert_eq!(
            long.run("aaa", 0, true, None, &mut state),
            Ok(Some(&[0, 3, 1, 2][..]))
        );
        let limited = compile(r"(a){0,2000}(?(1)a|b)", 15);
        assert_eq!(
            limited.run("aaa", 0, true, None, &mut state),
            Err(ScanError::MatchLimit)
        );
    }

    #[test]
    fn work_and_depth_budgets_compete_at_recursive_calls() {
        let run = |calls, depth| {
            let program = Program::compile(
                r"(a\g<1>?b)",
                Flag::empty(),
                2,
                None,
                &Settings::new(calls, depth),
                &[],
                Compile::Optional,
            )
            .unwrap();
            program
                .run("aaabbb", 0, true, None, &mut Stack::new())
                .map(|m| m.map(Vec::from))
        };
        assert_eq!(run(11, 10), Err(ScanError::MatchLimit));
        assert_eq!(run(12, 10), Err(ScanError::RecursionLimit));
        assert_eq!(run(13, 11), Err(ScanError::MatchLimit));
        assert_eq!(run(14, 11), Ok(Some(vec![0, 6, 0, 6])));
    }

    #[test]
    fn last_empty_iteration_retains_captures() {
        assert_eq!(capture("^b(z?|c|a)*c", "bacccX", 2), [0, 3, 2, 2]);
        assert_eq!(capture("^b((c|)+)+X", "bcccX", 3), [0, 5, 4, 4, 4, 4]);
        assert_eq!(
            capture("^b((|a){10,}?)*?c", "baaaaac", 3),
            [0, 7, 5, 6, 5, 6]
        );
    }

    #[test]
    fn mandatory_empty_exits_before_retrying_an_alternative() {
        let absent = usize::MAX;
        assert_eq!(
            capture("^x((a)|()|(b)){1,}?y", "xby", 5),
            [0, 3, 1, 2, absent, absent, absent, absent, 1, 2]
        );
    }
}
