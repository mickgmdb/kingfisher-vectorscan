//! PCRE1 charges attempts to enter its matcher and nesting independently.
//! A delegated DFA never enters the verifier's backtracking stack. Account
//! for the corresponding groups on its successful path, too. The verifier
//! itself still enforces its own backtracking limit on failed branches.
use super::{Flag, ScanError};
use fancy_regex::{Assertion, Captures, Expr, Regex};

pub(super) const DEFAULT_CALLS: usize = 10_000_000;
pub(super) const DEFAULT_DEPTH: usize = 1500;

// PCRE starts each expression with the caller's limits (or Chimera's
// defaults). A leading (*LIMIT_...) can only lower a value. Unlike zero
// passed by the caller, zero in the pattern is an actual zero limit.
pub(super) struct Settings {
    pub(super) calls: usize,
    pub(super) depth: usize,
    pub(super) custom: bool,
    pub(super) inline: bool,
    pub(super) start_opt: bool,
    pub(super) quantified_assertions: bool,
    pub(super) atomic_groups: bool,
    pub(super) top_alternation: bool,
    // Zero-width openers inserted to preserve nested assertions.
    pub(super) nested_frames: usize,
    pub(super) auto_possess: bool,
    // Output offset and preceding physical capture count for each
    // noncapturing opener restored for limit accounting, including (?|...).
    pub(super) noncapturing: Vec<(usize, usize)>,
}

impl Settings {
    pub(super) fn new(calls: usize, depth: usize) -> Self {
        Self {
            calls: if calls == 0 { DEFAULT_CALLS } else { calls },
            depth: if depth == 0 { DEFAULT_DEPTH } else { depth },
            custom: calls != 0 || depth != 0,
            inline: false,
            start_opt: true,
            quantified_assertions: false,
            atomic_groups: false,
            top_alternation: false,
            nested_frames: 0,
            auto_possess: true,
            noncapturing: Vec::new(),
        }
    }
    pub(super) fn apply(&mut self, control: &[u8]) -> Result<bool, &'static str> {
        let (number, limit) = if let Some(n) = control.strip_prefix(b"LIMIT_MATCH=") {
            (n, &mut self.calls)
        } else if let Some(n) = control.strip_prefix(b"LIMIT_RECURSION=") {
            (n, &mut self.depth)
        } else {
            return Ok(false);
        };
        if !number.iter().all(u8::is_ascii_digit) {
            return Err("Invalid match limit.");
        }
        let bound = std::str::from_utf8(number)
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or("Invalid match limit.")?;
        *limit = (*limit).min(bound as usize);
        self.custom = true;
        self.inline = true;
        Ok(true)
    }
}

// The PCRE1 8-bit compiler with two-byte links cannot address more
// than 65,535 bytes including the top-level BRA, KET and END. A
// counted capture duplicates its complete body, unlike a repeated
// atom, which can encode its count directly. Compute a lower bound
// on this space without expanding nested counts or emulating every
// PCRE opcode. Preserve the verifier's errors on unsupported syntax.
pub(super) fn check_size(bytes: &[u8], utf8: bool) -> Result<(), &'static str> {
    const MAX: usize = u16::MAX as usize;
    if bytes.len() <= MAX / 2 && !bytes.contains(&b'{') {
        return Ok(());
    }
    let latin;
    let source = if utf8 {
        std::str::from_utf8(bytes).map_err(|_| "Invalid UTF-8.")?
    } else {
        latin = bytes.iter().copied().map(char::from).collect::<String>();
        &latin
    };
    let Ok(tree) = Expr::parse_tree(source) else {
        return Ok(());
    };
    fn size(e: &Expr, utf8: bool) -> Result<usize, &'static str> {
        let bytes = match e {
            Expr::Empty => 0,
            Expr::Literal { val, .. } => {
                let chars = val.chars().count();
                chars.saturating_add(if utf8 { val.len() } else { chars })
            }
            Expr::Group(body) => size(body, utf8)?.saturating_add(8),
            Expr::Alt(parts) | Expr::Concat(parts) => {
                let mut n = if matches!(e, Expr::Alt(_)) {
                    parts.len().saturating_sub(1).saturating_mul(3)
                } else {
                    0
                };
                for p in parts {
                    n = n.saturating_add(size(p, utf8)?);
                }
                n
            }
            Expr::Repeat { child, lo, hi, .. } => {
                if *lo > MAX || (*hi != usize::MAX && *hi > MAX) {
                    return Err("number too big in {} quantifier");
                }
                let body = size(child, utf8)?;
                match child.as_ref() {
                    Expr::Group(_) | Expr::Concat(_) | Expr::Alt(_) | Expr::Repeat { .. } => {
                        let copies = if *hi == usize::MAX {
                            (*lo).max(1)
                        } else {
                            (*hi).max(1)
                        };
                        let optional = copies - lo;
                        // The first optional copy needs BRAZERO. Each
                        // additional copy also wraps the remaining tail.
                        body.saturating_mul(copies)
                            .saturating_add(optional)
                            .saturating_add(optional.saturating_sub(1) * 6)
                    }
                    _ => body,
                }
            }
            _ => 1,
        };
        if bytes > MAX - 7 {
            Err("regular expression is too large")
        } else {
            Ok(bytes)
        }
    }
    size(&tree.expr, utf8).map(|_| ())
}

#[derive(Debug)]
pub(super) struct Limits {
    calls: usize,
    depth: usize,
    tree: Expr,
    ambiguous_tail: Option<Box<Regex>>,
    delimiters: Option<(char, char)>,
    caseless: bool,
}

impl Limits {
    pub(super) fn new(source: &str, flags: Flag, settings: &Settings) -> Option<Self> {
        if !settings.custom && !source.contains([')', '|']) {
            return None;
        }
        let tree = Expr::parse_tree(source).ok()?.expr;
        // A failed end assertion after nested unbounded repeats can force
        // PCRE to try every partition of a run. The Rust DFA avoids doing
        // that work. Count the partitions without enumerating them.
        let ambiguous_tail = ambiguous_prefix(&tree, flags).map(Box::new);
        Some(Self {
            calls: settings.calls,
            depth: settings.depth,
            delimiters: recursive_delimiters(&tree),
            caseless: flags.contains(Flag::CASELESS),
            tree,
            ambiguous_tail,
        })
    }

    // PCRE's required-byte optimization can rule out the entire search
    // region before taking a single backtrack. Only perform this secondary
    // check on an error to avoid rescanning the suffix after every result.
    pub(super) fn missing_required_byte(&self, subject: &str) -> bool {
        let Expr::Concat(parts) = &self.tree else {
            return false;
        };
        let Some(Expr::Literal { val, casei }) = parts.last() else {
            return false;
        };
        let [b] = val.as_bytes() else {
            return false;
        };
        if *casei || self.caseless {
            subject.is_ascii() && !subject.as_bytes().iter().any(|c| c.eq_ignore_ascii_case(b))
        } else {
            !subject.as_bytes().contains(b)
        }
    }

    // The verifier can exhaust its backtracking budget before reporting
    // a successful capture. A PCRE1 greedy capture followed by its own
    // reference has already entered the group and its continuation before
    // its first retry. Respect a smaller recursion ceiling on this path.
    pub(super) fn verifier_error(&self, error: ScanError) -> ScanError {
        if error == ScanError::MatchLimit && self.depth < 3 && self.calls > self.depth + 1 {
            if let Expr::Concat(parts) = &self.tree {
                if let [Expr::Group(inner), Expr::Backref { group: 1, .. }] = parts.as_slice() {
                    if matches!(inner.as_ref(),Expr::Repeat{lo,hi,greedy:true,..} if lo!=hi) {
                        return ScanError::RecursionLimit;
                    }
                }
            }
        }
        error
    }

    pub(super) fn check(
        &self,
        input: &str,
        at: usize,
        captures: Option<&Captures<'_, str>>,
    ) -> Result<(), ScanError> {
        let mut budget = Budget {
            calls: self.calls,
            depth: self.depth,
        };
        // A failed attempt does not carry its call count into the next
        // starting position. Only inspect the run before the first match.
        if let Some(probe) = &self.ambiguous_tail {
            let stop = captures.map_or(input.len(), |c| c.get(0).unwrap().start());
            if at < stop {
                if let Ok(Some(run)) = probe.find_from_pos(input, at) {
                    if run.start() < stop {
                        let n = run.as_str().chars().count();
                        budget.failed_partition(n)?;
                        budget = Budget {
                            calls: self.calls,
                            depth: self.depth,
                        };
                    }
                }
            }
        }
        let Some(captures) = captures else {
            return Ok(());
        };
        budget.charge(2, 1)?;
        let m = captures.get(0).unwrap();
        if let Some((open, close)) = self.delimiters {
            // Each live recursive branch retains a repeat, its choice, and
            // the subroutine call. Return their depth (but never their call
            // count) when the corresponding closing delimiter is consumed.
            let remaining = budget.depth;
            for ch in m.as_str().chars() {
                if ch == open {
                    budget.charge(3, 3)?;
                } else if ch == close {
                    budget.depth = (budget.depth + 3).min(remaining);
                }
            }
        }
        let mut path = Path {
            input,
            captures,
            group: 1,
            budget,
        };
        path.walk(&self.tree, m.start(), m.end(), Tail::End)
    }
}

// Recognize a recursive group whose alternatives are a run excluding both
// delimiters and a call to that same group. Delimiters in an ordinary class
// or in non-recursive text must not consume recursion budget.
fn recursive_delimiters(tree: &Expr) -> Option<(char, char)> {
    let (group, body) = if let Expr::Group(inner) = tree {
        (1, inner.as_ref())
    } else {
        (0, tree)
    };
    let Expr::Concat(parts) = body else {
        return None;
    };
    let [Expr::Literal { val: open, .. }, Expr::Repeat { child, .. }, Expr::Literal { val: close, .. }] =
        parts.as_slice()
    else {
        return None;
    };
    let Expr::Alt(arms) = child.as_ref() else {
        return None;
    };
    let [run, Expr::SubroutineCall(id)] = arms.as_slice() else {
        return None;
    };
    if group != *id || open == close {
        return None;
    }
    let run = if let Expr::AtomicGroup(e) = run {
        e.as_ref()
    } else {
        run
    };
    let run = if let Expr::Repeat { child, .. } = run {
        child.as_ref()
    } else {
        run
    };
    let Expr::Delegate { inner, .. } = run else {
        return None;
    };
    if *inner != format!("[^{open}{close}]") {
        return None;
    }
    Some((open.parse().ok()?, close.parse().ok()?))
}

fn ambiguous_prefix(tree: &Expr, flags: Flag) -> Option<Regex> {
    let Expr::Concat(parts) = tree else {
        return None;
    };
    let [head @ .., Expr::Repeat {
        child,
        lo: 1,
        hi: usize::MAX,
        greedy: true,
    }, Expr::Assertion(Assertion::EndText | Assertion::EndTextIgnoreTrailingNewlines { .. })] =
        parts.as_slice()
    else {
        return None;
    };
    if !head
        .iter()
        .all(|a| matches!(a, Expr::Assertion(Assertion::StartText)))
    {
        return None;
    }
    let Expr::Group(inner) = child.as_ref() else {
        return None;
    };
    let Expr::Repeat {
        child,
        lo: 1,
        hi: usize::MAX,
        greedy: true,
    } = inner.as_ref()
    else {
        return None;
    };
    if !matches!(
        **child,
        Expr::Literal { .. } | Expr::Any { .. } | Expr::Delegate { .. }
    ) {
        return None;
    }
    let mut source = String::new();
    if !head.is_empty() {
        source.push_str(r"\A");
    }
    inner.to_str(&mut source, 0);
    fancy_regex::RegexBuilder::new(&source)
        .case_insensitive(flags.contains(Flag::CASELESS))
        .dot_matches_new_line(flags.contains(Flag::DOTALL))
        .build()
        .ok()
}

#[derive(Clone, Copy)]
enum Tail {
    End,
    Backref,
    AnotherGroup,
    AnotherIteration,
}

pub(super) struct Budget {
    pub(super) calls: usize,
    pub(super) depth: usize,
}
impl Budget {
    // PCRE tries the longest body first in (atom+)+$. A nested attempt
    // with r units left costs 4 * 2^r - 2 calls and reaches 2*r+2
    // frames. Skip whole subtrees, descending only where depth could
    // run out before work. Never enumerate the exponential search.
    fn failed_partition(&mut self, mut n: usize) -> Result<(), ScanError> {
        fn cost(n: usize) -> usize {
            if n >= usize::BITS as usize - 2 {
                usize::MAX
            } else {
                4usize << n
            }
        }
        fn depth(n: usize) -> usize {
            n.saturating_add(1).saturating_mul(2)
        }
        self.charge(1, 0)?;
        'group: loop {
            if self.depth >= depth(n) {
                return self.charge(cost(n).saturating_sub(2), 0);
            }
            self.charge(2, 2)?;
            let units = n;
            for r in 0..units {
                if r + 1 == units {
                    // The final continuation is a tail call of the body.
                    self.depth += 1;
                }
                if self.depth <= depth(r) {
                    self.charge(1, 1)?;
                    n = r;
                    continue 'group;
                }
                // Include the continuation and the trailing assertion.
                self.charge(cost(r), 0)?;
            }
            return Ok(());
        }
    }

    pub(super) fn charge(&mut self, calls: usize, depth: usize) -> Result<(), ScanError> {
        if self.calls < calls && (self.depth >= depth || self.calls <= self.depth) {
            return Err(ScanError::MatchLimit);
        }
        if self.depth < depth {
            return Err(ScanError::RecursionLimit);
        }
        self.calls -= calls;
        self.depth -= depth;
        Ok(())
    }
}

struct Path<'a, 't> {
    input: &'t str,
    captures: &'a Captures<'t, str>,
    group: usize,
    budget: Budget,
}
impl Path<'_, '_> {
    fn walk(
        &mut self,
        expr: &Expr,
        mut start: usize,
        end: usize,
        tail: Tail,
    ) -> Result<(), ScanError> {
        match expr {
            Expr::Concat(parts) => {
                for (i, part) in parts.iter().enumerate() {
                    let next = match parts.get(i + 1) {
                        None => tail,
                        Some(Expr::Backref { .. }) => Tail::Backref,
                        Some(next) if same_repeated_unit(part, next) => Tail::AnotherGroup,
                        _ => Tail::End,
                    };
                    let group = self.group;
                    self.walk(part, start, end, next)?;
                    if let Some(c) = self.captures.get(group).filter(|_| group < self.group) {
                        start = c.end();
                    } else if let Expr::Literal { val, .. } = part {
                        start = start.saturating_add(val.len()).min(end);
                    }
                }
            }
            Expr::Group(inner) => {
                let matched = self.captures.get(self.group);
                self.group += 1;
                if let Some(c) = matched {
                    self.budget.charge(1, 1)?;
                    self.walk(inner, c.start(), c.end(), tail)?;
                } else {
                    self.group += groups(inner);
                }
            }
            Expr::LookAround(inner, _) | Expr::AtomicGroup(inner) => {
                let depth = self.budget.depth;
                self.budget.charge(1, 1)?;
                self.walk(inner, start, end, Tail::End)?;
                self.budget.depth = depth;
            }
            Expr::Alt(parts) => {
                // Captures identify which alternative was taken. The other
                // alternatives still reserve their capture indices.
                for part in parts {
                    let count = groups(part);
                    if (self.group..self.group + count).any(|i| self.captures.get(i).is_some()) {
                        self.walk(part, start, end, tail)?;
                    } else {
                        self.group += count;
                    }
                }
            }
            Expr::Repeat {
                child,
                hi: usize::MAX,
                greedy: true,
                ..
            } if matches!(**child, Expr::Concat(_)) && width(child).is_some() => {
                // A non-capturing group has no saved offsets and PCRE can
                // tail-call the next iteration. Charge one live frame per
                // consumed copy and a separate call for each continuation.
                if let Some(s) = self.input.get(start..end) {
                    let n = s
                        .chars()
                        .count()
                        .checked_div(width(child).unwrap())
                        .unwrap_or(0);
                    // The tail call and the continuation cost two calls
                    // per live frame. Stop at the first unavailable frame
                    // to resolve simultaneous work and depth ceilings.
                    let available = n.min(self.budget.depth);
                    self.budget.charge(available.saturating_mul(2), available)?;
                    if available < n {
                        self.budget.charge(1, 0)?;
                        self.budget.charge(1, 1)?;
                    } else {
                        self.budget.charge(2, 0)?;
                    }
                }
                self.group += groups(child);
            }
            Expr::Repeat {
                child,
                lo,
                hi,
                greedy,
            } if matches!(**child, Expr::Group(_)) => {
                if *lo == 0 {
                    self.budget.charge(1, 1)?;
                }
                let Some(last) = self.captures.get(self.group) else {
                    if *lo == 0 && *greedy {
                        // A greedy optional group tries its body first.
                        self.budget.charge(1, 1)?;
                    }
                    self.group += groups(child);
                    return Ok(());
                };
                let unbounded = *hi == usize::MAX;
                // A greedy repeat of a group containing another repeated
                // capture, e.g. ((ab)*)+, retains the inner capture even
                // when the last outer iteration is empty. Account for the
                // entire inner run before trying the next outer iteration.
                if unbounded && *greedy {
                    if let Expr::Group(inner) = child.as_ref() {
                        if let Expr::Repeat {
                            child: unit,
                            lo: min @ (0 | 1),
                            hi: usize::MAX,
                            greedy: true,
                        } = inner.as_ref()
                        {
                            if matches!(unit.as_ref(), Expr::Group(_))
                                && groups(unit) == 1
                                && width(unit).is_some_and(|n| n > 0)
                                && self.captures.get(self.group + 1).is_some_and(|m| {
                                    m.start() >= start
                                        && m.start() < m.end()
                                        && m.end() == last.end()
                                })
                            {
                                self.group += 1;
                                self.budget.charge(1, 1)?;
                                self.walk(inner, start, last.end(), Tail::AnotherIteration)?;
                                // Unwind the failed inner retry and enter
                                // the outer continuation. An optional body
                                // needs its own extra frame on empty input.
                                self.budget.charge(2, 0)?;
                                self.budget.charge(1, 1)?;
                                return self.budget.charge(1, usize::from(*min == 0));
                            }
                        }
                    }
                }
                // PCRE keeps the last capture of a repeated group. Earlier
                // copies of a fixed-width capture have the same character
                // width and each adds one group and one continuation.
                let alternatives = match child.as_ref() {
                    Expr::Group(inner) => match inner.as_ref() {
                        Expr::Alt(parts) => Some(parts),
                        _ => None,
                    },
                    _ => None,
                };
                // Even a variable-width alternation can have an unambiguous
                // run of consecutive first-arm literals.
                let repeated_first = || {
                    let Expr::Literal { val, casei: false } = alternatives?.first()? else {
                        return None;
                    };
                    if val.is_empty() {
                        return None;
                    }
                    let run = self.input.get(start..last.end())?;
                    (last.as_str() == val
                        && run
                            .as_bytes()
                            .chunks(val.len())
                            .all(|part| part == val.as_bytes()))
                    .then(|| val.chars().count())
                };
                if let Some(width) = width(child).or_else(repeated_first) {
                    if width != 0 && start < last.start() && self.input.is_char_boundary(start) {
                        let previous = (self.input[start..last.start()].chars().count() / width)
                            .min(hi.saturating_sub(1));
                        let n = previous.saturating_mul(1 + usize::from(unbounded));
                        self.budget.charge(n, n)?;
                    }
                }
                self.walk(
                    child,
                    last.start(),
                    last.end(),
                    if unbounded {
                        Tail::AnotherIteration
                    } else {
                        tail
                    },
                )?;
                if unbounded && *greedy && last.start() != last.end() {
                    // Re-enter the group, try another iteration, then
                    // backtrack to the continuation on exhaustion.
                    let backref = matches!(tail, Tail::Backref) && width(child).is_some();
                    if backref {
                        // Greedy repetition consumes the reference's unit,
                        // then tries a shorter run after the reference fails.
                        self.budget.charge(2, 2)?;
                    }
                    self.budget.charge(3, 2)?;
                    self.budget.charge(
                        usize::from(backref)
                            + alternatives.map_or(0, |arms| arms.len().saturating_sub(1)),
                        0,
                    )?;
                }
            }
            Expr::Repeat {
                child,
                lo,
                hi,
                greedy,
            } if lo != hi => {
                match tail {
                    Tail::AnotherIteration => {
                        self.budget
                            .charge(1, usize::from(end.saturating_sub(start) > *lo))?;
                    }
                    Tail::Backref | Tail::AnotherGroup if *greedy => {
                        let extra = match child.as_ref() {
                            Expr::Literal { val, .. } if !val.is_empty() => {
                                input_repeats(&self.input[end..], val)
                            }
                            Expr::Delegate { .. } | Expr::Any { .. }
                                if matches!(tail, Tail::Backref) =>
                            {
                                self.input.get(start..end).map_or(0, |s| s.chars().count())
                            }
                            _ => 0,
                        }
                        .min(hi - lo);
                        self.budget.charge(1, 1)?;
                        if matches!(tail, Tail::AnotherGroup) && extra > 0 {
                            let depth = self.budget.depth;
                            self.budget.charge(1, 1)?;
                            self.budget.depth = depth;
                            self.budget.charge(extra.saturating_mul(2) - 1, 0)?;
                        } else {
                            self.budget.charge(extra, 0)?;
                        }
                    }
                    Tail::Backref => {
                        let n = self
                            .input
                            .get(start..end)
                            .map_or(0, |s| s.chars().count())
                            .saturating_sub(*lo);
                        self.budget.charge(n + 1, 1)?;
                    }
                    _ => {}
                }
                if !matches!(
                    **child,
                    Expr::Any { .. } | Expr::Literal { .. } | Expr::Delegate { .. }
                ) {
                    self.walk(child, start, end, tail)?;
                }
            }
            _ => {
                for child in expr.children_iter() {
                    self.walk(child, start, end, tail)?;
                }
            }
        }
        Ok(())
    }
}

fn same_repeated_unit(left: &Expr, right: &Expr) -> bool {
    let (Expr::Group(left), Expr::Group(right)) = (left, right) else {
        return false;
    };
    let (Expr::Repeat { child: a, .. }, Expr::Repeat { child: b, .. }) =
        (left.as_ref(), right.as_ref())
    else {
        return false;
    };
    a == b
}

fn input_repeats(mut text: &str, unit: &str) -> usize {
    let mut n = 0;
    while let Some(rest) = text.strip_prefix(unit) {
        n += 1;
        text = rest;
    }
    n
}
fn groups(expr: &Expr) -> usize {
    usize::from(matches!(expr, Expr::Group(_))) + expr.children_iter().map(groups).sum::<usize>()
}
fn width(expr: &Expr) -> Option<usize> {
    match expr {
        Expr::Literal { val, .. } => Some(val.chars().count()),
        Expr::Delegate { .. } | Expr::Any { .. } => Some(1),
        Expr::Group(inner) => width(inner),
        Expr::Concat(parts) => parts
            .iter()
            .try_fold(0usize, |n, p| n.checked_add(width(p)?)),
        Expr::Alt(parts) => {
            let n = width(parts.first()?)?;
            parts.iter().all(|p| width(p) == Some(n)).then_some(n)
        }
        Expr::Repeat { lo, hi, child, .. } if lo == hi => width(child)?.checked_mul(*lo),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failed_partitions_respect_both_limits() {
        let check = |n, calls, depth| Budget { calls, depth }.failed_partition(n);
        assert_eq!(check(5, 126, 12), Err(ScanError::MatchLimit));
        assert_eq!(check(5, 127, 12), Ok(()));
        assert_eq!(check(5, 27, 8), Err(ScanError::MatchLimit));
        assert_eq!(check(5, 28, 8), Err(ScanError::RecursionLimit));
        assert_eq!(
            check(usize::MAX, DEFAULT_CALLS, DEFAULT_DEPTH),
            Err(ScanError::MatchLimit)
        );
    }

    #[test]
    fn pcre_link_and_repeat_limits() {
        assert!(check_size(b"(a){6552}", false).is_ok());
        assert!(check_size(b"(a){6553}", false).is_err());
        assert!(check_size(b"a{65535}", false).is_ok());
        assert!(check_size(b"a{65536}", false).is_err());
        assert!(check_size(br"(((abc|D){0,19}){7}){1,26}", true).is_err());
    }
}
