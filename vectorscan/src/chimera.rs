//! Optional hybrid matcher for captures, backreferences and lookarounds.
//! The multi-pattern front end searches literal candidates with Vectorscan.
//! Verification uses fancy-regex's Rust bytecode VM. The optional native
//! comparison suite lives in `tests/chimera/compare.py`.
//! Matches of each pattern are nonoverlapping and the merged callback stream
//! is ordered by end, start, then internal pattern index.
use crate::{CompiledDatabase, Error, Flag, Pattern, Scan, ScanMode};
use fancy_regex::{BytesMode, Regex, RegexBuilder, RuntimeError};
use std::{cmp::Reverse, collections::BinaryHeap};
mod branch_reset;
mod limits;
mod newline;
mod properties;
mod replay;
mod syntax;
use syntax::{ByteInput, Encoding};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Control {
    Continue,
    Terminate,
    SkipPattern,
}

/// Runtime failures passed to the caller's error callback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum ScanError {
    MatchLimit = 1,
    RecursionLimit = 2,
}

impl From<fancy_regex::Error> for ScanError {
    fn from(error: fancy_regex::Error) -> Self {
        match error {
            fancy_regex::Error::RuntimeError(RuntimeError::StackOverflow) => Self::RecursionLimit,
            _ => Self::MatchLimit,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Capture {
    pub flags: u32,
    pub from: u64,
    pub to: u64,
}

#[derive(Debug)]
struct Rule {
    matcher: Matcher,
    id: u32,
    single: bool,
    gated: bool,
    encoding: Encoding,
}

// A direct program runs every start itself. Keep a verifier only for
// patterns that use its search or its captures at scan time.
#[derive(Debug)]
enum Matcher {
    Direct(replay::Program),
    Verified(Verifier),
}

#[derive(Debug)]
struct Verifier {
    re: Regex,
    limits: Option<Box<limits::Limits>>,
    replay: Option<Box<replay::Program>>,
    layout: Option<branch_reset::Layout>,
}

enum Found<'a> {
    Verifier(fancy_regex::Captures<'a, str>),
    Registers(&'a [usize]),
}

impl Found<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Verifier(c) => c.len(),
            Self::Registers(slots) => slots.len() / 2,
        }
    }

    fn span(&self, i: usize) -> Option<(usize, usize)> {
        match self {
            Self::Verifier(c) => c.get(i).map(|m| (m.start(), m.end())),
            Self::Registers(slots) => {
                (slots[i * 2] != usize::MAX).then_some((slots[i * 2], slots[i * 2 + 1]))
            }
        }
    }
}

impl Rule {
    fn find<'a>(
        &self,
        input: &'a str,
        start: usize,
        ascii: bool,
        history: Option<&mut replay::History>,
        stack: &'a mut replay::Stack,
    ) -> Result<Option<Found<'a>>, ScanError> {
        let verifier = match &self.matcher {
            Matcher::Direct(program) => {
                return Ok(program
                    .run(input, start, true, history, stack)?
                    .map(Found::Registers));
            }
            Matcher::Verified(verifier) => verifier,
        };
        if let Some(program) = &verifier.replay {
            if !ascii && self.encoding != Encoding::Uncased && program.caseless_ref {
                return Ok(program
                    .run(input, start, true, history, stack)?
                    .map(Found::Registers));
            }
        }
        let result = match verifier.re.captures_from_pos(input, start) {
            Ok(result) => result,
            Err(_)
                if verifier
                    .limits
                    .as_ref()
                    .is_some_and(|l| l.missing_required_byte(&input[start..])) =>
            {
                return Ok(None)
            }
            Err(e) => {
                let error = e.into();
                return Err(verifier
                    .limits
                    .as_ref()
                    .map_or(error, |limits| limits.verifier_error(error)));
            }
        };
        if let Some(limits) = &verifier.limits {
            limits.check(input, start, result.as_ref())?;
        }
        let Some(captures) = result else {
            return Ok(None);
        };
        if let Some(program) = verifier.replay.as_ref().filter(|p| p.recheck) {
            let start = captures.get(0).unwrap().start();
            if let Some(slots) = program.run(input, start, false, history, stack)? {
                return Ok(Some(Found::Registers(slots)));
            }
        }
        Ok(Some(Found::Verifier(captures)))
    }
}

#[derive(Debug)]
pub struct Database {
    rules: Vec<Rule>,
    filter: Option<CompiledDatabase>,
    groups: bool,
}

fn validate(pattern: &str) -> Result<(), &'static str> {
    // PCRE forbids quantifiers after bare anchors and already-lazy or
    // possessive quantifiers. The underlying syntax accepts nested repeats.
    let mut escaped = false;
    let mut atom_end = 0;
    let mut class = false;
    enum Token {
        Atom,
        Anchor,
        Repeat,
        Modifier,
    }
    let mut previous = Token::Atom;
    let bytes = pattern.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if i < atom_end {
            continue;
        }
        if escaped {
            // The closing brace in e.g. \x{61} is part of an atom,
            // not a counted repeat. It may be followed by *? or ++.
            if matches!(b, b'x' | b'p' | b'P' | b'o') && bytes.get(i + 1) == Some(&b'{') {
                let end = bytes[i + 2..]
                    .iter()
                    .position(|&b| b == b'}')
                    .ok_or("Missing closing brace.")?;
                atom_end = i + 3 + end;
            }
            escaped = false;
            previous = Token::Atom;
            continue;
        }
        if b == b'\\' {
            escaped = true;
            continue;
        }
        if b == b'[' && !class {
            class = true;
        }
        if class {
            if b == b']' {
                class = false;
            }
            previous = Token::Atom;
            continue;
        }
        // Consume a real counted repeat as one token. A literal }
        // has no effect on a subsequent lazy or possessive modifier.
        let mut quantifier = matches!(b, b'?' | b'+' | b'*');
        if b == b'{' {
            if let Some(count) = syntax::interval(&pattern[i + 1..])? {
                atom_end = bytes.len() - count.tail.len();
                quantifier = true;
            }
        }
        previous = if quantifier {
            match previous {
                Token::Atom => Token::Repeat,
                Token::Repeat if matches!(b, b'?' | b'+') => Token::Modifier,
                _ => return Err("Nothing to repeat."),
            }
        } else if matches!(b, b'^' | b'$') {
            Token::Anchor
        } else {
            Token::Atom
        };
    }
    // Unknown POSIX class names are invalid PCRE, not literal brackets.
    for item in pattern.split("[:").skip(1) {
        let Some((name, _)) = item.split_once(":]") else {
            continue;
        };
        if !matches!(
            name.trim_start_matches('^'),
            "alnum"
                | "alpha"
                | "ascii"
                | "blank"
                | "cntrl"
                | "digit"
                | "graph"
                | "lower"
                | "print"
                | "punct"
                | "space"
                | "upper"
                | "word"
                | "xdigit"
        ) {
            return Err("Unknown POSIX class name.");
        }
    }
    Ok(())
}

impl Database {
    pub fn compile(
        patterns: Vec<Pattern>,
        groups: bool,
        match_limit: usize,
    ) -> Result<Self, Error> {
        Self::compile_with_limits(patterns, groups, match_limit, 0)
    }

    /// Compile with per-expression matching and recursion limits. Zero uses
    /// Chimera's defaults of ten million calls and 1,500 recursive levels.
    /// These are compatibility limits. The Rust verifier has its own stack
    /// and can take different paths from PCRE, especially on failed matches.
    pub fn compile_with_limits(
        patterns: Vec<Pattern>,
        groups: bool,
        match_limit: usize,
        recursion_limit: usize,
    ) -> Result<Self, Error> {
        if patterns.is_empty() {
            return Err(Error::HyperscanCompile(
                "No expressions provided.".into(),
                -1,
            ));
        }
        let mut rules = Vec::with_capacity(patterns.len());
        let mut triggers = Vec::new();
        let mut regex_gate = false;
        let valid = Flag::CASELESS
            | Flag::MULTILINE
            | Flag::DOTALL
            | Flag::SINGLEMATCH
            | Flag::UTF8
            | Flag::UCP;
        for (index, pattern) in patterns.into_iter().enumerate() {
            let fail = |msg: &str| Error::HyperscanCompile(msg.into(), index as i32);
            let mut flags = pattern.flags;
            if !valid.contains(flags) {
                return Err(fail("Unrecognized flag used."));
            }
            let mut settings = limits::Settings::new(match_limit, recursion_limit);
            let (input, mut lines) =
                newline::Newlines::controls(&pattern.expression, &mut flags, &mut settings)
                    .map_err(fail)?;
            let encoding = Encoding::of(flags, input);
            limits::check_size(input, flags.contains(Flag::UTF8)).map_err(fail)?;
            let mut verbs = Vec::new();
            let (source, layout, physical) = syntax::translate(
                input,
                &mut lines,
                &mut verbs,
                &mut settings,
                flags,
                encoding,
            )
            .map_err(fail)?;
            validate(&source).map_err(fail)?;
            if input.windows(4).any(|s| s == b"(?<=" || s == b"(?<!") {
                replay::validate_lookbehinds(&source, &verbs).map_err(fail)?;
            }
            // The verifier may expand whole-pattern recursion through
            // multiple linked subroutines without bound. Compile calls
            // directly to the bounded matcher after proving progress.
            let call_groups = if source.contains(r"\g<") {
                replay::recursive_groups(&source, layout.as_ref(), &verbs, &settings)
                    .map_err(fail)?
            } else {
                None
            };
            // Keep the physical capture slots for definitions, retries
            // of negative assertion conditions, and zero-count groups.
            // A verifier can drop (a){0}, shifting every later capture.
            // An ordered fixed-width rule with no reported subgroups can
            // bypass PCRE entirely. Keep this test the same for both paths.
            let fixed_width = || {
                settings.custom
                    && !settings.inline
                    && crate::info::expression_info(input, flags, crate::Ext::default()).is_ok_and(
                        |i| i.min_width > 0 && i.min_width == i.max_width && !i.unordered_matches,
                    )
            };
            // Keep explicit noncapturing branches and simple
            // lookarounds when replaying capture costs. A branch reset
            // also needs this at default limits. An aliased slot cannot
            // identify the number or order of attempted alternatives.
            // The translator inserts two openers per explicit atomic frame.
            // Study a leading frame only when the AST also proves its
            // body is a fixed sequence of scalars.
            let count_groups = (settings.custom || layout.is_some())
                && groups
                && !layout.as_ref().is_some_and(|layout| layout.references)
                && (!flags.intersects(Flag::UTF8 | Flag::UCP | Flag::CASELESS)
                    || settings.custom && layout.is_some() && !flags.contains(Flag::UCP))
                && !settings.quantified_assertions
                && (!settings.atomic_groups || source.starts_with(syntax::ATOMIC_FRAME))
                && {
                    let ahead = source.matches("(?=").count() + source.matches("(?!").count();
                    source.matches("(?").count()
                        == settings.noncapturing.len()
                            + settings.nested_frames
                            + ahead
                            + source.matches("(?<=").count()
                            + source.matches("(?<!").count()
                            + 2 * source.matches(syntax::ATOMIC_FRAME).count()
                };
            let early = if call_groups.is_none()
                && (physical > 1 || (count_groups && source.contains("(?") && !fixed_width()))
                && (replay::requires_direct_captures(&source) || count_groups)
            {
                replay::Program::compile(
                    &source,
                    flags,
                    physical,
                    layout.as_ref(),
                    &settings,
                    &verbs,
                    if count_groups {
                        replay::Compile::GroupLimits
                    } else {
                        replay::Compile::Optional
                    },
                )
                .filter(|p| p.direct)
            } else {
                None
            };
            let (re, count) = if early.is_some() {
                (None, physical)
            } else if let Some((count, _)) = call_groups {
                (None, count)
            } else {
                let adapted = syntax::prepare(&source);
                let adapted = if lines.skip_pair() {
                    std::borrow::Cow::Owned(format!(r"(?:(?<!\r)|(?!\n)|\G)(?:{adapted})"))
                } else {
                    adapted
                };
                let mut builder = RegexBuilder::new(&adapted);
                builder
                    .case_insensitive(flags.contains(Flag::CASELESS))
                    .multi_line(flags.contains(Flag::MULTILINE))
                    .dot_matches_new_line(flags.contains(Flag::DOTALL))
                    .bytes_mode(BytesMode::Unicode);
                builder.backtrack_limit(settings.calls.max(1));
                let re = builder.build().map_err(|e| fail(&e.to_string()))?;
                let count = re.captures_len();
                // The verifier can erase a zero-count capture such as
                // (a){0}. PCRE still reserves that slot in its arm and
                // in every group after the branch reset. Replay lowers
                // the unoptimized tree and verifies its physical count
                // before using the logical slot map.
                if layout.is_some() && count < physical {
                    (None, physical)
                } else {
                    (Some(re), count)
                }
            };
            if source.contains("(?(") {
                replay::check_conditions(&source, count).map_err(fail)?;
            }
            if layout.as_ref().is_some_and(|l| l.logical.len() != count) {
                return Err(fail("Unsupported branch-reset capture layout."));
            }
            let direct = re.is_none()
                || layout.as_ref().is_some_and(|l| l.references)
                || verbs
                    .iter()
                    .any(|v| !matches!(v, replay::Verb::Fail | replay::Verb::Possessive));
            let mut replay = early.or_else(|| {
                replay::Program::compile(
                    &source,
                    flags,
                    count,
                    layout.as_ref(),
                    &settings,
                    &verbs,
                    if direct {
                        replay::Compile::Direct
                    } else {
                        replay::Compile::Optional
                    },
                )
            });
            if let Some(program) = &mut replay {
                program.skip_pair = lines.skip_pair();
                if let Some((_, minimum)) = call_groups {
                    program.minimum = program.minimum.max(minimum);
                }
            }
            let matcher = match (re, replay) {
                (_, Some(program)) if program.direct => Matcher::Direct(program),
                (Some(re), replay) if !direct => {
                    let limits = if (!groups || count == 1) && fixed_width() {
                        None
                    } else {
                        limits::Limits::new(&source, flags, &settings).map(Box::new)
                    };
                    Matcher::Verified(Verifier {
                        re,
                        limits,
                        replay: replay.map(Box::new),
                        layout,
                    })
                }
                _ => return Err(fail("Unsupported direct backtracking expression.")),
            };
            // Chimera can skip the entire PCRE call, including its work
            // limit, on a regular prefilter miss. Use the same gate for
            // grouped retries whose start set alone cannot reject a miss.
            // Unsupported or vacuous filters are not required for admission.
            // Literal-only triggers below still use the pure literal compiler.
            let prefix = source
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b' ')
                .count();
            let guard_flags = (flags | Flag::PREFILTER | Flag::ALLOWEMPTY) & !Flag::SINGLEMATCH;
            let extended = matches!(&matcher, Matcher::Direct(p) if p.prefilter)
                && settings.start_opt
                && crate::info::expression_info(
                    &pattern.expression,
                    guard_flags,
                    crate::Ext::default(),
                )
                .is_ok_and(|info| info.min_width > 0);
            let gated = extended
                || settings.start_opt
                    && !(settings.custom && verbs.contains(&replay::Verb::Accept))
                    && prefix >= 3
                    && !source.contains('|')
                    && !flags.intersects(Flag::UTF8 | Flag::UCP);
            if extended {
                regex_gate = true;
                triggers.push(Pattern::new(
                    pattern.expression,
                    guard_flags | Flag::SINGLEMATCH,
                    Some(index as u32),
                ));
            } else if gated {
                let literal = &source.as_bytes()[..prefix - 1];
                triggers.push(Pattern::new(
                    literal.to_vec(),
                    flags & Flag::CASELESS | Flag::SINGLEMATCH,
                    Some(index as u32),
                ));
            }
            rules.push(Rule {
                matcher,
                id: pattern.id.unwrap_or(0),
                single: flags.contains(Flag::SINGLEMATCH),
                gated,
                encoding,
            });
        }
        let filter = if regex_gate {
            // The prefix subset is alphanumeric or spaces, hence needs no
            // regex escaping. A compiler resource limit disables all gates
            // instead of excluding matches or rejecting a valid PCRE rule.
            CompiledDatabase::compile(triggers, vec![], ScanMode::BLOCK, false).ok()
        } else if triggers.len() > 1 {
            Some(CompiledDatabase::compile(
                triggers,
                vec![],
                ScanMode::BLOCK,
                true,
            )?)
        } else {
            None
        };
        Ok(Self {
            rules,
            filter,
            groups,
        })
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Request the next match only after its predecessor has been delivered.
    /// At most one outstanding result is held per expression. Invalid UTF-8
    /// stops the scan when a UTF-8 rule requires verification. Use
    /// [`Self::scan_checked`] to distinguish this from callback termination.
    pub fn scan(
        &self,
        data: &[u8],
        on_match: impl FnMut(u32, u64, u64, &[Capture]) -> Control,
        on_error: impl FnMut(u32, ScanError) -> Control,
    ) -> Scan {
        self.scan_checked(data, on_match, on_error)
            .unwrap_or(Scan::Terminate)
    }

    /// Like [`Database::scan`], returning an error for invalid UTF-8 input
    /// when UTF-8 verification is required.
    pub fn scan_checked(
        &self,
        data: &[u8],
        mut on_match: impl FnMut(u32, u64, u64, &[Capture]) -> Control,
        mut on_error: impl FnMut(u32, ScanError) -> Control,
    ) -> Result<Scan, std::str::Utf8Error> {
        let mut enabled = vec![false; self.rules.len()];
        if let Some(db) = &self.filter {
            db.scanner().scan(data, |id, _, _, _| {
                enabled[id as usize] = true;
                Scan::Continue
            });
        }
        // Non-ASCII input may need two byte representations if the rules
        // mix caseless matching with byte-mode Unicode properties. Build each
        // at most once, and leave all-ASCII data in place.
        let ascii = data.is_ascii();
        let mut latin = None;
        let mut uncased = None;
        let mut utf8 = None;
        let mut states = Vec::with_capacity(self.rules.len());
        let mut histories = Vec::new();
        let mut stack = replay::Stack::new();
        for (i, rule) in self.rules.iter().enumerate() {
            enabled[i] |= self.filter.is_none() || !rule.gated;
            let bytes = if ascii || !enabled[i] || rule.encoding == Encoding::Utf8 {
                None
            } else if rule.encoding == Encoding::Latin1 {
                Some(&mut latin)
            } else {
                Some(&mut uncased)
            };
            if let Some(buffer) = bytes {
                buffer.get_or_insert_with(|| ByteInput::encode(data, rule.encoding));
            } else if enabled[i] && utf8.is_none() {
                utf8 = Some(std::str::from_utf8(data)?);
            }
            let mut history = usize::MAX;
            if enabled[i] {
                if let Matcher::Direct(program) = &rule.matcher {
                    if let Some(offsets) = program.assertion_history() {
                        history = histories.len();
                        histories.push(offsets);
                    }
                }
            }
            states.push(State {
                next: 0,
                groups: Vec::new(),
                history,
            });
        }
        let mut queue = BinaryHeap::new();
        let mut advance = |i: usize, queue: &mut BinaryHeap<_>, state: &mut State| {
            let rule = &self.rules[i];
            let bytes = match rule.encoding {
                Encoding::Utf8 => None,
                Encoding::Latin1 => latin.as_ref(),
                Encoding::Uncased => uncased.as_ref(),
            };
            let input = bytes.map(|b| b.text.as_str()).or(utf8).unwrap();
            if state.next > input.len() {
                return false;
            }
            let history = histories.get_mut(state.history);
            let found = match rule.find(input, state.next, ascii, history, &mut stack) {
                Ok(Some(hit)) => hit,
                Ok(None) => return false,
                Err(e) => return on_error(rule.id, e) == Control::Terminate,
            };
            let (start, end) = found.span(0).unwrap();
            let offset = |at| bytes.map_or(at, |b| b.offset(at));
            queue.push(Reverse((offset(end), offset(start), i)));
            // scanPcre restarts at the match end. A vacuous match
            // advances exactly one character. A \K assertion can place
            // the reported start beyond the end. In that case retain
            // the end if doing so still makes progress.
            let vacuous = start == end || end <= state.next;
            state.next = end.max(state.next);
            if vacuous {
                state.next = replay::next_boundary(input, state.next);
            }
            if self.groups {
                state.groups.clear();
                state.groups.extend((0..found.len()).map(|j| {
                    found
                        .span(j)
                        .map_or_else(Capture::default, |(a, b)| Capture {
                            flags: 1,
                            from: offset(a) as u64,
                            to: offset(b) as u64,
                        })
                }));
                if let (Found::Verifier(_), Matcher::Verified(verifier)) = (&found, &rule.matcher) {
                    if let Some(layout) = &verifier.layout {
                        layout.collect(&mut state.groups);
                    }
                }
                // Normally PCRE returns one past the last active group.
                // Retried conditions supply their exact count, which can
                // include trailing inactive captures.
                if state.history == usize::MAX {
                    while state.groups.last().is_some_and(|c| c.flags == 0) {
                        state.groups.pop();
                    }
                }
            }
            false
        };
        for (i, state) in states.iter_mut().enumerate() {
            if enabled[i] && advance(i, &mut queue, state) {
                return Ok(Scan::Terminate);
            }
        }
        while let Some(Reverse((end, start, i))) = queue.pop() {
            let rule = &self.rules[i];
            match on_match(rule.id, start as u64, end as u64, &states[i].groups) {
                Control::Terminate => return Ok(Scan::Terminate),
                Control::SkipPattern => continue,
                Control::Continue if rule.single => continue,
                Control::Continue => {}
            }
            if advance(i, &mut queue, &mut states[i]) {
                return Ok(Scan::Terminate);
            }
        }
        Ok(Scan::Continue)
    }
}

struct State {
    next: usize,
    groups: Vec<Capture>,
    history: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: u32, pattern: &[u8]) -> Pattern {
        Pattern::new(pattern.to_vec(), Flag::empty(), Some(id))
    }

    #[test]
    fn merges_captures_and_honors_skip() {
        let db = Database::compile(
            vec![
                rule(7, br"(?<=:)([a-z]+)-\1(?=!)"),
                rule(3, br"tag(\d+)([A-Z])?"),
                rule(1, br"absent([a-z]+)"),
            ],
            true,
            0,
        )
        .unwrap();
        let mut events = vec![];
        let status = db.scan(
            b"tag12 :ok-ok! tag3X :a-a!",
            |id, from, to, groups| {
                events.push((id, from, to, groups.to_vec()));
                if id == 3 {
                    Control::SkipPattern
                } else {
                    Control::Continue
                }
            },
            |_, e| panic!("{e:?}"),
        );
        assert!(matches!(status, Scan::Continue));
        assert_eq!(
            events.iter().map(|e| (e.0, e.1, e.2)).collect::<Vec<_>>(),
            [(3, 0, 5), (7, 7, 12), (7, 21, 24)]
        );
        let hit = |from, to| Capture { flags: 1, from, to };
        assert_eq!(events[0].3, [hit(0, 5), hit(3, 5)]);
        assert_eq!(events[1].3, [hit(7, 12), hit(7, 9)]);
    }

    #[test]
    fn binary_matches_terminate_without_captures() {
        let db = Database::compile(vec![rule(9, b"\xff(.)\\1")], false, 0).unwrap();
        let mut hits = vec![];
        let status = db.scan(
            b".\xff\0\0\xffaa",
            |id, from, to, groups| {
                assert!(groups.is_empty());
                hits.push((id, from, to));
                Control::Terminate
            },
            |_, e| panic!("{e:?}"),
        );
        assert!(matches!(status, Scan::Terminate));
        assert_eq!(hits, [(9, 1, 4)]);
    }

    #[test]
    fn backtracking_limit_calls_error_handler() {
        let db = Database::compile(vec![rule(23, br"(a+)\1b")], true, 1).unwrap();
        let mut errors = vec![];
        let status = db.scan(
            b"aaaaaaaaaaaab",
            |_, _, _, _| panic!("unexpected match"),
            |id, e| {
                errors.push((id, e));
                Control::Terminate
            },
        );
        assert!(matches!(status, Scan::Terminate));
        assert_eq!(errors, [(23, ScanError::MatchLimit)]);
    }

    fn hits(source: &[u8], flags: Flag, input: &[u8]) -> Vec<(u64, u64, Vec<Capture>)> {
        let p = Pattern::new(source.to_vec(), flags, Some(17));
        let db = Database::compile(vec![p], true, 0).unwrap();
        let mut results = vec![];
        db.scan_checked(
            input,
            |_, start, end, groups| {
                results.push((start, end, groups.to_vec()));
                Control::Continue
            },
            |_, e| panic!("{e:?}"),
        )
        .unwrap();
        results
    }

    #[test]
    fn equal_repeated_edges_keep_separate_minima_and_captures() {
        let flags = Flag::empty();
        assert!(hits(b"a+b*a+", flags, b"a").is_empty());
        let events = hits(b"(a)+(b)*(a)+", flags, b"aaa");
        let hit = |from, to| Capture { flags: 1, from, to };
        assert_eq!(
            events,
            [(
                0,
                3,
                vec![hit(0, 3), hit(1, 2), Capture::default(), hit(2, 3)]
            )]
        );
        let events = hits(b"(?:a+(?:ba+)?)+", flags, b"ababa");
        assert_eq!(events, [(0, 3, vec![hit(0, 3)]), (4, 5, vec![hit(4, 5)])]);
    }

    #[test]
    fn empty_after_nonempty_and_optional_captures() {
        let events = hits(br"(a)?(b)?", Flag::empty(), b"ba");
        assert_eq!(
            events
                .iter()
                .map(|(s, e, c)| (*s, *e, c.len()))
                .collect::<Vec<_>>(),
            [(0, 1, 3), (1, 2, 2), (2, 2, 1)]
        );
        assert_eq!(events[0].2[1], Capture::default());
        let events = hits(br"a*", Flag::UTF8, "aé".as_bytes());
        assert_eq!(
            events.iter().map(|(s, e, _)| (*s, *e)).collect::<Vec<_>>(),
            [(0, 1), (1, 1), (3, 3)]
        );
    }

    #[test]
    fn retried_negative_conditions_keep_offsets_local_to_the_rule_and_subject() {
        let rule_a = br"(a)?(?(?<!(a))a|b)";
        let db = Database::compile(
            vec![rule(1, rule_a), rule(2, br"(b)?(?(?<!(b))b|a)")],
            true,
            0,
        )
        .unwrap();
        let captures = |data: &[u8]| {
            let mut events = Vec::new();
            db.scan(
                data,
                |id, _, _, captures| {
                    events.push((id, captures.to_vec()));
                    Control::Continue
                },
                |_, e| panic!("{e:?}"),
            );
            events
        };
        let hit = |from, to| Capture { flags: 1, from, to };
        let first = captures(b"ab a");
        assert_eq!(
            first,
            [
                (1, vec![hit(0, 2), hit(0, 1)]),
                (2, vec![hit(1, 2), hit(0, 0), hit(1, 2)]),
                (1, vec![hit(3, 4), hit(0, 1), hit(3, 4)]),
            ]
        );
        let second = captures(b"a a");
        assert_eq!(
            second,
            [
                (1, vec![hit(0, 1), hit(0, 0), hit(0, 1)]),
                (1, vec![hit(2, 3), Capture::default(), hit(2, 3)]),
            ]
        );
        // The restored offsets can affect control flow even when the
        // caller has disabled capture reports.
        let db = Database::compile(vec![rule(3, br"(a)?(?(?<!(a))a|b)\2")], false, 0).unwrap();
        let mut ends = Vec::new();
        db.scan(
            b"aa",
            |_, _, to, captures| {
                assert!(captures.is_empty());
                ends.push(to);
                Control::Continue
            },
            |_, e| panic!("{e:?}"),
        );
        assert_eq!(ends, [2]);
    }

    #[test]
    fn byte_boundaries_and_unicode_modes() {
        let input: [u8; 256] = std::array::from_fn(|i| i as u8);
        let events = hits(br"(.)", Flag::DOTALL, &input);
        assert_eq!(events.len(), 256);
        for (i, (from, to, captures)) in events.into_iter().enumerate() {
            assert_eq!((from, to), (i as u64, i as u64 + 1));
            assert_eq!(captures, [Capture { flags: 1, from, to }; 2]);
        }
        assert_eq!(hits(br"\w+", Flag::UCP, b"a\xe9!")[0].1, 2);
        assert_eq!(hits(br"\w+", Flag::UTF8, "aé!".as_bytes())[0].1, 1);
        assert_eq!(
            hits(br"(*UTF)(*UCP)\w+", Flag::empty(), "aé!".as_bytes())[0].1,
            3
        );
        assert_eq!(
            hits(br"\Q.+\E\101\o{377}\xA", Flag::empty(), b".+A\xff\n")[0].1,
            5
        );
        let db = Database::compile(vec![rule(0, br"(*UTF8)(.)+")], true, 0).unwrap();
        assert!(db
            .scan_checked(b"x\xff", |_, _, _, _| panic!(), |_, _| panic!())
            .is_err());
    }

    #[test]
    fn direct_programs_keep_captures_without_a_second_matcher() {
        let db = Database::compile(
            vec![
                rule(1, br"(?i:(a))(?-i:(?1))"),
                rule(2, br"a(*ACCEPT)(?R)"),
                rule(3, br"a(?R)"),
            ],
            true,
            0,
        )
        .unwrap();
        assert!(db
            .rules
            .iter()
            .all(|rule| matches!(rule.matcher, Matcher::Direct(_))));
        let mut hits = vec![];
        db.scan(
            b"aA",
            |id, from, to, captures| {
                hits.push((id, from, to, captures.len()));
                Control::Continue
            },
            |_, err| panic!("{err:?}"),
        );
        assert_eq!(hits, [(2, 0, 1, 1), (1, 0, 2, 2)]);
        // Non-consuming recursion and references to missing groups
        // must still fail while compiling the database.
        for invalid in [
            r"(?R)",
            r"a(?R)\3",
            r"a(?R)(?(3)b|d)",
            r"(a)(?(2)b|c)",
            r"ab(((?-1)))",
            r"(?<x>(?(R)(?R)|a))(?&x)",
            r"(?<x>(?(R&x)(?1)|a))(?&x)",
        ] {
            assert!(Database::compile(vec![rule(1, invalid.as_bytes())], true, 0).is_err());
        }
    }

    #[test]
    fn whole_pattern_and_capture_calls_share_one_bounded_program() {
        let expression = br"(?<x>a(?(R)(?R)?|b))(?&x)";
        let matches = hits(expression, Flag::empty(), b"abaaa");
        assert_eq!((matches[0].0, matches[0].1), (0, 5));
        assert_eq!((matches[0].2[1].from, matches[0].2[1].to), (0, 2));
        assert!(hits(br"(?<x>a(?(R)(?R)|b))(?&x)", Flag::empty(), b"abaaa").is_empty());
    }

    #[test]
    fn a_recursion_test_can_select_a_terminating_branch() {
        for expr in [
            r"(?(R)a|(?R))",
            r"(?<x>(?(R&x)a|(?&x)))",
            r"(?<x>(?(R1)a|(?1)))",
            r"(?(DEFINE)(?<x>(?&x)))a",
        ] {
            let events = hits(expr.as_bytes(), Flag::empty(), b"a");
            assert_eq!((events[0].0, events[0].1), (0, 1), "{expr}");
        }
        for expr in [
            r"(?<x>(?(R2)a|(?1)))",
            r"(?(R)(?R)|(?R))",
            r"(?(DEFINE)(?<exit>(*ACCEPT)a))(?&exit)(?R)",
        ] {
            assert!(Database::compile(vec![rule(1, expr.as_bytes())], true, 0).is_err());
        }
    }

    #[test]
    fn recursive_subroutines_and_last_newline() {
        for expr in [
            r"\((?:[^()]++|(?R))*\)",
            r"(\((?:[^()]++|(?1))*\))",
            r"(?<par>\((?:[^()]++|(?&par))*\))",
        ] {
            let matches = hits(expr.as_bytes(), Flag::empty(), b"((x))");
            assert_eq!((matches[0].0, matches[0].1), (0, 5));
        }
        let matches = hits(br"(a)(?1)$", Flag::empty(), b"aa\n");
        assert_eq!(
            matches[0].2[1],
            Capture {
                flags: 1,
                from: 0,
                to: 1
            }
        );
    }

    #[test]
    fn subroutines_restore_the_callers_captures() {
        let pattern = br"(?<r>(a)|(b))(?&r)\k<r>";
        let found = hits(pattern, Flag::empty(), b"aba");
        let first = Capture {
            flags: 1,
            from: 0,
            to: 1,
        };
        assert_eq!(
            found[0].2,
            [
                Capture {
                    flags: 1,
                    from: 0,
                    to: 3
                },
                first,
                first
            ]
        );
        let defined = hits(br"(?(DEFINE)(?<r>(a|b)))(?&r)", Flag::empty(), b"ab");
        assert!(defined.iter().all(|(_, _, c)| c.len() == 1));
    }

    #[test]
    fn recursive_cuts_and_long_runs() {
        let input = format!("({})a", "z".repeat(100_000));
        let found = hits(
            br"(?<r>\((?:[^()]++|(?&r))*\))(*SKIP)(*F)|.",
            Flag::empty(),
            input.as_bytes(),
        );
        assert_eq!((found[0].0, found[0].1), (100_002, 100_003));
        let cut = hits(
            br"(?(DEFINE)(?<r>aa(*COMMIT)b|a))(?&r)|.",
            Flag::empty(),
            b"aaab",
        );
        assert_eq!(
            cut.iter().map(|(a, b, _)| (*a, *b)).collect::<Vec<_>>(),
            [(0, 1), (1, 4)]
        );
    }

    #[test]
    fn assertion_branches_charge_their_own_frames() {
        // Three calls suffice for a top-level assertion branch. A
        // nested group needs a fourth. A second scan at the final
        // empty offset still tries both branches and exceeds the limit.
        for (pattern, calls, depth, expected) in [
            (r"(?=a|b){2}", 3, 2, true),
            (r"(?=(?:a|b)){2}", 3, 2, false),
            (r"(?=(?:a|b)){2}", 4, 3, true),
        ] {
            let db = Database::compile_with_limits(
                vec![rule(1, pattern.as_bytes())],
                true,
                calls,
                depth,
            )
            .unwrap();
            let mut hits = Vec::new();
            let mut errors = Vec::new();
            db.scan(
                b"xxa",
                |_, from, to, _| {
                    hits.push((from, to));
                    Control::Continue
                },
                |_, error| {
                    errors.push(error);
                    Control::SkipPattern
                },
            );
            assert_eq!(hits, vec![(2, 2); usize::from(expected)]);
            assert_eq!(errors, [ScanError::MatchLimit]);
        }
    }

    #[test]
    fn failed_capture_attempts_consume_custom_limits() {
        // The first-byte and required-byte filters run before a
        // matcher entry. Once admitted, a failed arm costs work.
        for (source, data, calls, depth, expected) in [
            ("(a)(b|x)", &b"aa"[..], 2, 0, Some(ScanError::MatchLimit)),
            ("(a)(b|x)", b"aa", 0, 2, Some(ScanError::RecursionLimit)),
            ("(a)(b|x)", b"ba", 1, 0, None),
            ("(a)(ab|b)", b"aa", 1, 0, None),
            ("(a)(b|x)", b"\xffa", 1, 0, None),
            // A suffix alone cannot start an alternative made
            // nullable by a mandatory positive assertion.
            ("a?(?|(b)|(?=(?=a)a?)){2,3}x", b"xxxx", 2, 0, None),
            ("(?:(?=(?:a|b))|(?=(?=a))(a?)){2}x", b"xxxx", 0, 2, None),
        ] {
            let db =
                Database::compile_with_limits(vec![rule(1, source.as_bytes())], true, calls, depth)
                    .unwrap();
            let mut errors = Vec::new();
            db.scan_checked(
                data,
                |_, _, _, _| panic!("{source} should not match"),
                |_, error| {
                    errors.push(error);
                    Control::SkipPattern
                },
            )
            .unwrap();
            assert_eq!(errors, expected.into_iter().collect::<Vec<_>>(), "{source}");
        }
    }

    #[test]
    fn prefilter_rejects_before_verifier_limits() {
        // A literal and a regular gate can share the candidate scan. A
        // rejected rule spends no verifier calls, unlike a failed arm
        // inside a rule that the filter admitted.
        let db = Database::compile_with_limits(
            vec![rule(1, br"x|(?:(?=(.))b|()())+a"), rule(2, b"bbbb")],
            true,
            7,
            0,
        )
        .unwrap();
        for data in [b"bbbb", b"bbba"] {
            let mut hits = Vec::new();
            let mut errors = Vec::new();
            db.scan_checked(
                data,
                |id, from, to, _| {
                    hits.push((id, from, to));
                    Control::Continue
                },
                |id, error| {
                    errors.push((id, error));
                    Control::SkipPattern
                },
            )
            .unwrap();
            if data == b"bbbb" {
                assert_eq!(hits, [(2, 0, 4)]);
                assert!(errors.is_empty());
            } else {
                assert!(hits.is_empty());
                assert_eq!(errors, [(1, ScanError::MatchLimit)]);
            }
        }
    }

    #[test]
    fn committed_captures_in_ordinary_repeated_alternatives() {
        // The first failed arm cannot expose capture 1. Once capture 2
        // succeeds, a later commit can overwrite the intervening slot.
        let hit = |from, to| Capture { flags: 1, from, to };
        for (source, data, expected) in [
            (r"(?:(?=(..))x|(.))+", &b"bb"[..], Capture::default()),
            (r"(?:(?=(..))x|(.))+", b"bbb", hit(1, 3)),
            (r"(?:(?:(a)++)x|(.))+", b"baa", hit(2, 3)),
        ] {
            for calls in [0, 256] {
                let db = Database::compile(vec![rule(1, source.as_bytes())], true, calls).unwrap();
                let mut captures = Vec::new();
                db.scan_checked(
                    data,
                    |_, _, _, groups| {
                        captures.extend_from_slice(groups);
                        Control::Continue
                    },
                    |_, error| panic!("{error:?}"),
                )
                .unwrap();
                let end = data.len() as u64;
                assert_eq!(
                    captures,
                    [hit(0, end), expected, hit(end - 1, end)],
                    "{source}, {calls}"
                );
            }
        }
    }

    #[test]
    fn noncapturing_branches_do_not_shift_capture_numbers_under_limits() {
        let db =
            Database::compile_with_limits(vec![rule(1, br"(?:(ab)?)?(c)(?:x)(d)")], true, 9, 6)
                .unwrap();
        let mut captures = Vec::new();
        db.scan_checked(
            b"abcxd",
            |_, _, _, groups| {
                captures.extend_from_slice(groups);
                Control::Continue
            },
            |_, error| panic!("{error:?}"),
        )
        .unwrap();
        let hit = |from, to| Capture { flags: 1, from, to };
        assert_eq!(captures, [hit(0, 5), hit(0, 2), hit(2, 3), hit(4, 5)]);
    }

    #[test]
    fn long_possessive_loop_keeps_the_last_capture_and_restores_outer_choices() {
        let mut data = vec![b'a'; 60_000];
        data.extend_from_slice(b"bx");
        let hit = |from, to| Capture { flags: 1, from, to };
        let db =
            Database::compile_with_limits(vec![rule(1, br"((a)++c|([ab])++x)")], true, 500_000, 64)
                .unwrap();
        let mut captures = Vec::new();
        db.scan_checked(
            &data,
            |_, _, _, groups| {
                captures.extend_from_slice(groups);
                Control::Continue
            },
            |_, error| panic!("{error:?}"),
        )
        .unwrap();
        assert_eq!(
            captures,
            [
                hit(0, 60_002),
                hit(0, 60_002),
                Capture::default(),
                hit(60_000, 60_001)
            ]
        );
    }

    #[test]
    fn scalar_and_group_retry_limits_match_pcre1() {
        // Each threshold is the first successful limit, measured with
        // PCRE 8.44. The last class retry consumes a depth frame. At
        // the same point a literal or dot can use a tail call.
        for (source, data, calls, depth, matched) in [
            ("[ab]{2,}(b)+", &b"bbb"[..], 9, 5, true),
            ("b{2,}(b)+", b"bbb", 9, 4, true),
            (".{2,}(b)+", b"bbb", 9, 4, true),
            (".??(b)+", b"ab", 9, 5, true),
            ("(a)+?(b|x)", b"aaab", 15, 6, true),
            ("a*(b|x)", b"a", 4, 2, false),
            ("a*?(b|x)", b"aaax", 4, 2, true),
            ("a*(b?)c", b"aaac", 3, 2, true),
            // The continuation changes between mandatory copies, optional
            // copies and the final copy. Two loops can share that decision.
            ("(a?)+?(b)", b"aaab", 16, 11, true),
            ("(a*)+?(b)", b"aaab", 6, 5, true),
            ("([a-z]+){2}([0-9]*)", b"aa123", 8, 5, true),
            ("(ab?){2}(b)", b"aabb", 6, 5, true),
            ("((a)?){2}(b)", b"aab", 9, 8, true),
            ("((a|b)+){2}(b)", b"abab", 42, 11, true),
            ("((a*){2,3}){0,2}(b)", b"b", 21, 14, true),
            ("(([a-z]+){2}){2}", b"aaaa", 38, 10, true),
            ("(a+b?){2,4}?(b)", b"ababb", 9, 6, true),
            ("[0-9]*?(a)?b", b"12ab", 4, 3, true),
            ("[a-z]+(a){0}", b"abc", 3, 2, true),
            ("x??(((c*)a){2}|[ac])", b"xxx", 12, 5, false),
            // A noncapturing branch normally reuses the caller's frame.
            // A loop that may match empty retains it for its progress test.
            ("(?:a?)+(b)", b"aab", 11, 9, true),
            ("(?:a?){2,}(b)", b"aab", 10, 7, true),
            ("(?:a|b){1,3}(b)", b"aab", 11, 6, true),
            ("(?:a|b)*?(b)", b"aab", 11, 5, true),
            ("(?:ab)+(b)", b"ababb", 9, 3, true),
            ("(?:(a){0})*(c)", b"c", 5, 4, true),
            // A lookahead checks its own alternatives without consuming
            // input. Runs on its left can still have to backtrack.
            ("(?=(a{2}))(a+)", b"aa", 5, 3, true),
            ("(a)+(?!a)", b"aaa", 11, 8, true),
            ("(a|b)+(?=b)", b"aaa", 19, 8, false),
            ("(?=a)(b|x)", b"aaa", 5, 2, false),
            ("(?!a)(b+)", b"bbb", 4, 2, true),
            ("(?:a|b)+(?=b)", b"aaa", 19, 8, false),
            ("(?=(a+))a*(b)", b"aaab", 5, 3, true),
            ("(?=a+)(a*)", b"aaa", 4, 2, true),
            ("(?=ab)(b|a)+", b"ab", 11, 6, true),
            ("a+(?=b)", b"aaa", 8, 3, false),
            // Unbounded possessive groups reuse the last copy's depth.
            // A bounded group commits after the optional copies finish.
            ("(a)++(x)", b"aaax", 7, 2, true),
            ("(?:a)*+(x)", b"aaax", 7, 2, true),
            ("(?:a|b)++(x)", b"aaax", 8, 2, true),
            ("(?:a|b)?+(x)", b"ax", 7, 6, true),
            ("(a){2,}+(x)", b"aaax", 9, 5, true),
            ("(ab*){3,}+(x)", b"aaax", 10, 6, true),
            ("(a){2,4}+(x)", b"aaax", 12, 8, true),
            ("(a*)++(x)", b"aaax", 5, 2, true),
            ("(a*){2,}+(x)", b"aaax", 8, 6, true),
            ("([ab])++(b)", b"ab", 6, 2, false),
            ("a++(a)", b"aaa", 3, 2, false),
            ("a?+(a)", b"a", 3, 2, false),
            ("a*+(b)", b"aaab", 3, 2, true),
            (".{1,3}+(x)", b"ax", 5, 4, false),
            ("(?:a)?+(b)", b"ab", 7, 5, true),
            ("a?(?:c)?+(a)", b"a", 7, 4, false),
            ("a?(?:c)*+(a)", b"a", 8, 3, true),
            // A possessive repeat of an atomic group commits its own
            // choice even when the group's scalar cannot backtrack.
            ("(?>a)++(x)", b"aaax", 7, 2, true),
            ("(?>a)*+(x)", b"aaax", 7, 2, true),
            ("(?>a)?+(b|x)", b"ax", 8, 5, true),
            ("(?>[ab])++(a)", b"aa", 6, 2, false),
            ("(?>ab){1,3}+(x)", b"ababx", 11, 5, true),
            // A subsequent condition sees the last committed capture.
            // A zero-iteration repeat leaves its capture unset.
            ("(a)*+(?(1)x|b)", b"aaax", 7, 2, true),
            ("(a)*+(?(1)x|b)", b"b", 4, 2, true),
            ("(a|b)++(?(1)x|b)", b"abx", 8, 2, true),
            ("(ab)*+(?(1)x|b)", b"ababx", 6, 2, true),
            ("(a|ab)++(?(1)x|b)", b"abx", 6, 2, false),
            ("([ab])*+(?(1)x|b)", b"aabx", 7, 2, true),
            ("(a)*+(?(1)a|b)", b"aa", 6, 2, false),
            // A branch reset restarts logical numbering, but its arms
            // still cost distinct calls. The final one reuses a frame.
            ("(?|(a)|(b))+", b"aa", 13, 9, true),
            ("(?|(a)|(b))+", b"bb", 17, 7, true),
            ("(?|(?=(a.))a|(b))+", b"ab", 18, 8, true),
            ("(?|(a)(.)|(b))(?:c)(?|(d)|(e))", b"bce", 11, 4, true),
            ("(?|(a)|(?<=(.))b)+", b"ab", 17, 7, true),
            ("(?|(a)|(?<=(a)|bc)b)+", b"ab", 18, 7, true),
            ("(?|(?<!(x))b|(a))+", b"ab", 17, 8, true),
            ("(?|(a?)b|b())+", b"ab", 9, 6, true),
            ("(?:)(?|(a)|(b))+", b"ab", 16, 8, true),
            // An explicit noncapturing frame inside a lookbehind
            // still incurs branch entries. Top-level alternatives pay
            // only for the branches attempted.
            ("(?|(?<=(?:a|b))(c)|(b))+", b"bc", 20, 9, true),
            ("(a)|(?:(b)(?:))", b"b", 7, 3, true),
            ("(?:a|(?<=(.))b)+", b"ab", 14, 6, true),
            ("x|(?:(?=(.))b|()())+a", b"bbba", 21, 10, true),
            // Only the final capture's scalar can drop its retry.
            ("(?=a)++(a+)", b"aaa", 4, 2, true),
            ("(?=a)??(a+)", b"aaa", 4, 3, true),
            ("(?=a)+(a?)", b"a", 4, 2, true),
            ("(?!b)??(a+)", b"aaa", 4, 3, true),
            ("(?=a){2}(a+)", b"aaa", 4, 2, true),
        ] {
            for (work, stack, expected) in [
                (calls - 1, 0, Some(ScanError::MatchLimit)),
                (0, depth - 1, Some(ScanError::RecursionLimit)),
                (calls, depth, None),
            ] {
                let db = Database::compile_with_limits(
                    vec![rule(1, source.as_bytes())],
                    true,
                    work,
                    stack,
                )
                .unwrap();
                let mut errors = Vec::new();
                let mut hits = Vec::new();
                db.scan_checked(
                    data,
                    |_, start, end, _| {
                        hits.push((start, end));
                        Control::Continue
                    },
                    |_, error| {
                        errors.push(error);
                        Control::SkipPattern
                    },
                )
                .unwrap();
                let success = expected.is_none() && matched;
                assert_eq!(
                    errors,
                    expected.into_iter().collect::<Vec<_>>(),
                    "{source}, {work}, {stack}"
                );
                assert_eq!(
                    hits,
                    success
                        .then_some((0, data.len() as u64))
                        .into_iter()
                        .collect::<Vec<_>>(),
                    "{source}, {work}, {stack}"
                );
            }
        }
    }

    #[test]
    fn reset_groups_keep_byte_offsets_and_folded_start_checks_under_limits() {
        let folded = Flag::CASELESS;
        let utf8 = Flag::UTF8;
        // First successful call and depth limits in PCRE1. A folded
        // required byte can match a different spelling. A single
        // captured scalar can span several subject bytes in UTF-8.
        for (source, input, flags, calls, depth, start, last) in [
            ("(?|(a)|(b))+x", "éAaBX", folded, 18, 11, 2, (4, 5)),
            ("(?|(a)|(b))+x", "éAaBX", folded | utf8, 18, 11, 2, (4, 5)),
            ("(?|(A.)|(Ab))+X", "aλX", folded | utf8, 10, 6, 0, (0, 3)),
            ("(?|(.)|(ab))+X", "éAB🦀X", utf8, 25, 18, 0, (4, 8)),
            ("(?|([a-b]+)|(C))", "aaABB", folded, 4, 3, 0, (0, 5)),
        ] {
            for (work, stack, expected) in [
                (calls - 1, 0, Some(ScanError::MatchLimit)),
                (0, depth - 1, Some(ScanError::RecursionLimit)),
                (calls, depth, None),
            ] {
                let rule = Pattern::new(source.as_bytes().to_vec(), flags, Some(1));
                let db = Database::compile_with_limits(vec![rule], true, work, stack).unwrap();
                let mut hits = Vec::new();
                let mut errors = Vec::new();
                db.scan_checked(
                    input.as_bytes(),
                    |_, _, _, captures| {
                        hits.extend_from_slice(captures);
                        Control::Continue
                    },
                    |_, error| {
                        errors.push(error);
                        Control::SkipPattern
                    },
                )
                .unwrap();
                assert_eq!(
                    errors,
                    expected.into_iter().collect::<Vec<_>>(),
                    "{source}, {flags:?}, {work}, {stack}"
                );
                if expected.is_none() {
                    let hit = |from, to| Capture { flags: 1, from, to };
                    assert_eq!(
                        hits,
                        [hit(start, input.len() as u64), hit(last.0, last.1)],
                        "{source}"
                    );
                } else {
                    assert!(hits.is_empty(), "{source}");
                }
            }
        }
    }

    #[test]
    fn branch_reset_arms_charge_default_recursion_depth() {
        let db = Database::compile(vec![rule(1, br"(?|(a)|(b))+")], true, 0).unwrap();
        // The first alternative consumes three levels per iteration,
        // the final alternative two. Include the last failed attempt.
        for (byte, limit) in [(b'a', 499), (b'b', 748)] {
            for n in [limit, limit + 1] {
                let mut hits = Vec::new();
                let mut errors = Vec::new();
                db.scan(
                    &vec![byte; n],
                    |_, start, end, _| {
                        hits.push((start, end));
                        Control::Continue
                    },
                    |_, error| {
                        errors.push(error);
                        Control::SkipPattern
                    },
                );
                if n == limit {
                    assert_eq!(hits, [(0, n as u64)]);
                    assert!(errors.is_empty());
                } else {
                    assert!(hits.is_empty());
                    assert_eq!(errors, [ScanError::RecursionLimit]);
                }
            }
        }
    }

    #[test]
    fn work_depth_and_skip_are_independent() {
        for (calls, depth, error) in [
            (0, 4, ScanError::RecursionLimit),
            (4, 0, ScanError::MatchLimit),
        ] {
            let db = Database::compile_with_limits(
                vec![rule(1, br"((a)+)"), rule(2, br"b")],
                true,
                calls,
                depth,
            )
            .unwrap();
            let mut errors = vec![];
            let mut hits = vec![];
            let status = db.scan(
                b"aaab",
                |id, s, e, _| {
                    hits.push((id, s, e));
                    Control::Continue
                },
                |id, e| {
                    errors.push((id, e));
                    Control::SkipPattern
                },
            );
            assert!(matches!(status, Scan::Continue));
            assert_eq!(errors, [(1, error)]);
            assert_eq!(hits, [(2, 3, 4)]);
        }
        let db = Database::compile_with_limits(vec![rule(1, br"(a)+")], true, 0, 0).unwrap();
        let mut errors = vec![];
        db.scan(
            &[b'a'; 800],
            |_, _, _, _| panic!(),
            |_, e| {
                errors.push(e);
                Control::Continue
            },
        );
        assert_eq!(errors, [ScanError::RecursionLimit]);
    }
}
