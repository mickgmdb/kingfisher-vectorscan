//! Adapt PCRE1's independent UTF-8 and UCP flags and numeric escape syntax.
//! In byte mode each byte maps to one Latin-1 scalar, so even expressions
//! delegated by the verifier operate at every byte boundary.
use super::branch_reset::{Layout, Link, Numbering, Reset};
use super::newline::Newlines;
use super::properties::{class_body, property, recognized, unicode_posix};
use super::replay::Verb;
use crate::Flag;
use std::{
    collections::{HashMap, HashSet},
    fmt::Write,
};

// Keep explicit atomic groups distinct from possessive repeats. The
// extra zero-width scalar is also recognized by the capture study.
pub(super) const ATOMIC_FRAME: &str = "(?>(?:.{0})";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Encoding {
    Utf8,
    Latin1,
    // Non-ASCII literals in ordinary byte mode should never case-fold.
    Uncased,
}
impl Encoding {
    pub(super) fn of(flags: Flag, input: &[u8]) -> Self {
        if flags.contains(Flag::UTF8) {
            Self::Utf8
        } else if !flags.contains(Flag::UCP)
            && !input.windows(2).any(|w| w == br"\p" || w == br"\P")
            && (flags.contains(Flag::CASELESS) || input.windows(3).any(|w| w == b"(?i"))
        {
            Self::Uncased
        } else {
            Self::Latin1
        }
    }

    fn scalar(self, b: u8) -> char {
        if self == Self::Uncased && !b.is_ascii() {
            char::from_u32(0xe000 + u32::from(b)).unwrap()
        } else {
            char::from(b)
        }
    }
}

pub(super) struct ByteInput {
    pub(super) text: String,
    expanded: Vec<usize>,
    extra: usize,
}

impl ByteInput {
    pub(super) fn encode(data: &[u8], encoding: Encoding) -> Self {
        let mut text = String::with_capacity(data.len());
        let mut expanded = Vec::new();
        for &b in data {
            if !b.is_ascii() {
                expanded.push(text.len());
            }
            text.push(encoding.scalar(b));
        }
        Self {
            text,
            expanded,
            extra: encoding.scalar(128).len_utf8() - 1,
        }
    }
    pub(super) fn offset(&self, at: usize) -> usize {
        at - self.extra * self.expanded.partition_point(|&p| p < at)
    }
}

// PCRE1's extended grapheme rules predate regional-indicator pairs
// and emoji ZWJ sequences. A run of regional indicators is a single
// cluster, while ZWJ is an extender. CR/LF and controls are isolated.
// The Hangul branches consume the maximal syllable before any marks.
// Make the whole cluster atomic, so \X cannot give a mark back.
// The Unicode 7 control set also includes unassigned code points
// reserved for formatting and tags. Extenders changed membership in
// later versions. Neither set participates in caseless matching.
const GRAPHEME: &str = concat!(
    r"(?-i:(?>\r\n|",
    r"[\x00-\x1f\x7f-\x9f\xad\x{600}-\x{605}\x{61c}\x{6dd}\x{70f}\x{180e}\x{200b}",
    r"\x{200e}-\x{200f}\x{2028}-\x{202e}\x{2060}-\x{206f}\x{feff}\x{fff0}-\x{fffb}",
    r"\x{110bd}\x{1bca0}-\x{1bca3}\x{1d173}-\x{1d17a}\x{e0000}-\x{e00ff}\x{e01f0}-\x{e0fff}]|",
    r"\p{GCB=Regional_Indicator}+|",
    r"(?:\p{GCB=L}*(?:\p{GCB=LV}|[\x{1160}-\x{11a7}\x{d7b0}-\x{d7c6}])",
    r"[\x{1160}-\x{11a7}\x{d7b0}-\x{d7c6}]*\p{GCB=T}*|",
    r"\p{GCB=L}*\p{GCB=LVT}\p{GCB=T}*|\p{GCB=L}+|\p{GCB=T}+|[\x00-\x{10ffff}])",
    r"[[[\x{200d}\p{GCB=SpacingMark}\p{GCB=Extend}\x{19b5}-\x{19b7}\x{19ba}\x{1cf2}\x{1cf3}]",
    r"&&\p{Age=7.0}]--[\x{1885}-\x{1886}\x{e0020}-\x{e007f}]]*))"
);

fn add_class(out: &mut String, body: &str, negated: bool, inside: bool) {
    if !inside {
        out.push_str("(?-i:");
    }
    out.push('[');
    if negated {
        out.push('^');
    }
    out.push_str(body);
    out.push(']');
    if !inside {
        out.push(')');
    }
}

// Unicode properties in 8-bit mode do not enable Unicode case folding
// of high byte literals. Only the ASCII range can fold in that mode.
fn literal(
    out: &mut String,
    value: u32,
    encoding: Encoding,
    caseless: bool,
    class: bool,
    fold_class: &mut bool,
) -> Result<(), &'static str> {
    if class {
        *fold_class |= value < 128 && (value as u8).is_ascii_alphabetic()
            || encoding == Encoding::Utf8 && value >= 128;
    } else if encoding == Encoding::Utf8 && caseless && value >= 0xc0 {
        let c = char::from_u32(value).ok_or("Invalid Unicode escape.")?;
        out.push_str("(?-i:[");
        numeric(out, value, encoding)?;
        for other in crate::rust::case_equivalents(c, c) {
            numeric(out, other as u32, encoding)?;
        }
        out.push_str("])");
        return Ok(());
    } else if encoding == Encoding::Latin1 && caseless && value >= 128 {
        out.push_str("(?-i:");
        numeric(out, value, encoding)?;
        out.push(')');
        return Ok(());
    }
    numeric(out, value, encoding)
}

fn numeric(out: &mut String, n: u32, encoding: Encoding) -> Result<(), &'static str> {
    let c = if encoding == Encoding::Utf8 {
        char::from_u32(n).ok_or("Invalid Unicode escape.")?
    } else {
        encoding.scalar(u8::try_from(n).map_err(|_| "Character value exceeds byte range.")?)
    };
    write!(out, r"\x{{{:x}}}", c as u32).unwrap();
    Ok(())
}

fn check_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty()
        || name.len() > 32
        || name.as_bytes()[0].is_ascii_digit()
        || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
    {
        return Err("Invalid capture name.");
    }
    Ok(())
}

// PCRE1 uses two-byte capture numbers. Reject implausible targets before
// the verifier can allocate analysis tables indexed by a supplied number.
fn check_reference(name: &str, call: bool) -> Result<(), &'static str> {
    let number = name.strip_prefix(['+', '-']).unwrap_or(name);
    if !number.starts_with(|c: char| c.is_ascii_digit()) {
        return check_name(name);
    }
    let n = number
        .parse::<u16>()
        .map_err(|_| "Invalid capture number.")?;
    if n == 0 && (!call || number != name) || !call && name.starts_with('+') {
        return Err("Invalid capture number.");
    }
    Ok(())
}

// PCRE's recursion and subroutine spellings share the verifier's \g<...>
// representation. Resolve an explicit call only if it consumes the whole
// parenthesized token, to leave ordinary modifiers and assertions intact.
fn subroutine(rest: &str) -> Option<(&str, &str, bool)> {
    let rest = rest.strip_prefix('?')?;
    if let Some(tail) = rest.strip_prefix("R)") {
        return Some(("0", tail, false));
    }
    let named = rest.strip_prefix('&').or_else(|| rest.strip_prefix("P>"));
    let target = named.unwrap_or(rest);
    if named.is_none() && !target.starts_with(|c: char| c.is_ascii_digit() || c == '-' || c == '+')
    {
        return None;
    }
    let (name, tail) = target.split_once(')')?;
    if named.is_none()
        && !name
            .strip_prefix(['+', '-'])
            .unwrap_or(name)
            .bytes()
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some((name, tail, named.is_some()))
}

// Apply case closure only to explicit literals and ranges. Class
// shorthands and properties were inserted as separate bracketed sets.
// For example, [\wA] cannot acquire Kelvin sign by folding the k in
// ASCII \w, and byte-mode UCP cannot fold a high-byte literal.
enum ClassFold {
    Delegate,
    Include(String),
}

fn close_literals(body: &str, encoding: Encoding) -> Option<ClassFold> {
    use regex_syntax::ast::{parse::Parser, Ast, ClassSet, ClassSetItem};
    use regex_syntax::hir::{ClassUnicode, ClassUnicodeRange};
    let Ast::ClassBracketed(ref class) = Parser::new().parse(body).ok()? else {
        return None;
    };
    let ClassSet::Item(item) = &class.kind else {
        return None;
    };
    // A caseless scalar at a continuation byte uses a code-point
    // comparison, even if it has no other case. Preserve the caseless
    // opcode here. Both Unicode tables agree throughout this range.
    if encoding == Encoding::Utf8 && matches!(item, ClassSetItem::Literal(l) if (l.c as u32) < 0xc0)
    {
        return Some(ClassFold::Delegate);
    }
    let items = match item {
        ClassSetItem::Union(set) => set.items.as_slice(),
        _ => std::slice::from_ref(item),
    };
    let mut literal = ClassUnicode::empty();
    for item in items {
        let (start, mut end) = match item {
            ClassSetItem::Literal(l) => (l.c, l.c),
            ClassSetItem::Range(r) => (r.start.c, r.end.c),
            _ => continue,
        };
        if encoding != Encoding::Utf8 {
            end = end.min('\x7f');
        }
        if start <= end {
            literal.push(ClassUnicodeRange::new(start, end));
        }
    }
    let mut extra = ClassUnicode::new(literal.iter().flat_map(|range| {
        crate::rust::case_equivalents(range.start(), range.end())
            .filter(|c| encoding == Encoding::Utf8 || c.is_ascii())
            .map(|c| ClassUnicodeRange::new(c, c))
    }));
    extra.difference(&literal);
    let mut additions = String::new();
    for range in extra.iter() {
        write!(additions, r"\x{{{:x}}}", range.start() as u32).unwrap();
        if range.start() != range.end() {
            write!(additions, r"-\x{{{:x}}}", range.end() as u32).unwrap();
        }
    }
    Some(ClassFold::Include(additions))
}

// An invocation always inherits its definition's flags. Leave calls in the
// instruction stream to execute the original code and restore its captures.
fn call<'a>(
    out: &mut String,
    map: &mut Option<Numbering<'a>>,
    name: &'a str,
    groups: usize,
) -> Result<(), &'static str> {
    check_reference(name, true)?;
    if let Some(map) = map {
        map.link(out, name, groups, Link::Call);
    } else if let Some(n) = name.strip_prefix('-').and_then(|s| s.parse::<usize>().ok()) {
        if n == 0 || n > groups {
            return Err("Invalid relative subroutine call.");
        }
        write!(out, r"\g<{}>", groups + 1 - n).unwrap();
    } else {
        write!(out, r"\g<{name}>").unwrap();
    }
    Ok(())
}

fn word_boundary(out: &mut String, ucp: bool, positive: bool) {
    let word = format!("(?-i:[{}])", class_body('w', ucp));
    let (left, right) = if positive { ('!', '=') } else { ('=', '!') };
    write!(
        out,
        "(?:(?<={word})(?{left}{word})|(?<!{word})(?{right}{word}))"
    )
    .unwrap();
}

pub(super) struct Interval<'a> {
    lo: u16,
    hi: Option<u16>,
    pub(super) tail: &'a str,
}

// A counted repeat needs contiguous digits even in extended mode.
// The caller has already read the opening brace.
pub(super) fn interval(rest: &str) -> Result<Option<Interval<'_>>, &'static str> {
    let digits = rest
        .bytes()
        .take_while(|b| b.is_ascii_digit() || *b == b',')
        .count();
    let Some(tail) = rest[digits..].strip_prefix('}') else {
        return Ok(None);
    };
    let body = &rest[..digits];
    let (lo, hi) = body.split_once(',').unwrap_or((body, body));
    if lo.is_empty() || hi.contains(',') {
        return Ok(None);
    }
    let number = |s: &str| s.parse::<u16>().map_err(|_| "Repetition count too large.");
    let lo = number(lo)?;
    let hi = (!hi.is_empty()).then(|| number(hi)).transpose()?;
    if hi.is_some_and(|hi| hi < lo) {
        return Err("Reversed repetition bounds.");
    }
    Ok(Some(Interval { lo, hi, tail }))
}

enum LookRepeat {
    Never,
    Required,
    Optional,
    Lazy,
    Possessive,
}

impl LookRepeat {
    // A zero-count atom makes the assertion a repeatable expression
    // for the verifier without consuming input or changing captures.
    fn wrapper(self) -> (&'static str, &'static str) {
        match self {
            Self::Required => ("(?:", ".{0})"),
            Self::Never => ("(?:", ".{0}){0}"),
            Self::Optional => ("(?:", ".{0})?"),
            Self::Lazy => ("(?:", ".{0})??"),
            // A possessive choice is greedy even in (?U) mode.
            Self::Possessive => ("(?>", "|)"),
        }
    }
}

// Whitespace and comments can separate a quantifier from its
// modifier. Parenthesized comments are active even outside /x.
fn after_trivia(
    mut s: &str,
    extended: bool,
    lines: Newlines,
    encoding: Encoding,
) -> Result<&str, &'static str> {
    loop {
        if extended {
            s = s.trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
            if let Some(comment) = s.strip_prefix('#') {
                s = lines.after_comment(comment, encoding);
                continue;
            }
        }
        let Some(comment) = s.strip_prefix("(?#") else {
            return Ok(s);
        };
        s = comment.split_once(')').ok_or("Unclosed comment.")?.1;
    }
}

fn repeat_modifier(
    tail: &str,
    extended: bool,
    lines: Newlines,
    encoding: Encoding,
) -> Result<(LookRepeat, &str), &'static str> {
    let skip = |s| after_trivia(s, extended, lines, encoding);
    let tail = skip(tail)?;
    let (optional, tail) = if let Some(tail) = tail.strip_prefix('?') {
        (LookRepeat::Lazy, skip(tail)?)
    } else if let Some(tail) = tail.strip_prefix('+') {
        (LookRepeat::Possessive, skip(tail)?)
    } else {
        (LookRepeat::Optional, tail)
    };
    if tail.starts_with(['?', '+', '*']) || tail.starts_with('{') && interval(&tail[1..])?.is_some()
    {
        return Err("Nothing to repeat.");
    }
    Ok((optional, tail))
}

fn look_repeat(
    tail: &str,
    extended: bool,
    lines: Newlines,
    encoding: Encoding,
) -> Result<Option<(LookRepeat, &str)>, &'static str> {
    let skip = |s| after_trivia(s, extended, lines, encoding);
    let tail = skip(tail)?;
    let (lo, hi, tail) = match tail.as_bytes().first() {
        Some(b'?' | b'*') => (0, Some(1), &tail[1..]),
        Some(b'+') => (1, None, &tail[1..]),
        Some(b'{') => match interval(&tail[1..])? {
            Some(Interval { lo, hi, tail }) => (lo, hi, tail),
            None => return Ok(None),
        },
        _ => return Ok(None),
    };
    let (optional, tail) = repeat_modifier(tail, extended, lines, encoding)?;
    // PCRE1 never repeats a zero-width assertion more than once.
    let repeat = if hi == Some(0) {
        LookRepeat::Never
    } else if lo > 0 {
        LookRepeat::Required
    } else {
        optional
    };
    Ok(Some((repeat, tail)))
}

// Only top-level alternatives of the current conditional count toward
// its branch limit. Ordinary groups and branch resets remain independent.
enum Scope {
    Group,
    Look {
        start: usize,
        verb: usize,
        repeatable: bool,
        behind: bool,
    },
    Reset(Reset),
    Definition(usize),
    Then,
    Else,
}

type Modes = (bool, bool, bool, bool, bool, bool, bool);
type Frame = (Modes, Option<usize>, bool, Scope);

// PCRE's fixed-length check sees the optional or skipped assertion
// even when its simplified verifier spelling is always zero width.
// Nested lookaheads have an independent width.
fn in_lookbehind(modes: &[Frame]) -> bool {
    modes
        .iter()
        .rev()
        .find_map(|(_, _, _, scope)| match scope {
            Scope::Look { behind, .. } => Some(*behind),
            _ => None,
        })
        .unwrap_or(false)
}

pub(super) fn translate(
    bytes: &[u8],
    lines: &mut Newlines,
    verbs: &mut Vec<Verb>,
    settings: &mut super::limits::Settings,
    flags: Flag,
    encoding: Encoding,
) -> Result<(String, Option<Layout>, usize), &'static str> {
    let byte_source;
    let source = if encoding == Encoding::Utf8 {
        std::str::from_utf8(bytes).map_err(|_| "Invalid UTF-8.")?
    } else {
        byte_source = bytes
            .iter()
            .map(|&b| encoding.scalar(b))
            .collect::<String>();
        &byte_source
    };
    let ucp = flags.contains(Flag::UCP);
    let mut duplicates = false;
    let mut strict = false;
    let mut extended = false;
    let mut ungreedy = false;
    let mut group_prefix = 0;
    let mut dotall = flags.contains(Flag::DOTALL);
    let mut multiline = flags.contains(Flag::MULTILINE);
    let mut caseless = flags.contains(Flag::CASELESS);
    let mut modes: Vec<Frame> = Vec::new();
    let mut pending_condition = false;
    let mut out = String::with_capacity(source.len());
    let mut chars = source.chars();
    let mut class = false;
    let mut first = false;
    let mut class_start = 0;
    let mut fold_class = false;
    let mut groups = 0;
    let mut numbering = source
        .split("(?")
        .skip(1)
        .any(|s| {
            s.starts_with('|')
                || s.starts_with("(R")
                || s.starts_with("(DEFINE)")
                || s.starts_with("(+")
                || s.starts_with("(-")
                || s.chars()
                    .take_while(|c| "imsxXU-J".contains(*c))
                    .any(|c| c == 'J')
        })
        .then(Numbering::new);
    // The verifier permits duplicate names by default. In ordinary
    // PCRE mode reject a second definition, including one in another
    // alternative. Numbering handles branch resets and scoped (?J).
    let mut first_name = None;
    let mut additional_names = HashSet::new();
    let mut marks = HashMap::<&str, usize>::new();
    let named_skips = source.contains("(*SKIP:");
    while let Some(c) = chars.next() {
        let rest = chars.as_str();
        if c != '\\' {
            if !class && extended {
                if c == '#' {
                    out.push(' ');
                    chars = lines.after_comment(rest, encoding).chars();
                    continue;
                }
                if matches!(c, ' ' | '\t'..='\r') {
                    // Keep a separator after numeric backreferences. The
                    // verifier recognizes ordinary spaces in extended mode.
                    out.push(' ');
                    continue;
                }
            }
            lines.explicit(c as u32);
            match c {
                // Escape PCRE literals that would start nested classes
                // or set operations in the verifier's class grammar.
                '[' if class && rest.starts_with(':') => {
                    if let Some((name, tail)) = rest[1..].split_once(":]").filter(|(name, _)| {
                        let mut chars = name.chars();
                        while let Some(c) = chars.next() {
                            match c {
                                '\\' => {
                                    chars.next();
                                }
                                '[' | ']' => return false,
                                _ => {}
                            }
                        }
                        true
                    }) {
                        let body = name.strip_prefix('^').unwrap_or(name);
                        if let Some(body) = unicode_posix(body, caseless).filter(|_| ucp) {
                            add_class(&mut out, body, name.starts_with('^'), true);
                        } else {
                            let body = if caseless && matches!(body, "lower" | "upper") {
                                "alpha"
                            } else {
                                body
                            };
                            write!(
                                out,
                                "[:{}{body}:]",
                                if name.starts_with('^') { "^" } else { "" }
                            )
                            .unwrap();
                        }
                        chars = tail.chars();
                        first = false;
                        continue;
                    }

                    out.push_str(r"\x5b");
                    first = false;
                    continue;
                }
                '[' if class => {
                    out.push_str(r"\x5b");
                    first = false;
                    continue;
                }
                ']' if class && first => {
                    out.push_str(r"\x5d");
                    first = false;
                    continue;
                }
                '-' if class && (first || rest.starts_with(']')) => {
                    out.push_str(r"\x2d");
                    first = false;
                    continue;
                }
                '&' | '~' if class => {
                    write!(out, r"\x{{{:x}}}", c as u32).unwrap();
                    first = false;
                    continue;
                }
                // PCRE1 treats these two standalone POSIX spellings as
                // a word boundary followed by a directional assertion.
                // Only that assertion is affected by a quantifier.
                '[' if !class && (rest.starts_with("[:<:]]") || rest.starts_with("[:>:]]")) => {
                    let start = rest.as_bytes()[2] == b'<';
                    let mut tail = &rest[6..];
                    let optional = if let Some((kind, after)) =
                        look_repeat(tail, extended, *lines, encoding)?
                    {
                        tail = after;
                        if !matches!(kind, LookRepeat::Required) && in_lookbehind(&modes) {
                            return Err("lookbehind assertion is not fixed length");
                        }
                        !matches!(kind, LookRepeat::Required)
                    } else {
                        false
                    };
                    if optional {
                        word_boundary(&mut out, ucp, true);
                    } else {
                        let word = format!("(?-i:[{}])", class_body('w', ucp));
                        let (left, right) = if start { ('!', '=') } else { ('=', '!') };
                        write!(out, "(?:(?<{left}{word})(?{right}{word}))").unwrap();
                    }
                    chars = tail.chars();
                    continue;
                }
                '[' if !class => {
                    class_start = out.len();
                    fold_class = false;
                    class = true;
                    first = true;
                }
                '^' if class && first && out.len() == class_start + 1 => {}
                ']' if class && !first => {
                    class = false;
                    // PCRE does not apply Unicode case folding to named
                    // properties or ASCII shorthands such as [\w]. In
                    // particular, Kelvin sign and long s remain nonword
                    // in UTF-8 mode without UCP. Literal ranges still fold.
                    if caseless
                        && (!fold_class
                            || encoding != Encoding::Uncased
                            || out[class_start + 1..].contains('['))
                    {
                        if fold_class {
                            out.push(']');
                            let additions = close_literals(&out[class_start..], encoding)
                                .ok_or("Invalid character class.")?;
                            let ClassFold::Include(additions) = additions else {
                                continue;
                            };
                            out.pop();
                            out.push_str(&additions);
                        }
                        out.insert_str(class_start, "(?-i:");
                        out.push_str("])");
                        continue;
                    }
                }
                _ if class => {
                    first = false;
                    // Even non-alphabetic endpoints can enclose letters.
                    fold_class |= c == '-'
                        || c.is_ascii_alphabetic()
                        || encoding == Encoding::Utf8 && !c.is_ascii();
                }
                _ if encoding != Encoding::Uncased && caseless && !c.is_ascii() => {
                    literal(
                        &mut out,
                        c as u32,
                        encoding,
                        caseless,
                        class,
                        &mut fold_class,
                    )?;
                    continue;
                }
                // The verifier swaps even a possessive quantifier under
                // (?U). PCRE swaps only ordinary and lazy repeats. Emit
                // the chosen modifier explicitly, preserving the leading
                // question mark of a group such as (?:...) or (?=...).
                '?' | '+' | '*' | '{'
                    if ungreedy && !(c == '?' && group_prefix == rest.len() + 1) =>
                {
                    let mut tail = rest;
                    if c == '{' {
                        let Some(count) = interval(rest)? else {
                            out.push_str(r"\{");
                            continue;
                        };
                        tail = count.tail;
                    }
                    out.push(c);
                    out.push_str(&rest[..rest.len() - tail.len()]);
                    let (kind, after) = repeat_modifier(tail, extended, *lines, encoding)?;
                    match kind {
                        LookRepeat::Lazy => {}
                        LookRepeat::Possessive => out.push('+'),
                        _ => out.push('?'),
                    }
                    chars = after.chars();
                    continue;
                }
                '{' => {
                    // PCRE requires a contiguous count even in extended
                    // mode. If whitespace splits the count the braces are
                    // literals. The verifier would otherwise parse a repeat.
                    if interval(rest)?.is_none() && extended {
                        out.push_str(r"\{");
                        continue;
                    }
                }
                '.' if !dotall && !lines.lf() => {
                    if rest.starts_with('*') {
                        lines.anchor(&out, modes.len());
                    }
                    out.push_str(&lines.dot(encoding));
                    continue;
                }
                '^' | '$'
                    if (c == '^' && multiline) || (c == '$' && (!multiline || !lines.lf())) =>
                {
                    if rest.starts_with(['?', '+', '*'])
                        || rest
                            .strip_prefix('{')
                            .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_digit()))
                    {
                        return Err("Nothing to repeat.");
                    }
                    if c == '^' {
                        lines.anchor(&out, modes.len());
                        // In PCRE1 a final newline does not start a new line.
                        // The empty subject still has its ordinary start.
                        out.push_str(&lines.start(encoding));
                    } else {
                        out.push_str(&lines.end(encoding, multiline));
                    }
                    continue;
                }
                '|' => {
                    settings.top_alternation |= modes.is_empty();
                    lines.alternative(modes.len());
                    if let Some((_, _, _, scope)) = modes.last_mut() {
                        match scope {
                            Scope::Group | Scope::Look { .. } => {}
                            Scope::Reset(reset) => groups = reset.next(groups),
                            Scope::Then => *scope = Scope::Else,
                            Scope::Definition(link) => {
                                numbering
                                    .as_mut()
                                    .ok_or("Invalid DEFINE condition.")?
                                    .require_capture(*link);
                                *scope = Scope::Else;
                            }
                            Scope::Else => return Err("Too many conditional branches."),
                        }
                    }
                }
                '(' => {
                    let prior = (
                        multiline, caseless, dotall, strict, duplicates, extended, ungreedy,
                    );
                    if modes.len() >= 250 {
                        return Err("parentheses are too deeply nested");
                    }
                    if let Some(comment) = rest.strip_prefix("?#") {
                        let (_, tail) = comment.split_once(')').ok_or("Unclosed comment.")?;
                        chars = tail.chars();
                        continue;
                    }
                    // Keep one noncapturing AST instruction per verb.
                    // The regular verifier only understands (*F), so the
                    // replay compiler retains each exact action in order.
                    if let Some((name, tail)) =
                        rest.strip_prefix('*').and_then(|s| s.split_once(')'))
                    {
                        let (op, label) = name.split_once(':').unwrap_or((name, ""));
                        let length = if encoding == Encoding::Utf8 {
                            label.len()
                        } else {
                            label.chars().count()
                        };
                        if length > u8::MAX as usize {
                            return Err("Backtracking control name is too long.");
                        }
                        let verb = if label.is_empty() {
                            Verb::parse(op).ok_or("Invalid backtracking control.")?
                        } else {
                            let next = marks.len();
                            match op {
                                // Only a named SKIP can observe a mark.
                                // A zero-count atom keeps a parent group
                                // containing just a mark quantifiable.
                                "MARK" | "" if !named_skips => {
                                    out.push_str("(?:.{0})");
                                    chars = tail.chars();
                                    continue;
                                }
                                "MARK" | "" => Verb::Mark(*marks.entry(label).or_insert(next)),
                                "SKIP" => Verb::SkipTo(*marks.entry(label).or_insert(next)),
                                "PRUNE" => Verb::Prune,
                                "THEN" => Verb::Then,
                                _ => return Err("Invalid backtracking control argument."),
                            }
                        };
                        verbs.push(verb);
                        if matches!(verb, Verb::Mark(_)) {
                            out.push_str("(?:.{0}(*F))");
                        } else {
                            out.push_str("(*F)");
                        }
                        chars = tail.chars();
                        continue;
                    }
                    // Chimera exposes no callout callback.
                    if let Some((n, tail)) = rest.strip_prefix("?C").and_then(|s| s.split_once(')'))
                    {
                        if !n.is_empty()
                            && (!n.bytes().all(|c| c.is_ascii_digit()) || n.parse::<u8>().is_err())
                        {
                            return Err("Invalid callout number.");
                        }
                        chars = tail.chars();
                        continue;
                    }
                    if let Some(mods) = rest.strip_prefix('?') {
                        let n = mods.bytes().take_while(|b| b"imsxUXJ-".contains(b)).count();
                        let (changes, tail) = mods.split_at(n);
                        // The verifier flattens a nested noncapturing
                        // group. Retain its frame inside a lookaround so
                        // its alternatives are distinct from assertions.
                        if settings.custom
                            && (tail.starts_with(':') || mods.starts_with('|'))
                            && matches!(
                                modes.last(),
                                Some((_, _, true, _) | (_, _, _, Scope::Look { .. }))
                            )
                        {
                            out.push_str("(?:.{0})");
                            if rest.starts_with("?:") || rest.starts_with("?|") {
                                settings.nested_frames += 1;
                            }
                        }
                        // Record the actual opener after any marker, before the next
                        // physical capture. Logical numbering may already have
                        // restarted at a branch boundary.
                        if (settings.custom || numbering.is_some())
                            && (rest.starts_with("?:") || rest.starts_with("?|"))
                        {
                            settings.noncapturing.push((
                                out.len(),
                                numbering.as_ref().map_or(groups, Numbering::physical),
                            ));
                        }
                        if tail.starts_with(')') || n > 0 && tail.starts_with(':') {
                            let mut enabled = true;
                            for c in changes.chars() {
                                match c {
                                    '-' => enabled = false,
                                    'X' => strict = enabled,
                                    'J' => duplicates = enabled,
                                    'x' => extended = enabled,
                                    'U' => ungreedy = enabled,
                                    'i' => caseless = enabled,
                                    's' => dotall = enabled,
                                    'm' => multiline = enabled,
                                    _ => {}
                                }
                            }
                            let forwarded = changes.replace(['X', 'J', 'U'], "");
                            let forwarded = forwarded.trim_end_matches('-');
                            if tail.starts_with(':') {
                                modes.push((prior, None, false, Scope::Group));
                                write!(out, "(?{forwarded}:").unwrap();
                            } else if !forwarded.is_empty() {
                                write!(out, "(?{forwarded})").unwrap();
                            }
                            chars = tail[1..].chars();
                            continue;
                        }
                    }
                    // Retain the explicit atomic frame. A repeated arm or
                    // assertion can distinguish (?>...) from a possessive
                    // repeat, which commits each successful iteration.
                    if let Some(tail) = rest.strip_prefix("?>") {
                        settings.atomic_groups = true;
                        modes.push((prior, None, false, Scope::Group));
                        out.push_str(ATOMIC_FRAME);
                        chars = tail.chars();
                        continue;
                    }
                    if let Some(tail) = rest.strip_prefix("?|") {
                        modes.push((prior, None, false, Scope::Reset(Reset::start(groups))));
                        out.push_str("(?:");
                        chars = tail.chars();
                        continue;
                    }
                    if let Some((name, tail)) =
                        rest.strip_prefix("?P=").and_then(|s| s.split_once(')'))
                    {
                        check_name(name)?;
                        if let Some(map) = &mut numbering {
                            map.link(&mut out, name, groups, Link::Backref);
                        } else {
                            write!(out, r"\k<{name}>").unwrap();
                        }
                        chars = tail.chars();
                        continue;
                    }
                    // DEFINE introduces a conditional block without a
                    // numbered condition capture. Number its children
                    // normally, including relative recursive references.
                    if let Some(tail) = rest.strip_prefix("?(DEFINE)") {
                        let map = numbering.as_mut().ok_or("Invalid DEFINE condition.")?;
                        let link = map.link(&mut out, "DEFINE", groups, Link::Definition);
                        modes.push((prior, None, false, Scope::Definition(link)));
                        chars = tail.chars();
                        continue;
                    }
                    // A bare PCRE name is a capture condition. The
                    // verifier requires delimiters around the name.
                    if let Some((token, after)) = rest
                        .strip_prefix("?(")
                        .and_then(|s| s.split_once(')'))
                        .filter(|(token, _)| !token.starts_with('?'))
                    {
                        let quoted = token
                            .strip_prefix('<')
                            .and_then(|s| s.strip_suffix('>'))
                            .or_else(|| {
                                token.strip_prefix('\'').and_then(|s| s.strip_suffix('\''))
                            });
                        let name = quoted.unwrap_or(token);
                        let recursive = quoted.is_none()
                            && name.strip_prefix('R').is_some_and(|suffix| {
                                suffix.starts_with('&')
                                    || suffix.bytes().all(|c| c.is_ascii_digit())
                            });
                        if let Some(target) = token.strip_prefix("R&") {
                            check_name(target)?;
                        } else if quoted.is_some() {
                            check_name(name)?;
                        } else if token.starts_with(['+', '-']) {
                            check_reference(name, true)?;
                        } else {
                            check_reference(name, false)?;
                        }
                        if let Some(map) = &mut numbering {
                            let kind = if recursive {
                                Link::Recursion
                            } else {
                                Link::Capture
                            };
                            map.link(&mut out, name, groups, kind);
                        } else if name.as_bytes()[0].is_ascii_digit() {
                            write!(out, "(?({name})").unwrap();
                        } else {
                            write!(out, "(?(<{name}>)").unwrap();
                        }
                        modes.push((prior, None, false, Scope::Then));
                        chars = after.chars();
                        continue;
                    }
                    if let Some((name, tail, named)) = subroutine(rest) {
                        if named {
                            check_name(name)?;
                        }
                        call(&mut out, &mut numbering, name, groups)?;
                        chars = tail.chars();
                        continue;
                    }
                    let named = rest
                        .strip_prefix("?P<")
                        .or_else(|| rest.strip_prefix("?<"))
                        .filter(|s| !s.starts_with(['=', '!']))
                        .and_then(|s| s.split_once('>'))
                        .or_else(|| rest.strip_prefix("?'").and_then(|s| s.split_once('\'')));
                    let capture = if !rest.starts_with('?') || named.is_some() {
                        groups += 1;
                        if let Some((name, _)) = named {
                            check_name(name)?;
                        }
                        let mut start = out.len() + 1;
                        if let Some(map) = &mut numbering {
                            map.capture(groups, named.map(|(name, _)| name), duplicates)?;
                            if let Some((_, tail)) = named {
                                chars = tail.chars();
                            }
                        } else if let Some((name, tail)) = named {
                            if let Some(first) = first_name {
                                if first == name || !additional_names.insert(name) {
                                    return Err("Duplicate capture name.");
                                }
                            } else {
                                first_name = Some(name);
                            }
                            start += rest.len() - tail.len();
                        }
                        Some(start)
                    } else {
                        None
                    };
                    // A PCRE assertion condition shares its opening
                    // parenthesis with the conditional. The verifier
                    // expects an expression inside that parenthesis.
                    let lookaround = ["?=", "?!", "?<=", "?<!"]
                        .iter()
                        .any(|test| rest.starts_with(test));
                    let assertion = out.ends_with("(?") && lookaround;
                    let repeatable = !pending_condition;
                    if lookaround {
                        // An exact (?!) compiles to FAIL in PCRE1. In a
                        // conditional it leaves the prohibition on repeating
                        // the test pending until the next assertion.
                        pending_condition =
                            rest.starts_with("?!)") && (assertion || pending_condition);
                    }
                    if assertion {
                        out.push('(');
                    }
                    group_prefix = rest.len();
                    modes.push((
                        prior,
                        capture,
                        assertion,
                        if rest.starts_with("?(") {
                            Scope::Then
                        } else if lookaround && !assertion {
                            Scope::Look {
                                start: out.len(),
                                verb: verbs.len(),
                                repeatable,
                                behind: rest.starts_with("?<"),
                            }
                        } else {
                            Scope::Group
                        },
                    ));
                }
                ')' => {
                    if let Some((previous, capture, assertion, scope)) = modes.pop() {
                        let scoped = (
                            multiline, caseless, dotall, strict, duplicates, extended, ungreedy,
                        ) != previous;
                        (
                            multiline, caseless, dotall, strict, duplicates, extended, ungreedy,
                        ) = previous;
                        match scope {
                            Scope::Reset(reset) => groups = reset.finish(groups),
                            Scope::Group => {}
                            Scope::Look {
                                start,
                                verb,
                                repeatable,
                                ..
                            } => {
                                if let Some((repeat, tail)) =
                                    look_repeat(rest, extended, *lines, encoding)?
                                {
                                    if !matches!(repeat, LookRepeat::Required)
                                        && in_lookbehind(&modes)
                                    {
                                        return Err("lookbehind assertion is not fixed length");
                                    }
                                    if !repeatable {
                                        return Err("Nothing to repeat.");
                                    }
                                    chars = tail.chars();
                                    settings.quantified_assertions = true;
                                    let repeat = match (ungreedy, repeat) {
                                        (true, LookRepeat::Optional) => LookRepeat::Lazy,
                                        (true, LookRepeat::Lazy) => LookRepeat::Optional,
                                        (_, r) => r,
                                    };
                                    let (prefix, suffix) = if settings.custom
                                        && matches!(repeat, LookRepeat::Possessive)
                                    {
                                        // An unreachable arm retains the same choice for the
                                        // verifier. The direct matcher recognizes its cost
                                        // by the typed verb, independent of user syntax.
                                        verbs.insert(verb, Verb::Possessive);
                                        ("(?>(*F)|", "|)")
                                    } else {
                                        repeat.wrapper()
                                    };
                                    out.insert_str(start, prefix);
                                    if let Some(map) = &mut numbering {
                                        map.shift_links(start, prefix.len());
                                    }
                                    out.push(')');
                                    out.push_str(suffix);
                                    continue;
                                }
                            }
                            // When both arms are empty the verifier can
                            // collapse the conditional to its predicate.
                            // Keep a zero-count atom on the final arm so
                            // either outcome succeeds, while retaining
                            // captures from a successful assertion.
                            Scope::Then | Scope::Else | Scope::Definition(_) => {
                                out.push_str("(?:.{0})")
                            }
                        }
                        if assertion {
                            out.push(')');
                        }
                        if let Some(start) = capture {
                            // PCRE resets inline flags on leaving a capture.
                            // A scoped noncapturing wrapper makes the same
                            // boundary explicit for subsequent backrefs.
                            if scoped && out.get(start..).is_some() {
                                out.insert_str(start, "(?:");
                                if let Some(map) = &mut numbering {
                                    map.shift_links(start, 3);
                                }
                                out.push(')');
                            }
                        }
                    }
                }
                _ => {}
            }
            out.push(c);
            continue;
        }
        first = false;
        let esc = chars.next().ok_or("Trailing backslash.")?;
        let rest = chars.as_str();
        if matches!(esc, 'n' | 'r') {
            lines.explicit(10);
        }
        if "ijmqyFIJMOTY".contains(esc) || class && "gkzABCGKRXZ".contains(esc) {
            // In the default PCRE1 mode an unknown escape stands for its
            // literal letter. Assertions are also literal within classes.
            if strict {
                return Err("Unrecognized escape sequence.");
            }
            fold_class |= class;
            out.push(esc);
            continue;
        }
        if !class
            && matches!(esc, 'A' | 'G' | 'K' | 'Z' | 'z' | 'b' | 'B')
            && look_repeat(rest, extended, *lines, encoding)?.is_some()
        {
            return Err("Nothing to repeat.");
        }
        match esc {
            'u' | 'U' | 'l' | 'L' => return Err("Unsupported escape sequence."),
            'c' => {
                let c = chars
                    .next()
                    .filter(char::is_ascii)
                    .ok_or("Invalid control escape.")?;
                let value = c.to_ascii_uppercase() as u32 ^ 0x40;
                lines.explicit(value);
                numeric(&mut out, value, encoding)?;
            }
            'X' if !class => {
                if encoding != Encoding::Utf8 {
                    out.push_str(r"(?>\r\n|(?s:.))");
                } else {
                    out.push_str(GRAPHEME);
                }
            }
            '8' | '9' if class || groups < esc.to_digit(10).unwrap() as usize => out.push(esc),
            'C' if !class && encoding != Encoding::Utf8 => out.push_str("(?s:.)"),
            'C' if !class => {
                // The verifier has only scalar atoms in UTF-8 mode. Pair
                // an atomic AST marker with a byte opcode for direct replay.
                // Unlike a bare control verb, the marker is quantifiable.
                verbs.push(Verb::Byte);
                out.push_str("(?>(*F))");
            }
            'g' if !class && rest.starts_with(['<', '\'']) => {
                let quote = if rest.starts_with('<') { '>' } else { '\'' };
                let (name, tail) = rest[1..].split_once(quote).ok_or("Invalid subroutine.")?;
                call(&mut out, &mut numbering, name, groups)?;
                chars = tail.chars();
            }
            'k' if !class => {
                let (name, tail) = rest
                    .strip_prefix('<')
                    .and_then(|s| s.split_once('>'))
                    .or_else(|| rest.strip_prefix('\'').and_then(|s| s.split_once('\'')))
                    .or_else(|| rest.strip_prefix('{').and_then(|s| s.split_once('}')))
                    .ok_or("Invalid backreference.")?;
                check_name(name)?;
                if let Some(map) = &mut numbering {
                    map.link(&mut out, name, groups, Link::Backref);
                } else {
                    write!(out, r"\k<{name}>").unwrap();
                }
                chars = tail.chars();
            }
            'g' if !class && !rest.starts_with(['<', '\'']) => {
                // PCRE uses braces or plain decimal indices for references.
                // Angle brackets and quotes indicate a subroutine instead.
                let (name, tail) = if let Some(inside) = rest.strip_prefix('{') {
                    inside.split_once('}').ok_or("Unclosed backreference.")?
                } else {
                    let digits = rest.strip_prefix('-').unwrap_or(rest);
                    let n = digits.bytes().take_while(u8::is_ascii_digit).count();
                    if n == 0 {
                        return Err("Missing backreference.");
                    }
                    rest.split_at(rest.len() - digits.len() + n)
                };
                check_reference(name, false)?;
                if let Some(map) = &mut numbering {
                    map.link(&mut out, name, groups, Link::Backref);
                } else {
                    write!(out, r"\k<{name}>").unwrap();
                }
                chars = tail.chars();
            }
            'w' | 'W' | 'd' | 'D' | 's' | 'S' => add_class(
                &mut out,
                class_body(esc, ucp),
                esc.is_ascii_uppercase(),
                class,
            ),
            'b' | 'B' if !class => word_boundary(&mut out, ucp, esc == 'b'),
            'b' if class => out.push_str(r"\x08"),
            'p' | 'P' => {
                let (name, tail) = if let Some(body) = rest.strip_prefix('{') {
                    body.split_once('}').ok_or("Unclosed property.")?
                } else {
                    rest.split_at(rest.chars().next().ok_or("Missing property.")?.len_utf8())
                };
                let negated = (esc == 'P') ^ name.starts_with('^');
                let name = name.strip_prefix('^').unwrap_or(name);
                if !recognized(name) {
                    return Err("Unknown property.");
                }
                if let Some(body) = property(name) {
                    add_class(&mut out, body, negated, class);
                } else {
                    let body = format!(r"[\p{{{name}}}&&\p{{Age=7.0}}]");
                    add_class(&mut out, &body, negated, class);
                }
                chars = tail.chars();
            }
            'Z' if !class => out.push_str(&lines.end(encoding, false)),
            'N' if !class => {
                if rest
                    .strip_prefix('{')
                    .is_some_and(|s| !s.starts_with(|c: char| c.is_ascii_digit()))
                {
                    return Err("Unsupported named character escape.");
                }
                out.push_str(&lines.dot(encoding));
            }
            'R' if !class => out.push_str(lines.bsr(encoding)),
            'h' | 'H' | 'v' | 'V' => {
                let horizontal = esc.eq_ignore_ascii_case(&'h');
                let mut body = if horizontal {
                    r"\x09\x20".to_owned()
                } else {
                    r"\x0a-\x0d".to_owned()
                };
                numeric(&mut body, if horizontal { 0xa0 } else { 0x85 }, encoding)?;
                if encoding == Encoding::Utf8 {
                    body.push_str(if horizontal {
                        r"\x{1680}\x{180e}\x{2000}-\x{200a}\x{202f}\x{205f}\x{3000}"
                    } else {
                        r"\x{2028}\x{2029}"
                    });
                }
                add_class(&mut out, &body, esc.is_ascii_uppercase(), class);
            }
            'Q' => {
                while let Some(quoted) = chars.next() {
                    if quoted == '\\' && chars.as_str().starts_with('E') {
                        chars.next();
                        break;
                    }
                    lines.explicit(quoted as u32);
                    if encoding == Encoding::Uncased {
                        fold_class |= quoted.is_ascii_alphabetic();
                        write!(out, r"\x{{{:x}}}", quoted as u32).unwrap();
                    } else {
                        literal(
                            &mut out,
                            quoted as u32,
                            encoding,
                            caseless,
                            class,
                            &mut fold_class,
                        )?;
                    }
                }
            }
            'E' => {}
            'x' | 'o' if rest.starts_with('{') => {
                let (body, tail) = rest[1..].split_once('}').ok_or("Missing closing brace.")?;
                let value = u32::from_str_radix(body, if esc == 'x' { 16 } else { 8 })
                    .map_err(|_| "Invalid numeric escape.")?;
                lines.explicit(value);
                literal(&mut out, value, encoding, caseless, class, &mut fold_class)?;
                chars = tail.chars();
            }
            'x' => {
                let mut n = 0;
                for _ in 0..2 {
                    let Some(d) = chars.clone().next().and_then(|c| c.to_digit(16)) else {
                        break;
                    };
                    n = 16 * n + d;
                    chars.next();
                }
                lines.explicit(n);
                literal(&mut out, n, encoding, caseless, class, &mut fold_class)?;
            }
            '0'..='7'
                if class
                    || esc == '0'
                    || (rest.starts_with(|c: char| c.is_ascii_digit())
                        && format!(
                            "{esc}{}",
                            rest.split(|c: char| !c.is_ascii_digit()).next().unwrap()
                        )
                        .parse::<usize>()
                        .unwrap_or(usize::MAX)
                            > groups) =>
            {
                let mut n = esc.to_digit(8).unwrap();
                for _ in 0..2 {
                    let Some(d) = chars.clone().next().and_then(|c| c.to_digit(8)) else {
                        break;
                    };
                    n = 8 * n + d;
                    chars.next();
                }
                lines.explicit(n);
                literal(&mut out, n, encoding, caseless, class, &mut fold_class)?;
            }
            '1'..='9' if !class && numbering.is_some() => {
                let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
                let (name, tail) = source[source.len() - rest.len() - 1..].split_at(digits + 1);
                numbering
                    .as_mut()
                    .unwrap()
                    .link(&mut out, name, groups, Link::Backref);
                chars = tail.chars();
            }
            _ => {
                out.push('\\');
                out.push(esc);
            }
        }
    }
    let layout = match numbering {
        Some(map) => map.finish(&mut out)?,
        None => None,
    };
    let physical = layout.as_ref().map_or(groups + 1, |map| map.logical.len());
    Ok((out, layout, physical))
}

// Oniguruma's \Z ignores every trailing newline. PCRE1 may skip
// exactly one. Keep the original assertion for the work-limit model.
pub(super) fn prepare(source: &str) -> std::borrow::Cow<'_, str> {
    if !source.contains(r"\Z") {
        return std::borrow::Cow::Borrowed(source);
    }
    let mut chars = source.chars();
    let mut out = String::with_capacity(source.len());
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(esc) = chars.next() {
                if esc == 'Z' {
                    out.push_str(r"(?=\n?\z)");
                } else {
                    out.push(ch);
                    out.push(esc);
                }
                continue;
            }
        }
        out.push(ch);
    }
    std::borrow::Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use crate::chimera::{Control, Database};
    use crate::{Flag, Pattern};

    fn spans(source: &[u8], data: &[u8], flags: Flag) -> Vec<(u64, u64)> {
        let rule = Pattern::new(source.to_vec(), flags, None);
        let db = Database::compile(vec![rule], true, 0).unwrap();
        let mut events = Vec::new();
        db.scan(
            data,
            |_, start, end, _| {
                events.push((start, end));
                Control::Continue
            },
            |_, e| panic!("{e:?}"),
        );
        events
    }

    #[test]
    fn directional_boundaries_and_bare_assertions() {
        let none = Flag::empty();
        assert_eq!(spans(b"[[:<:]]", b"a b_", none), [(0, 0), (2, 2)]);
        assert_eq!(spans(b"[[:>:]]", b"a b_", none), [(1, 1), (4, 4)]);
        assert_eq!(spans(b"[[:>:]]?", b"a!", none), [(0, 0), (1, 1)]);
        let text = "Éa".as_bytes();
        assert_eq!(spans(b"[[:<:]]", text, Flag::UTF8), [(2, 2)]);
        assert_eq!(spans(b"[[:<:]]", text, Flag::UTF8 | Flag::UCP), [(0, 0)]);
        for expr in [
            r"\A+",
            r"\z*",
            r"\b+",
            r"\B?",
            "(?<=[[:<:]]?)a",
            "(?<=(?=a){0})a",
        ] {
            let rule = Pattern::new(expr.as_bytes().to_vec(), none, None);
            assert!(Database::compile(vec![rule], true, 0).is_err(), "{expr}");
        }
    }

    #[test]
    fn counted_repeats_allow_modifiers_but_not_a_second_repeat() {
        let none = Flag::empty();
        for expr in ["a*{1}", "(a)?{0}", "a{1}{2}", "a{2}*", "a{1}++"] {
            let rule = Pattern::new(expr.as_bytes().to_vec(), none, None);
            assert!(Database::compile(vec![rule], true, 0).is_err(), "{expr}");
        }
        assert_eq!(spans(br"\x{61}{1,3}?", b"aa", none), [(0, 1), (1, 2)]);
        assert_eq!(spans(b"a}++", b"a}}", none), [(0, 3)]);
    }

    #[test]
    fn ungreedy_preserves_possessive_quantifiers() {
        let none = Flag::empty();
        assert_eq!(spans(b"(?U:a++)a", b"aaa", none), []);
        assert_eq!(spans(b"(?U:a+)a", b"aaa", none), [(0, 2)]);
        assert_eq!(spans(b"(?U:a+?)a", b"aaa", none), [(0, 3)]);
        assert_eq!(spans(br"(?U)\Qa\E+", b"aa", none), [(0, 1), (1, 2)]);
        assert_eq!(spans(b"(?Ux)a{1,3} (?# skip) +", b"aaa", none), [(0, 3)]);
    }

    #[test]
    fn unicode_case_and_class_membership_are_independent() {
        let data = "Kkſs".as_bytes();
        let flags = Flag::UTF8 | Flag::CASELESS;
        assert_eq!(spans(br"[\w]+", data, flags), [(3, 4), (6, 7)]);
        assert_eq!(spans(br"\p{Xwd}+", data, flags), [(0, 7)]);
        assert_eq!(
            spans(br"(?i)[[:lower:]]+", data, Flag::UTF8 | Flag::UCP),
            [(0, 7)]
        );
        assert_eq!(
            spans(br"\xe9", b"\xc9\xe9", Flag::CASELESS | Flag::UCP),
            [(1, 2)]
        );
    }

    #[test]
    fn assertions_and_atomic_graphemes() {
        assert_eq!(spans(b"(?m)^", b"a\n\n", Flag::empty()), [(0, 0), (2, 2)]);
        assert_eq!(spans(br"(?(?=a)b|a)", b"a", Flag::empty()), []);
        let text = "a\u{301}\r\n".as_bytes();
        assert_eq!(spans(br"\X", text, Flag::UTF8), [(0, 3), (3, 5)]);
        assert_eq!(spans(br"\X\p{M}", text, Flag::UTF8), []);
    }

    #[test]
    fn unicode_seven_grapheme_boundaries() {
        let input = "A\u{19b5}B\u{1885}C\u{d4e}\u{301}";
        assert_eq!(
            spans(br"\X", input.as_bytes(), Flag::UTF8),
            [(0, 4), (4, 5), (5, 8), (8, 9), (9, 14)]
        );
        // U+0345 folds to Greek iota, but only U+0345 is an extender.
        assert_eq!(
            spans(br"(?i)\X", "aι".as_bytes(), Flag::UTF8),
            [(0, 1), (1, 3)]
        );
    }

    #[test]
    fn calls_preserve_definition_flags_and_fixed_widths() {
        assert_eq!(
            spans(br"(?i:(?<x>abc))(?-i:(?&x))", b"abcaBC", Flag::empty()),
            [(0, 6)]
        );
        assert!(spans(br"(?-s:(.))(?s:(?-1))", b"a\n", Flag::empty()).is_empty());
        assert_eq!(
            spans(
                br"(?(DEFINE)(?<x>ab))(?<=(?&x)|z)c(*ACCEPT)",
                b"abc zc",
                Flag::empty()
            ),
            [(2, 3), (5, 6)]
        );
        assert_eq!(spans(br"(?<=(?=\C).)b", b"ab", Flag::UTF8), [(1, 2)]);
    }

    #[test]
    fn empty_conditional_arms_retain_both_outcomes() {
        for source in [
            "(?(?=a))",
            "(?(?<!a)|)",
            "(?(?=a)(?:)|(?:))",
            "(?(?=a)(?#pass)|)",
            "(?x)(?(?=a) | )",
            "(?(1)|)(a){0}",
            "(?(R)|)",
        ] {
            assert_eq!(
                spans(source.as_bytes(), b"ab", Flag::empty()),
                [(0, 0), (1, 1), (2, 2)],
                "{source}"
            );
        }
        assert_eq!(
            spans(br"(?(?=(a))|)(?(1)a|b)", b"abc", Flag::empty()),
            [(0, 1), (1, 2)]
        );
    }

    #[test]
    fn conditionals_limit_only_their_own_top_level_branches() {
        for expression in [
            r"(?(DEFINE)a|b)",
            r"(?(DEFINE)(?<x>a)|(?<y>b))",
            r"(?(DEFINE)(?(DEFINE)|a))",
            r"(a)(?(1)b|c|d)",
            r"(?(?=a)a|b|c)",
            r"(?(R)a|b|c)",
        ] {
            let rule = Pattern::new(expression.as_bytes().to_vec(), Flag::empty(), None);
            assert!(
                Database::compile(vec![rule], true, 0).is_err(),
                "{expression}"
            );
        }
        assert_eq!(
            spans(br"(?(DEFINE)(?<x>a|b|[|]))(?&x)", b"ab|", Flag::empty()),
            [(0, 1), (1, 2), (2, 3)]
        );
        assert_eq!(
            spans(br"(?(DEFINE)b|c)(?<DEFINE>a)", b"ca", Flag::empty()),
            [(0, 2)]
        );
    }

    #[test]
    fn rejects_bad_call_targets_and_variable_lookbehinds() {
        for expression in [
            r"(a)(?&+99999999999)",
            r"(a)\g<+99999999999>",
            r"(a)\g{99999999999}",
            r"(?<abcdefghijklmnopqrstuvwxyzABCDEFG>a)",
            r"(a)(?&01)",
            r"(a)(?+0)",
            r"(\C)(?<=(?1))b",
            r"(a+)(?<=(?1))b",
        ] {
            let rule = Pattern::new(expression.as_bytes().to_vec(), Flag::UTF8, None);
            assert!(
                Database::compile(vec![rule], true, 0).is_err(),
                "{expression}"
            );
        }
    }

    #[test]
    fn final_lf_and_scoped_backreferences() {
        assert_eq!(spans(br"foo$", b"foo\n\n", Flag::empty()), []);
        assert_eq!(spans(br"\Z", b"\n\n", Flag::empty()), [(1, 1), (2, 2)]);
        assert_eq!(
            spans(br"((?i)abc)-\1", b"ABC-abc abc-abc", Flag::empty()),
            [(8, 15)]
        );
        assert_eq!(
            spans(br"(?<a>x)?(?(a)y|z)", b"xy z", Flag::empty()),
            [(0, 2), (3, 4)]
        );
    }

    #[test]
    fn unicode_seven_properties() {
        let f = Flag::UTF8 | Flag::UCP;
        let input = "K\u{660}\u{1f980}".as_bytes();
        assert_eq!(spans(br"\p{Cn}", input, f), [(5, 9)]);
        assert_eq!(spans(br"\p{Common}", input, f), [(3, 5), (5, 9)]);
        assert_eq!(spans(br"\p{Arabic}", input, f), []);
        assert_eq!(spans(br"[[:punct:]]", "\u{166d}".as_bytes(), f), [(0, 3)]);
    }

    #[test]
    fn class_literals() {
        assert_eq!(
            spans(br"[]-_]", b"]-_^ABC", Flag::empty()),
            [(0, 1), (2, 3), (3, 4)]
        );
        assert_eq!(spans(br"[--A]", b"7", Flag::empty()), [(0, 1)]);
        assert_eq!(spans(br"[\81]", b"891", Flag::empty()), [(0, 1), (2, 3)]);
        assert_eq!(spans(br"\80", b"80", Flag::empty()), [(0, 2)]);
    }

    #[test]
    fn newline_conventions_and_restarts() {
        let f = Flag::empty();
        assert_eq!(spans(br"(*CRLF).", b"x\r\n\r", f), [(0, 1), (3, 4)]);
        assert_eq!(spans(br"(*CRLF)\r.", b"\r\n", f), [(0, 2)]);
        assert_eq!(
            spans(br"(*ANYCRLF)(?m)^", b"a\r\nb\r\n", f),
            [(0, 0), (3, 3)]
        );
        assert_eq!(
            spans(br"(*ANYCRLF)$", b"a\r\n", f),
            [(1, 1), (2, 2), (3, 3)]
        );
        assert_eq!(spans(br"(*CR)(?s:.)\N", b"\r\n", f), [(0, 2)]);
        assert_eq!(
            spans(
                br"(*ANY)(?m)^.$",
                "a\u{2028}b\u{2029}".as_bytes(),
                Flag::UTF8
            ),
            [(0, 1), (4, 5)]
        );
    }

    #[test]
    fn bsr_is_independent_of_anchors() {
        let f = Flag::empty();
        assert_eq!(spans(br"(*ANY)(*BSR_ANYCRLF)\R", b"\x85\r\n", f), [(1, 3)]);
        assert_eq!(
            spans(br"(*CR)(*BSR_UNICODE)\R", b"\x85\r\n", f),
            [(0, 1), (1, 3)]
        );
        assert!(spans(br"(*BSR_ANYCRLF)\R\n", b"\r\n", f).is_empty());
    }

    #[test]
    fn fold_only_the_literal_ranges_in_a_class() {
        let data = "kKsſaA".as_bytes();
        assert_eq!(
            spans(br"(?i)[\wA]", data, Flag::UTF8),
            [(0, 1), (4, 5), (7, 8), (8, 9)]
        );
        assert_eq!(spans(br"(?i)[^\wA]", data, Flag::UTF8), [(1, 4), (5, 7)]);
        assert_eq!(
            spans(br"(?i)[a\x{e9}]", b"\xc9\xe9aA", Flag::UCP),
            [(1, 2), (2, 3), (3, 4)]
        );
        assert_eq!(
            spans(br"(?i)[\K\R\X]", b"KkrRXx", Flag::empty()),
            [(0, 1), (1, 2), (2, 3), (3, 4), (4, 5), (5, 6)]
        );
    }

    #[test]
    fn unicode_seven_case_pairs_apply_to_all_literal_forms() {
        let flags = Flag::UTF8 | Flag::CASELESS;
        // Georgian Mtavruli arrived after Unicode 7. The Greek pair was
        // already assigned but did not yet participate in simple folding.
        for (x, y) in [
            ('ა', 'Ა'),
            ('\u{390}', '\u{1fd3}'),
            ('\u{fb05}', '\u{fb06}'),
        ] {
            let pair = format!("{x}{y}");
            assert!(spans(x.to_string().as_bytes(), y.to_string().as_bytes(), flags).is_empty());
            assert!(spans(format!("[{x}]").as_bytes(), y.to_string().as_bytes(), flags).is_empty());
            assert!(spans(br"(.)\1", pair.as_bytes(), flags).is_empty());
        }
        assert_eq!(spans(br"[\x00-\x7f]+", "Kſ".as_bytes(), flags), [(0, 5)]);
        assert_eq!(spans(br"(?i)(.)\1", "Σς".as_bytes(), Flag::UTF8), [(0, 4)]);
    }

    #[test]
    fn caseless_references_use_character_boundaries() {
        let text = "KkkKſsẞß".as_bytes();
        for pattern in [r"(?i)(.)\1", r"(?i)(?=(.))\1\1", r"(.)(?i:\1)"] {
            assert_eq!(
                spans(pattern.as_bytes(), text, Flag::UTF8),
                [(0, 4), (4, 8), (8, 11), (11, 16)]
            );
        }
        assert_eq!(
            spans(br"(?i)(.)\K\1", text, Flag::UTF8),
            [(3, 4), (5, 8), (10, 11), (14, 16)]
        );
        assert_eq!(
            spans(br"(?i)(?<=(.))\1", "Kk".as_bytes(), Flag::UTF8),
            [(3, 4)]
        );
        assert_eq!(
            spans(br"(?i)(.)\1", b"\xc9\xe9\xe9\xc9", Flag::UCP),
            [(1, 3)]
        );
    }

    #[test]
    fn lookarounds_repeat_at_most_once_and_preserve_capture_visibility() {
        let f = Flag::empty();
        for source in [
            "(?=a)+.",
            "(?=a){65535}.",
            "(?=a){2,5}?.",
            "(?x)(?=a) # comment\n {2} .",
        ] {
            assert_eq!(spans(source.as_bytes(), b"ab", f), [(0, 1)], "{source}");
        }
        assert_eq!(spans(br"(?=(a))*(?(1)b|a)", b"ab", f), [(0, 1)]);
        assert!(spans(br"(?=(a))*+(?(1)b|a)", b"ab", f).is_empty());
        assert_eq!(spans(br"(?=(a)){0}(?(1)a|b)", b"ab", f), [(1, 2)]);
        assert_eq!(spans(br"(?<=a){1,}b", b"abcb", f), [(1, 2)]);
        for source in [
            "(?=a){65536}",
            "(?=a){3,2}",
            "(?=a)?*",
            "(?=a)++?",
            "(?(?!)a|b)(?=a)*",
        ] {
            let rule = Pattern::new(source.as_bytes().to_vec(), f, None);
            assert!(Database::compile(vec![rule], true, 0).is_err(), "{source}");
        }
    }

    #[test]
    fn lookbehind_checks_each_arm_separately() {
        assert_eq!(
            spans(br"(?<=ab|b)c", b"abcbc", Flag::empty()),
            [(2, 3), (4, 5)]
        );
        assert_eq!(spans(br"(?<=a{2})b", b"aab", Flag::empty()), [(2, 3)]);
    }

    #[test]
    fn duplicates_require_an_active_option_or_a_shared_branch_reset_number() {
        for source in [
            "(?<x>a)(?<x>b)",
            "(?P<x>a)|(?'x'b)",
            "(?<a>a)(?<b>b)(?<b>c)",
            "(?J:(?<x>a))(?<x>b)",
            "(?J)(?<x>a)(?-J:(?<x>b))",
            "(?|(?<x>a)|(?<y>b))",
            "(?(DEFINE)(?<x>a))(?<x>b)",
        ] {
            let rule = Pattern::new(source.as_bytes().to_vec(), Flag::empty(), None);
            assert!(Database::compile(vec![rule], true, 0).is_err(), "{source}");
        }
        for source in [
            "(?<x>a)(?J:(?<x>b))",
            "(?J)(?-J:(?<x>a))(?<x>b)",
            "(?|(?<x>a)|(?<x>b))(?<y>b)",
        ] {
            assert_eq!(
                spans(source.as_bytes(), b"ab", Flag::empty()),
                [(0, 2)],
                "{source}"
            );
        }
    }

    #[test]
    fn duplicate_names_test_participation_in_definition_order() {
        let f = Flag::empty();
        assert_eq!(spans(br"(?J)(?<x>a)(?<x>b)\k<x>", b"aba abb", f), [(0, 3)]);
        assert_eq!(
            spans(br"(?J)(?<x>a)?(?<x>b)\k<x>", b"aba bb", f),
            [(0, 3), (4, 6)]
        );
        assert_eq!(
            spans(br"(?J)(?<x>a)?(?<x>b)?(?(x)c|d)", b"acd bc xx d", f),
            [(0, 2), (2, 3), (4, 6), (10, 11)]
        );
    }

    #[test]
    fn scoped_extra_and_callouts() {
        assert_eq!(
            spans(br"(?iX:a)(?-X:\q)", b"aq Aq", Flag::empty()),
            [(0, 2), (3, 5)]
        );
        assert_eq!(
            spans(br"(*NO_START_OPT)a(?C255)b", b"abcab", Flag::empty()),
            [(0, 2), (3, 5)]
        );
    }

    #[test]
    fn control_verbs_scope_backtracking_and_restarts() {
        let f = Flag::empty();
        assert_eq!(
            spans(br"foo(*SKIP)(*F)|.", b"fooabfoo", f),
            [(3, 4), (4, 5)]
        );
        assert_eq!(spans(br"a(*COMMIT)b|aa", b"aaab", f), []);
        assert_eq!(spans(br"a(*PRUNE)b|aa", b"aaab", f), [(2, 4)]);
        assert_eq!(spans(br"a(*THEN)b|aa", b"aaab", f), [(0, 2), (2, 4)]);
        assert_eq!(spans(br"(?=(a(*ACCEPT)b))a", b"aa", f), [(0, 1), (1, 2)]);
    }

    #[test]
    fn named_cuts_observe_only_live_marks() {
        let f = Flag::empty();
        assert_eq!(
            spans(br"aa(*:x)a(*:x)a(*SKIP:x)(*F)|.", b"aaaa", f),
            [(3, 4)]
        );
        assert_eq!(
            spans(br"aa(*MARK:x)a(*SKIP:y)(*F)|.", b"aaa", f),
            [(0, 1), (1, 2), (2, 3)]
        );
        assert_eq!(
            spans(br"(?>a(*:x))a(*SKIP:x)(*F)|.", b"aa", f),
            [(0, 1), (1, 2)]
        );
    }

    #[test]
    fn comments_ignore_syntax_until_the_configured_terminator() {
        let f = Flag::empty();
        assert_eq!(
            spans(b"(*CR)(?x)a # (*ACCEPT)\nb\rc", b"ab ac", f),
            [(3, 5)]
        );
        assert_eq!(spans(br"a(?# \p{Unknown})b", b"ab", f), [(0, 2)]);
        assert_eq!(spans(br"(?x) a { 2 }", b"aa a{2}", f), [(3, 7)]);
    }

    #[test]
    fn utf8_byte_atoms_keep_raw_offsets() {
        let f = Flag::UTF8;
        let text = "é€".as_bytes();
        assert_eq!(
            spans(br"\C", text, f),
            [(0, 1), (1, 2), (2, 3), (3, 4), (4, 5)]
        );
        assert_eq!(spans(br"\C.", text, f), [(0, 2), (2, 5)]);
        assert_eq!(spans(br"\C\K.", text, f), [(1, 2), (3, 5)]);
        assert_eq!(spans(br"(\C{2})\1", "éé".as_bytes(), f), [(0, 4)]);
        assert_eq!(spans(br"\C\x{a9}", text, f | Flag::CASELESS), [(0, 2)]);
        let invalid = Pattern::new(br"(?<=\C)x".to_vec(), f, None);
        assert!(Database::compile(vec![invalid], true, 0).is_err());
    }

    #[test]
    fn invalid_escapes_are_compile_errors() {
        for source in [
            r"(?X)\q",
            r"(?C256)",
            r"(*LIMIT_RECURSION=4294967296)a",
            r"(?J)(?<x>a)(?-J)(?<x>b)",
            r"(?<=ab+)x",
            r"(?<!a{1,3})",
            r"(a)(?<=\1)b",
            r"(?<=(a|bc))",
            r"\p{Assigned}",
            r"\p{IsGreek}",
            r"\N{foo}",
            r"a{3,2}",
            r"(a)\k<1>",
            r"\u0041",
            r"\U00000041",
            r"\l",
            r"\L",
            r"\c",
            r"\p",
            r"[abc[:x\]pqr:]]",
        ] {
            let rule = Pattern::new(source.as_bytes().to_vec(), Flag::empty(), None);
            assert!(Database::compile(vec![rule], true, 0).is_err(), "{source}");
        }
    }
}
