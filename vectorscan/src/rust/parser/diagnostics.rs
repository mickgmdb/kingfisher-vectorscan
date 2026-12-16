// Copyright (c) 2015-2021, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Token checks from parser/Parser.rl and control_verbs.rl. Positions refer
//! to the original expression, before escapes and PCRE flags are rewritten.

use std::collections::HashMap;

pub(super) fn verb(rest: &str, index: usize) -> String {
    if rest.is_empty() {
        return format!("Invalid repeat at index {}.", index + 1);
    }
    let Some((name, _)) = rest.split_once(')') else {
        return format!("Unknown control verb at index {}.", index + 2);
    };
    if matches!(name, "UTF8" | "UTF" | "UCP") {
        return format!(
            "(*{name}) must be at start of expression, encountered at index {}.",
            index + 2
        );
    }
    let unsupported = matches!(
        name,
        "NO_AUTO_POSSESS"
            | "NO_START_OPT"
            | "UTF16"
            | "UTF32"
            | "CR"
            | "LF"
            | "CRLF"
            | "ANYCRLF"
            | "ANY"
            | "BSR_ANYCRLF"
            | "BSR_UNICODE"
    ) || name.split_once('=').is_some_and(|(key, value)| {
        matches!(key, "LIMIT_MATCH" | "LIMIT_RECURSION")
            && !value.is_empty()
            && value.bytes().all(|b| b.is_ascii_digit())
    });
    let kind = if unsupported {
        "Unsupported"
    } else {
        "Unknown"
    };
    format!("{kind} control verb (*{name}) at index {index}.")
}

pub(super) fn quantifier(rest: &str) -> bool {
    if rest.starts_with(['*', '+', '?']) {
        return true;
    }
    let Some((range, _)) = rest.strip_prefix('{').and_then(|r| r.split_once('}')) else {
        return false;
    };
    let (min, max) = range.split_once(',').unwrap_or((range, ""));
    !min.is_empty() && min.bytes().chain(max.bytes()).all(|b| b.is_ascii_digit())
}

// Locate the first non-escaped closing bracket. Only a paired delimiter
// makes . or = a POSIX collating element, e.g. [.] is just a literal dot.
pub(super) fn posix(rest: &str, nested: bool, index: usize) -> Result<(), String> {
    let Some(&delimiter @ (b'.' | b'=' | b':')) = rest.as_bytes().first() else {
        return Ok(());
    };
    let mut chars = rest.bytes().enumerate();
    while let Some((i, ch)) = chars.next() {
        if ch == b'\\' {
            chars.next();
        } else if ch == b']' {
            if i >= 2 && rest.as_bytes()[i - 1] == delimiter {
                if delimiter != b':' {
                    return Err(format!(
                        "Unsupported POSIX collating element at index {index}."
                    ));
                }
                if !nested {
                    return Err(format!(
                        "POSIX named classes are only supported inside a class at index {index}."
                    ));
                }
            }
            break;
        }
    }
    Ok(())
}

#[derive(Default)]
pub(super) struct References<'a> {
    captures: usize,
    names: HashMap<&'a str, usize>,
    targets: Vec<Result<usize, &'a str>>,
    conditions: Vec<&'a str>,
}

impl<'a> References<'a> {
    pub(super) fn group(&mut self, rest: &'a str, index: usize) -> Result<(), String> {
        let Some(spec) = rest.strip_prefix('?') else {
            self.captures += 1;
            return Ok(());
        };
        if spec.starts_with('{') || spec.starts_with("?{") {
            return Err(format!("Embedded code is not supported at index {index}."));
        }
        let name = spec
            .strip_prefix("P<")
            .or_else(|| spec.strip_prefix('<'))
            .filter(|r| !r.starts_with(['!', '=']))
            .and_then(|s| s.split_once('>'))
            .or_else(|| spec.strip_prefix('\'').and_then(|s| s.split_once('\'')));
        if let Some((name, _)) = name {
            if name.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                return Err(format!(
                    "Group name cannot begin with a digit at index {index}."
                ));
            }
            if self.names.insert(name, self.captures + 1).is_some() {
                return Err(format!(
                    "Two named subpatterns use the name '{name}' at index {index}."
                ));
            }
            self.captures += 1;
        }
        Ok(())
    }

    pub(super) fn condition(&mut self, name: &'a str, index: usize) -> Result<(), String> {
        if name
            .strip_prefix('R')
            .is_some_and(|s| s.starts_with('&') || s.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(format!("Pattern recursion not supported at index {index}."));
        }
        if name != "DEFINE" {
            self.conditions
                .push(name.trim_matches(&['<', '>', '\''][..]));
        }
        Ok(())
    }

    pub(super) fn named(&mut self, name: &'a str) {
        self.targets.push(Err(name));
    }

    // A numeric back reference after \g can contain one to three digits,
    // optionally in braces and optionally relative to the latest capture.
    pub(super) fn reference_g(&mut self, rest: &'a str, index: usize) -> Result<&'a str, String> {
        let invalid = || format!(r"Invalid reference after \g at index {index}.");
        if rest.strip_prefix('<').is_some_and(|s| s.contains('>'))
            || rest.strip_prefix('\'').is_some_and(|s| s.contains('\''))
        {
            return Err(format!(
                "Onigiruma subroutine call at index {index} not supported."
            ));
        }
        let (token, tail) = if let Some(braced) = rest.strip_prefix('{') {
            let (name, tail) = braced.split_once('}').ok_or_else(invalid)?;
            let digits = name.strip_prefix('-').unwrap_or(name);
            if !(1..=3).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
                if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    self.named(name);
                    return Ok(tail);
                }
                return Err(invalid());
            }
            (name, tail)
        } else {
            let digits = rest.strip_prefix('-').unwrap_or(rest);
            let n = digits
                .bytes()
                .take(3)
                .take_while(u8::is_ascii_digit)
                .count();
            if n == 0 {
                return Err(invalid());
            }
            rest.split_at(rest.len() - digits.len() + n)
        };
        let relative = token.starts_with('-');
        let n = token
            .trim_start_matches('-')
            .parse::<usize>()
            .map_err(|_| invalid())?;
        if n == 0 {
            return Err(format!(
                "Numbered reference cannot be zero at index {index}."
            ));
        }
        let id = if relative {
            if n > self.captures {
                return Err(format!("Invalid reference at index {index}."));
            }
            self.captures + 1 - n
        } else {
            n
        };
        self.targets.push(Ok(id));
        Ok(tail)
    }

    pub(super) fn reference(&mut self, rest: &str, index: usize) -> Result<usize, String> {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        let number = rest[..digits]
            .parse::<u32>()
            .map_err(|_| format!("Number is too big at index {index}."))?
            as usize;
        if (digits == 1 && number <= 7) || number <= self.captures {
            self.targets.push(Ok(number));
            Ok(digits)
        } else {
            Ok(0)
        }
    }

    pub(super) fn capture_id(&self) -> usize {
        self.captures
    }

    pub(super) fn placeholder(&self, out: &mut String) {
        use std::fmt::Write;
        // Keep a dot-all fallback inside each marker for complex referents.
        write!(out, "(?<r{}>(?s:.*))", self.targets.len() - 1).unwrap();
    }

    pub(super) fn validate(&self, prefilter: bool) -> Result<Vec<usize>, String> {
        let mut targets = Vec::with_capacity(self.targets.len());
        for &target in &self.targets {
            let id = match target {
                Ok(id) if id <= self.captures => id,
                Ok(id) => return Err(format!("Invalid back reference to expression {id}.")),
                Err(name) => *self
                    .names
                    .get(name)
                    .ok_or_else(|| format!("Invalid back reference to label '{name}'."))?,
            };
            targets.push(id);
        }
        for &condition in &self.conditions {
            if let Ok(id) = condition.parse::<usize>() {
                if id > self.captures {
                    return Err(format!("Invalid conditional reference to expression {id}."));
                }
            } else if !self.names.contains_key(condition) {
                return Err(format!(
                    "Invalid conditional reference to label '{condition}'."
                ));
            }
        }
        if !prefilter && !targets.is_empty() {
            return Err("Back-references are unsupported.".into());
        }
        Ok(targets)
    }
}

// PCRE accepts repeated modifiers and applies them in source order.
// regex-syntax wants each modifier at most once.
pub(super) fn modifiers(spec: &str) -> Option<(String, &str)> {
    let mut values = [None; 4];
    let flags = ['i', 'm', 's', 'x'];
    let mut enable = true;
    for (i, c) in spec.char_indices() {
        match c {
            '-' if enable => enable = false,
            ')' | ':' if !spec[..i].ends_with('-') => {
                let mut out = String::new();
                for value in [true, false] {
                    if !value && values.contains(&Some(false)) {
                        out.push('-');
                    }
                    for (flag, state) in flags.iter().zip(values) {
                        if state == Some(value) {
                            out.push(*flag);
                        }
                    }
                }
                return Some((out, &spec[i..]));
            }
            _ => values[flags.iter().position(|&f| f == c)?] = Some(enable),
        }
    }
    None
}

// parser/Parser.rl readUCP recognizes a closed, case-sensitive list. The
// Unicode backend also accepts aliases and assignments that PCRE rejects.
use super::ucp_table::PROPERTIES;

pub(super) fn check_property(name: &str, offset: usize, index: usize) -> Result<(), String> {
    if PROPERTIES.contains(&name) {
        return Ok(());
    }
    // A recognized token followed by additional text fails at the closing
    // brace. An unrecognized token fails at the start of its name.
    if PROPERTIES.iter().any(|p| name.starts_with(p)) {
        Err(format!("Malformed property at index {index}."))
    } else {
        Err(format!("Unknown property at index {offset}."))
    }
}
