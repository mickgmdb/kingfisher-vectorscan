//! PCRE configures the line convention and \R independently. A CRLF can
//! be one line terminator for anchors while either byte still matches
//! explicitly. \R consumes the pair atomically under either BSR setting.

use super::{limits::Settings, syntax::Encoding, Flag};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Convention {
    #[default]
    Lf,
    Cr,
    CrLf,
    AnyCrLf,
    Any,
}

#[derive(Default, Clone, Copy, Debug)]
pub(super) struct Newlines {
    line: Convention,
    bsr_crlf: bool,
    explicit: bool,
    byte_atoms: bool,
    start_line: Option<usize>,
}

impl Newlines {
    pub(super) fn controls<'a>(
        mut input: &'a [u8],
        flags: &mut Flag,
        limits: &mut Settings,
    ) -> Result<(&'a [u8], Self), &'static str> {
        let mut out = Self::default();
        while let Some(body) = input.strip_prefix(b"(*") {
            let Some(n) = body.iter().position(|&b| b == b')') else {
                break;
            };
            match &body[..n] {
                b"UTF" | b"UTF8" => *flags |= Flag::UTF8,
                b"UCP" => *flags |= Flag::UCP,
                b"CR" => out.line = Convention::Cr,
                b"LF" => out.line = Convention::Lf,
                b"CRLF" => out.line = Convention::CrLf,
                b"ANYCRLF" => out.line = Convention::AnyCrLf,
                b"ANY" => out.line = Convention::Any,
                b"BSR_ANYCRLF" => out.bsr_crlf = true,
                b"BSR_UNICODE" => out.bsr_crlf = false,
                // PCRE optimization hints have no corresponding switch
                // on the Rust verifier.
                b"NO_AUTO_POSSESS" => limits.auto_possess = false,
                b"NO_START_OPT" => limits.start_opt = false,
                other if limits.apply(other)? => {}
                _ => break,
            }
            input = &body[n + 1..];
        }
        out.byte_atoms = flags.contains(Flag::UTF8) && input.windows(2).any(|pair| pair == br"\C");
        Ok((input, out))
    }

    pub(super) fn lf(self) -> bool {
        self.line == Convention::Lf
    }

    // A # comment in extended mode runs to the next configured
    // newline, independently of the \R convention.
    pub(super) fn after_comment(self, text: &str, enc: Encoding) -> &str {
        let end = match self.line {
            Convention::Lf => text.find('\n'),
            Convention::Cr => text.find('\r'),
            Convention::CrLf => text.find("\r\n"),
            Convention::AnyCrLf => text.find(['\r', '\n']),
            Convention::Any => text.find(|c| {
                matches!(c, '\n'..='\r' | '\u{85}' | '\u{2028}' | '\u{2029}')
                    || enc == Encoding::Uncased && c == '\u{e085}'
            }),
        };
        end.map_or("", |i| {
            &text[i + text[i..].chars().next().unwrap().len_utf8()..]
        })
    }

    pub(super) fn explicit(&mut self, value: u32) {
        self.explicit |= matches!(value, 10 | 13);
    }

    // PCRE can restrict the search to line starts if a leading ^ or .*
    // follows only grouping or mode changes. Alternatives outside that
    // prefix can start elsewhere.
    pub(super) fn anchor(&mut self, mut prefix: &str, depth: usize) {
        while let Some(group) = prefix.strip_prefix('(') {
            prefix = group;
            if let Some(flags) = group.strip_prefix('?') {
                prefix = flags.trim_start_matches(['i', 's', 'm', 'x', '-']);
                let Some(rest) = prefix.strip_prefix([':', ')']) else {
                    return;
                };
                prefix = rest;
            }
        }
        if prefix.is_empty() {
            self.start_line = Some(depth);
        }
    }

    pub(super) fn alternative(&mut self, depth: usize) {
        if self.start_line.is_some_and(|start| depth <= start) {
            self.start_line = None;
        }
    }

    // PCRE advances from a failed candidate over both bytes of CRLF,
    // unless the pattern mentions either byte explicitly. A fresh search
    // starting on the LF can match, including a restart one character
    // after an empty match. \G marks that initial search offset.
    pub(super) fn skip_pair(self) -> bool {
        matches!(
            self.line,
            Convention::CrLf | Convention::AnyCrLf | Convention::Any
        ) && (self.start_line.is_some() || !self.explicit)
    }

    fn singles(self, enc: Encoding) -> &'static str {
        match self.line {
            Convention::Lf => r"\n",
            Convention::Cr => r"\r",
            Convention::AnyCrLf => r"\r\n",
            Convention::CrLf => unreachable!(),
            Convention::Any => match enc {
                Encoding::Uncased => r"\x0a-\x0d\x{e085}",
                Encoding::Latin1 => r"\x0a-\x0d\x85",
                Encoding::Utf8 => r"\x0a-\x0d\x85\x{2028}\x{2029}",
            },
        }
    }

    pub(super) fn dot(self, enc: Encoding) -> String {
        if self.byte_atoms && self.line != Convention::CrLf {
            // At a continuation byte, a dot advances to the next character
            // boundary. Use a real dot behind the newline test.
            return format!(r"(?:(?![{}])(?s:.))", self.singles(enc));
        }
        if self.line == Convention::CrLf {
            r"(?:(?!\r\n)(?s:.))".into()
        } else {
            format!("[^{}]", self.singles(enc))
        }
    }

    pub(super) fn start(self, enc: Encoding) -> String {
        let previous = match self.line {
            Convention::Lf => r"\n".into(),
            Convention::Cr => r"\r".into(),
            Convention::CrLf => r"\r\n".into(),
            _ => format!("[{}]", self.singles(enc)),
        };
        format!(r"(?:\A|(?<={previous})(?!\z))")
    }

    fn line_pattern(self, enc: Encoding) -> String {
        match self.line {
            Convention::CrLf => r"\r\n".into(),
            Convention::Cr => r"\r".into(),
            // Match complete newline scalars. A raw 0x85 at the end
            // of a UTF-8 character cannot introduce NEL.
            Convention::Any if self.byte_atoms => {
                r"(?-i:\r\n|[\x0a-\x0d]|\x85|\x{2028}|\x{2029})".into()
            }
            _ => format!(r"\r\n|[{}]", self.singles(enc)),
        }
    }

    pub(super) fn end(self, enc: Encoding, multiline: bool) -> String {
        if self.lf() {
            return if multiline { "$" } else { r"\Z" }.into();
        }
        let line = self.line_pattern(enc);
        if multiline {
            format!(r"(?=\z|{line})")
        } else {
            format!(r"(?=(?:{line})?\z)")
        }
    }

    pub(super) fn bsr(self, enc: Encoding) -> &'static str {
        if self.bsr_crlf {
            r"(?>\r\n|[\r\n])"
        } else if enc == Encoding::Uncased {
            r"(?>\r\n|[\x0a-\x0d\x{e085}])"
        } else {
            r"\R"
        }
    }
}
