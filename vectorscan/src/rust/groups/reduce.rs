//! Reduce redundant unanchored starts before literal selection. With no
//! start offset to track, a match of a leading repeat can start at the
//! last mandatory copies. This gives a bounded prefix for more rules.

use regex_syntax::hir::{Class, Hir, HirKind, Look};

// Return the ASCII word status only when every matching byte at this
// edge has that status. In particular a nullable head proves nothing.
fn word_edge(h: &Hir, head: bool) -> Option<bool> {
    match h.kind() {
        HirKind::Capture(c) => word_edge(&c.sub, head),
        HirKind::Literal(l) => {
            let edge = if head { l.0.first() } else { l.0.last() };
            Some(regex_syntax::is_word_byte(*edge?))
        }
        HirKind::Class(Class::Bytes(c)) => {
            let mut bytes = c
                .iter()
                .flat_map(|r| r.start()..=r.end())
                .map(regex_syntax::is_word_byte);
            let word = bytes.next()?;
            bytes.all(|v| v == word).then_some(word)
        }
        HirKind::Concat(parts) => {
            word_edge(if head { parts.first()? } else { parts.last()? }, head)
        }
        HirKind::Repetition(r) if r.min > 0 => word_edge(&r.sub, head),
        _ => None,
    }
}

fn shorten(h: &Hir, boundary: bool) -> Option<Hir> {
    match h.kind() {
        HirKind::Capture(c) => shorten(&c.sub, boundary),
        HirKind::Concat(parts) => {
            let word = !boundary && matches!(parts[0].kind(), HirKind::Look(Look::WordAscii));
            let i = usize::from(word);
            let replacement = shorten(parts.get(i)?, boundary || word)?;
            let mut out = parts.to_vec();
            out[i] = replacement;
            Some(Hir::concat(out))
        }
        HirKind::Repetition(r) if r.max != Some(r.min) => {
            // With a leading \b, restarting between copies is valid only
            // if the last and first bytes always form another boundary.
            if boundary && (r.min == 0 || word_edge(&r.sub, true)? == word_edge(&r.sub, false)?) {
                return None;
            }
            let mut exact = r.clone();
            exact.max = Some(exact.min);
            Some(Hir::repetition(exact))
        }
        _ => None,
    }
}

pub(in crate::rust) fn reduce_start(h: &mut Hir) {
    if let Some(reduced) = shorten(h, false) {
        *h = reduced;
    }
}
