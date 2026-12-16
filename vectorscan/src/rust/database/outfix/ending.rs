//! A single ID with optional end-of-data programs in a McClellan table.
//! Every nonempty auxiliary array is indexed by the original state ID.
//! A one-byte lookahead can implement a line end or a word boundary.
//! A previous-byte report at stream close still requires a final LF.

use super::Reader;

pub(in crate::rust::database) const CURRENT: u8 = 1;
pub(in crate::rust::database) const PREVIOUS: u8 = 2;
// A consuming report adjusted by one, originally used for multiline LF.
pub(in crate::rust::database) const LINE: u8 = 4;

#[derive(Clone, Debug)]
pub(in crate::rust) struct Reports {
    pub(super) id: u32,
    pub(in crate::rust::database) endings: Box<[u8]>,
}

impl Reports {
    pub(super) fn serialized_size(&self) -> usize {
        if self.endings.is_empty() {
            0
        } else {
            2 + self.endings.len()
        }
    }
    pub(super) fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.id.to_le_bytes());
        if !self.endings.is_empty() {
            out.extend_from_slice(&(self.endings.len() as u16).to_le_bytes());
            out.extend_from_slice(&self.endings);
        }
    }

    pub(super) fn read(r: &mut Reader<'_>, at_end: bool) -> Option<(u32, Vec<u8>)> {
        let id = r.u32()?;
        let entries = if at_end {
            let n = usize::from(r.u16()?);
            if !(2..=usize::from(super::word::MASK) + 1).contains(&n) {
                return None;
            }
            r.take(n)?.to_vec()
        } else {
            Vec::new()
        };
        Some((id, entries))
    }

    pub(super) fn finish(
        &self,
        q: usize,
        offset: u64,
        report: impl FnMut(u32, u64) -> bool,
    ) -> bool {
        let Some(&flags) = self.endings.get(q) else {
            return false;
        };
        deliver(
            self.id,
            flags & CURRENT != 0,
            flags & PREVIOUS != 0,
            offset,
            report,
        )
    }
}

// Preserve native list order. Termination and SINGLEMATCH exhaustion
// both short-circuit before delivery of the second end.
pub(super) fn deliver(
    id: u32,
    current: bool,
    previous: bool,
    offset: u64,
    mut report: impl FnMut(u32, u64) -> bool,
) -> bool {
    (current && report(id, offset)) || (previous && offset != 0 && report(id, offset - 1))
}

pub(super) fn validate(
    states: &[u8],
    start: usize,
    count: usize,
    mut edge: impl FnMut(usize, u8) -> (usize, bool),
) -> Option<()> {
    if states.is_empty() {
        return Some(());
    }
    let paired = states.iter().any(|&v| v & CURRENT != 0);
    if states.len() != count
        || states[0] != 0
        || states[start] != 0
        || (!paired && states.iter().any(|&v| v & PREVIOUS != 0))
        || !states.iter().any(|&v| v & (CURRENT | LINE) != 0)
        || states
            .iter()
            .any(|&v| v & !(CURRENT | PREVIOUS | LINE) != 0)
    {
        return None;
    }
    for q in 0..count {
        lookahead(paired, states[q] & CURRENT != 0, |b| {
            let (dest, accept) = edge(q, b);
            let v = states[dest];
            (accept == (v & LINE != 0)).then_some((accept, v & PREVIOUS != 0, v & CURRENT != 0))
        })?;
    }
    Some(())
}

// The engine has already consumed the byte when it adjusts a report by
// -1. In ng_asserts.cpp a word-boundary test treats EOD as non-word.
// Thus the EOD accept in the source state determines which whole class
// of next bytes must report. Keep the stricter LF-only rule for a
// previous-byte report on close, even in a machine with word boundaries.
pub(super) fn lookahead(
    paired: bool,
    current: bool,
    mut edge: impl FnMut(u8) -> Option<(bool, bool, bool)>,
) -> Option<()> {
    let mut newline = true;
    let mut boundary = true;
    for b in 0..=255 {
        let (adjust, previous, next_current) = edge(b)?;
        // Dual reports require a final LF extending a match that
        // was itself eligible for a current-offset end report.
        if previous && (b != b'\n' || (next_current && !current)) {
            return None;
        }
        newline &= !adjust || (paired && b == b'\n');
        let word = b.is_ascii_alphanumeric() || b == b'_';
        boundary &= adjust == (current != word);
        if !newline && !boundary {
            return None;
        }
    }
    Some(())
}
