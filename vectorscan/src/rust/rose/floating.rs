// Copyright (c) 2015-2019, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Floating literals share one HWLM matcher and a bounded history across
//! stream writes. Keep non-literal expressions in the position automaton.
//! Folding is only a filter for case-sensitive literals in a mixed set.
use super::{Class, Hir, HirKind, Matcher, Shufti};
use crate::rust::limex;
use std::mem::size_of_val;

#[derive(Debug, Clone)]
pub(in super::super) struct Floating {
    matcher: Matcher,
    alphabet: Option<Box<Alphabet>>,
    tail: Option<Box<(Shufti, usize)>>,
    // Empty for uniform exact words. Their width is history + 1 and
    // the matcher has already verified every byte.
    roles: Box<[Role]>,
    pub(in super::super) history: usize,
    fold: bool,
    pub(in super::super) residual: usize,
}

#[derive(Debug, Clone)]
struct Role {
    width: usize,
    exact: Option<Box<[u8]>>,
}

#[derive(Default, Clone, Debug)]
pub(in super::super) struct State {
    pub(in super::super) history: Vec<u8>,
    pub(in super::super) history_head: usize,
    window: Vec<u8>,
}

impl State {
    pub(in super::super) fn heap_bytes(&self) -> usize {
        self.history.capacity() + self.window.capacity()
    }

    #[inline]
    pub(in super::super) fn history_slice(&self) -> &[u8] {
        &self.history[self.history_head..]
    }

    #[inline]
    pub(in super::super) fn clear_history(&mut self) {
        self.history.clear();
        self.history_head = 0;
    }
}

// An ASCII pair class is a caseless byte. Reject mixed sensitivity within
// a word, except for bytes unchanged by ASCII folding.
pub(in super::super) fn collect(
    hir: &Hir,
    out: &mut Vec<u8>,
    caseless: &mut Option<bool>,
) -> Option<()> {
    match hir.kind() {
        HirKind::Literal(lit) => {
            if lit.0.iter().any(u8::is_ascii_alphabetic) && caseless.replace(false) == Some(true) {
                return None;
            }
            out.extend_from_slice(&lit.0);
        }
        HirKind::Class(Class::Bytes(c)) => {
            let [a, b] = c.ranges() else { return None };
            if a.start() != a.end()
                || b.start() != b.end()
                || a.start().to_ascii_lowercase() != b.start()
                || caseless.replace(true) == Some(false)
            {
                return None;
            }
            out.push(b.start());
        }
        HirKind::Concat(parts) => {
            for part in parts {
                collect(part, out, caseless)?;
            }
        }
        HirKind::Capture(c) => collect(&c.sub, out, caseless)?,
        _ => return None,
    }
    Some(())
}

// Only prefixes of literals can cross a write boundary. Reserve one
// nibble for all bytes absent from these prefixes, represented by a byte
// that cannot match any of them.
#[derive(Debug, Clone)]
struct Alphabet {
    code: [u8; 256],
    byte: [u8; 16],
}
impl Alphabet {
    fn build(needles: &[&[u8]]) -> Option<Box<Self>> {
        let mut code = [0; 256];
        let mut byte = [0; 16];
        let mut next = 1;
        for word in needles {
            for &b in &word[..word.len() - 1] {
                if code[b as usize] == 0 {
                    *byte.get_mut(next)? = b;
                    code[b as usize] = next as u8;
                    next += 1;
                }
            }
        }
        byte[0] = code.iter().position(|&n| n == 0)? as u8;
        Some(Box::new(Self { code, byte }))
    }
}

#[inline(always)]
fn copy_short(dst: &mut [u8], src: &[u8]) {
    let n = src.len();
    debug_assert!(dst.len() >= n);
    let d = dst.as_mut_ptr();
    let s = src.as_ptr();
    // SAFETY: caller guarantees dst.len() >= n and non-overlapping slices.
    // Fixed-width overlapping copies avoid dynamic libc memcpy calls
    // (notably slow on musl) for short stream histories and chunks.
    unsafe {
        if n > 64 {
            std::ptr::copy_nonoverlapping(s, d, n);
        } else if n >= 32 {
            std::ptr::copy_nonoverlapping(s, d, 32);
            std::ptr::copy_nonoverlapping(s.add(n - 32), d.add(n - 32), 32);
        } else if n >= 16 {
            std::ptr::copy_nonoverlapping(s, d, 16);
            std::ptr::copy_nonoverlapping(s.add(n - 16), d.add(n - 16), 16);
        } else if n >= 8 {
            std::ptr::copy_nonoverlapping(s, d, 8);
            std::ptr::copy_nonoverlapping(s.add(n - 8), d.add(n - 8), 8);
        } else if n >= 4 {
            std::ptr::copy_nonoverlapping(s, d, 4);
            std::ptr::copy_nonoverlapping(s.add(n - 4), d.add(n - 4), 4);
        } else if n >= 1 {
            *d = *s;
            *d.add(n >> 1) = *s.add(n >> 1);
            *d.add(n - 1) = *s.add(n - 1);
        }
    }
}

#[inline(always)]
fn update_history(history: &mut Vec<u8>, data: &[u8], limit: usize) {
    if data.len() >= limit {
        let tail = &data[data.len() - limit..];
        if history.len() == limit {
            copy_short(history, tail);
        } else {
            history.clear();
            history.reserve(limit);
            // SAFETY: reserved `limit` bytes; `copy_short` initializes all of them.
            unsafe {
                let dst = std::slice::from_raw_parts_mut(history.as_mut_ptr(), limit);
                copy_short(dst, tail);
                history.set_len(limit);
            }
        }
    } else {
        let discard = (history.len() + data.len()).saturating_sub(limit);
        history.drain(..discard);
        history.extend_from_slice(data);
    }
}

impl Floating {
    pub(in super::super) fn inline(&self) -> bool {
        self.residual == 0 && self.tail.is_none() && (self.history <= 8 || self.alphabet.is_some())
    }
    pub(in super::super) fn load_history(&self, state: &mut State, cursor: u64, src: &[u8]) {
        let n = cursor.min(self.history as u64) as usize;
        if let Some(a) = &self.alphabet {
            for i in 0..n {
                let code = (src[i / 2] >> (4 * (i % 2))) & 15;
                state.history.push(a.byte[code as usize]);
            }
        } else {
            state.history.extend_from_slice(&src[..n]);
        }
    }
    pub(in super::super) fn save_history(&self, state: &State, out: &mut [u8]) {
        out.fill(0);
        if let Some(a) = &self.alphabet {
            for (i, &b) in state.history.iter().enumerate() {
                out[i / 2] |= a.code[b as usize] << (4 * (i % 2));
            }
        } else {
            out[..state.history.len()].copy_from_slice(&state.history);
        }
    }
}

impl Floating {
    pub(in super::super) fn exact(words: &[&[u8]]) -> Self {
        let history = words.iter().map(|word| word.len()).max().unwrap() - 1;
        let roles = if words.iter().all(|word| word.len() == history + 1) {
            Box::<[Role]>::default()
        } else {
            words
                .iter()
                .map(|word| Role {
                    width: word.len(),
                    exact: None,
                })
                .collect()
        };
        Self {
            matcher: Matcher::new(words),
            alphabet: None,
            tail: None,
            roles,
            history,
            fold: false,
            residual: 0,
        }
    }

    // A literal followed by a fixed class run has a constant report
    // delay. Reuse the uniform-width bridge, including all bytes needed
    // to confirm the run when a write cuts through the suffix.
    fn delayed(hir: &Hir) -> Option<Self> {
        let HirKind::Concat(parts) = hir.kind() else {
            return None;
        };
        let [head, tail] = parts.as_slice() else {
            return None;
        };
        let HirKind::Literal(literal) = head.kind() else {
            return None;
        };
        let HirKind::Repetition(run) = tail.kind() else {
            return None;
        };
        let delay = run.min as usize;
        if run.max != Some(run.min)
            || delay == 0
            || literal.0.len() < 2
            || !(18..=64).contains(&(literal.0.len() + delay))
        {
            return None;
        }
        let class = crate::rust::repeat::byte_class(&run.sub)?;
        let mut bank = Self::exact(&[&literal.0]);
        bank.history += delay;
        bank.tail = Some(Box::new((Shufti::new(&class), delay)));
        Some(bank)
    }

    // Reorder the report map so residual NFA indices form a dense prefix.
    pub(in super::super) fn split(
        patterns: &mut Vec<(&Hir, bool)>,
        indices: &mut Vec<usize>,
        streaming: bool,
    ) -> Option<Self> {
        if streaming && patterns.len() == 1 {
            let bank = Self::delayed(patterns[0].0)?;
            patterns.clear();
            return Some(bank);
        }
        if patterns.len() < 16 {
            return None;
        }
        let mut words = Vec::new();
        let mut residual = Vec::new();
        let mut reports = Vec::new();
        for (i, &(hir, _)) in patterns.iter().enumerate() {
            let mut word = Vec::new();
            let mut caseless = None;
            if collect(hir, &mut word, &mut caseless).is_some() && !word.is_empty() {
                words.push((word, caseless.unwrap_or(false), indices[i]));
            } else {
                residual.push(patterns[i]);
                reports.push(indices[i]);
            }
        }
        if words.len() < 16 || words.len() < residual.len() {
            return None;
        }
        let fold = words.iter().any(|(_, fold, _)| *fold);
        let mut history = 0;
        let uniform = !fold
            && words
                .iter()
                .all(|(bytes, _, _)| bytes.len() == words[0].0.len());
        let roles = if uniform {
            reports.extend(words.iter().map(|&(_, _, index)| index));
            history = words[0].0.len() - 1;
            Box::<[Role]>::default()
        } else {
            words
                .iter_mut()
                .map(|(bytes, nocase, index)| {
                    reports.push(*index);
                    history = history.max(bytes.len() - 1);
                    let exact = (fold && !*nocase).then(|| bytes.clone().into_boxed_slice());
                    if fold {
                        bytes.make_ascii_lowercase();
                    }
                    Role {
                        width: bytes.len(),
                        exact,
                    }
                })
                .collect()
        };
        let needles: Vec<_> = words.iter().map(|(word, _, _)| word.as_slice()).collect();
        let matcher = Matcher::new(&needles);
        *patterns = residual;
        *indices = reports;
        let alphabet = if streaming && !fold && patterns.is_empty() && (9..=16).contains(&history) {
            Alphabet::build(&needles)
        } else {
            None
        };
        Some(Self {
            matcher,
            alphabet,
            tail: None,
            roles,
            history,
            fold,
            residual: patterns.len(),
        })
    }

    pub(in super::super) fn heap_bytes(&self) -> usize {
        self.matcher.heap_bytes()
            + self.alphabet.as_deref().map_or(0, size_of_val)
            + self.tail.as_deref().map_or(0, size_of_val)
            + size_of_val(&*self.roles)
            + self
                .roles
                .iter()
                .filter_map(|r| r.exact.as_deref())
                .map(<[u8]>::len)
                .sum::<usize>()
    }

    fn uniform(
        &self,
        state: &mut State,
        data: &[u8],
        base: u64,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        let mut scan = |input: &[u8], origin: u64| {
            self.matcher.scan(input, |id, end| {
                let end = if let Some((class, delay)) = self.tail.as_deref() {
                    if input.len() - end < *delay || !class.all(&input[end..end + delay]) {
                        return false;
                    }
                    end + delay
                } else {
                    end
                };
                let to = origin + end as u64;
                report(self.residual + id, to - (self.history as u64 + 1), to)
            })
        };
        let prefix = state.history.len();
        // Only the first width - 1 bytes can complete a crossing match.
        // Every match wholly within the write ends later. For short writes
        // combine both ranges to amortize the matcher setup.
        let mut used = 0;
        if prefix != 0 {
            used = if data.len() <= 512 {
                data.len()
            } else {
                self.history.min(data.len())
            };
            let total = prefix + used;
            if total <= 128 {
                let mut stack = std::mem::MaybeUninit::<[u8; 128]>::uninit();
                // SAFETY: `total <= 128`; both halves initialize `stack[..total]`.
                let bridge = unsafe {
                    let buf =
                        std::slice::from_raw_parts_mut(stack.as_mut_ptr().cast::<u8>(), total);
                    copy_short(&mut buf[..prefix], &state.history);
                    copy_short(&mut buf[prefix..total], &data[..used]);
                    std::slice::from_raw_parts(stack.as_ptr().cast::<u8>(), total)
                };
                if scan(bridge, base - prefix as u64) {
                    return true;
                }
            } else {
                state.window.clear();
                state.window.reserve(total);
                // SAFETY: reserved `total` bytes; both halves initialize `window[..total]`.
                unsafe {
                    let buf = std::slice::from_raw_parts_mut(state.window.as_mut_ptr(), total);
                    copy_short(&mut buf[..prefix], &state.history);
                    copy_short(&mut buf[prefix..total], &data[..used]);
                    state.window.set_len(total);
                }
                if scan(&state.window, base - prefix as u64) {
                    return true;
                }
            }
        }
        if used < data.len() && scan(data, base) {
            return true;
        }
        update_history(&mut state.history, data, self.history);
        false
    }

    pub(in super::super) fn literals(
        &self,
        state: &mut State,
        mut data: &[u8],
        mut base: u64,
        report: &mut impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        if self.roles.is_empty() {
            return !data.is_empty() && self.uniform(state, data, base, report);
        }
        while !data.is_empty() {
            let n = data.len().min(4096.max(self.history));
            let chunk = &data[..n];
            let prefix = state.history.len();
            let window = if prefix == 0 && !self.fold {
                chunk
            } else {
                state.window.clear();
                state.window.extend_from_slice(&state.history);
                state.window.extend_from_slice(chunk);
                if self.fold {
                    state.window.make_ascii_lowercase();
                }
                state.window.as_slice()
            };
            if self.matcher.scan(window, |id, end| {
                if end <= prefix {
                    return false;
                }
                let role = &self.roles[id];
                let from = end - role.width;
                if let Some(exact) = role.exact.as_deref() {
                    let prev = prefix.saturating_sub(from);
                    if prev != 0 && state.history[from..] != exact[..prev] {
                        return false;
                    }
                    if chunk[from.saturating_sub(prefix)..end - prefix] != exact[prev..] {
                        return false;
                    }
                }
                let to = base + (end - prefix) as u64;
                report(self.residual + id, to - role.width as u64, to)
            }) {
                return true;
            }
            update_history(&mut state.history, chunk, self.history);
            base += n as u64;
            data = &data[n..];
        }
        false
    }

    pub(in super::super) fn scan(
        &self,
        state: &mut State,
        nfa: (&limex::Limex, &mut limex::State),
        data: &[u8],
        base: u64,
        eod: bool,
        mut report: impl FnMut(usize, u64, u64) -> bool,
    ) -> bool {
        // Interleave both engines by end offset, without collecting an
        // unbounded vector of matches or scanning past a terminating callback.
        let mut consumed = 0;
        if self.residual != 0
            && nfa.0.scan(nfa.1, data, eod, |id, from, to| {
                let end = (to.saturating_sub(base) as usize)
                    .min(data.len())
                    .max(consumed);
                let stopped = self.literals(
                    state,
                    &data[consumed..end],
                    base + consumed as u64,
                    &mut report,
                );
                consumed = end;
                stopped || report(id, from, to)
            })
        {
            return true;
        }
        self.literals(
            state,
            &data[consumed..],
            base + consumed as u64,
            &mut report,
        )
    }
}

#[cfg(test)]
mod tests {
    use crate::{CompiledDatabase, Ext, Flag, Pattern, Scan, ScanMode};

    #[test]
    fn delayed_class_reports_cross_every_write_and_checkpoint() {
        for delay in [16, 24, 62] {
            let pattern = Pattern::new(
                format!("ab[a-z]{{{delay}}}").into_bytes(),
                Flag::SOM_LEFTMOST,
                Some(42),
            );
            let db = CompiledDatabase::compile(
                vec![pattern],
                vec![],
                ScanMode::STREAM | ScanMode::SOM_LARGE,
                false,
            )
            .unwrap();
            assert!(db.0.floating.as_ref().unwrap().tail.is_some());
            let mut data = b"abcab!ab".to_vec();
            data.extend_from_slice(&b"abababcd".repeat(81));
            let expected: Vec<_> = data
                .windows(delay + 2)
                .enumerate()
                .filter(|(_, s)| s.starts_with(b"ab") && s[2..].iter().all(u8::is_ascii_lowercase))
                .map(|(i, _)| (i as u64, (i + 2 + delay) as u64))
                .collect();
            for width in [1, 2, delay, delay + 1, delay + 2, 97, 541] {
                let mut worker = db.scanner();
                let mut hits = Vec::new();
                for chunk in data.chunks(width) {
                    worker.scan(chunk, |id, from, to, _| {
                        assert_eq!(id, 42);
                        hits.push((from, to));
                        Scan::Continue
                    });
                    worker = db.expand(&worker.compress().unwrap()).unwrap();
                }
                worker.finish(|_, _, _, _| panic!());
                assert_eq!(hits, expected);
            }
        }
    }

    #[test]
    fn direct_stream_reports_skip_quiet_and_honor_ext_and_som() {
        let patterns: Vec<_> = (0..32)
            .map(|i| {
                let flags = match i {
                    1 => Flag::QUIET,
                    2 => Flag::SOM_LEFTMOST,
                    _ => Flag::empty(),
                };
                Pattern::new(format!("Key-{i:05}").into_bytes(), flags, Some(i))
            })
            .collect();
        for restricted in [false, true] {
            let mut ext = vec![Ext::default(); patterns.len()];
            if restricted {
                ext[2].min_offset = 20;
            }
            let db = CompiledDatabase::compile(
                patterns.clone(),
                ext,
                ScanMode::STREAM | ScanMode::SOM_SMALL,
                false,
            )
            .unwrap();
            let data = [b"!Key-00001Key-00002Key-00003".as_slice(), &[b'x'; 1024]].concat();
            for split in 0..=28 {
                let mut s = db.scanner();
                let mut hits = Vec::new();
                let mut hit = |id, from, to, _| {
                    hits.push((id, from, to));
                    Scan::Continue
                };
                s.scan(&data[..split], &mut hit);
                let mut s = db.expand(&s.compress().unwrap()).unwrap();
                s.scan(&data[split..], &mut hit);
                s.finish(hit);
                if restricted {
                    assert_eq!(hits, [(3, 0, 28)]);
                } else {
                    assert_eq!(hits, [(2, 10, 19), (3, 0, 28)]);
                }
            }
            let mut scanner = db.scanner();
            let result = scanner.scan(&data, |id, _, _, _| {
                assert_eq!(id, if restricted { 3 } else { 2 });
                Scan::Terminate
            });
            assert!(matches!(result, Scan::Terminate));
        }
    }
}
