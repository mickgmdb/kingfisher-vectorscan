//! Internal state for multiplexing one scan worker across open streams.
//! The same program immediately decodes these trusted bytes. Persisted
//! checkpoints use checkpoint.rs and validate every field independently.

use super::super::checkpoint::Reader;
use super::{Active, Delivered, Limex, RunState, State};

// Sheng and McClellan8 store the complete transition state in one byte.
// Neither DFA needs left context, postponed assertions or SOM history.
impl Limex {
    pub(in super::super) fn byte_dfa(&self) -> bool {
        !self.som
            && matches!(
                self.dfa.as_deref(),
                Some(super::dfa::Dfa::Sheng(_) | super::dfa::Dfa::McClellan8(_))
            )
    }
}

impl State {
    pub(in super::super) fn load_dfa(&mut self, id: u8, offset: u64) {
        self.offset = offset;
        self.current.insert(0, u64::from(id));
    }

    pub(in super::super) fn save_dfa(&self) -> u8 {
        self.current.bits[0] as u8
    }
}

const ACTIVE: u8 = 1;
const REPORTS: u8 = 2;
const FINAL: u8 = 4;
const PREVIOUS: u8 = 8;
const WORD: u8 = 16;
const DELAYED: u8 = 32;
const PENDING: u32 = 6;

fn put(out: &mut Vec<u8>, mut n: u64) {
    while n >= 128 {
        out.push(n as u8 | 128);
        n >>= 7;
    }
    out.push(n as u8);
}

fn byte(src: &mut &[u8]) -> u8 {
    let (b, rest) = src.split_first().unwrap();
    *src = rest;
    *b
}

fn get(src: &mut &[u8]) -> u64 {
    let mut bits = 0;
    let mut shift = 0;
    loop {
        let b = byte(src);
        bits |= u64::from(b & 127) << shift;
        if b < 128 {
            return bits;
        }
        shift += 7;
    }
}

// One lane per byte, ending at a clear high bit. Dense words instead
// use a sentinel above the lane range followed by the mask itself.
fn put_mask(out: &mut Vec<u8>, mut bits: u64) {
    debug_assert_ne!(bits, 0);
    if bits.count_ones() > 8 {
        out.push(64);
        out.extend_from_slice(&bits.to_le_bytes());
    } else {
        while bits != 0 {
            let lane = bits.trailing_zeros() as u8;
            bits &= bits - 1;
            out.push(lane | if bits == 0 { 0 } else { 128 });
        }
    }
}

fn get_mask(src: &mut &[u8]) -> u64 {
    let mut b = byte(src);
    if b == 64 {
        let (word, rest) = src.split_at(8);
        *src = rest;
        return u64::from_le_bytes(word.try_into().unwrap());
    }
    let mut bits = 0;
    loop {
        bits |= 1 << (b & 63);
        if b < 128 {
            return bits;
        }
        b = byte(src);
    }
}

impl Active {
    fn save_live(&self, out: &mut Vec<u8>, offset: u64) {
        for (i, &w) in self.live.iter().enumerate() {
            put(out, 2 * w as u64 + u64::from(i + 1 < self.live.len()));
            let mut bits = self.bits[w];
            put_mask(out, bits);
            if self.origins.tracked() {
                while bits != 0 {
                    let pos = w * 64 + bits.trailing_zeros() as usize;
                    put(out, offset - self.origins.get(pos));
                    bits &= bits - 1;
                }
            }
        }
    }

    fn load_live(&mut self, src: &mut &[u8], offset: u64) {
        loop {
            let key = get(src) as usize;
            let w = key / 2;
            let mut bits = get_mask(src);
            self.insert(w, bits);
            if self.origins.tracked() {
                while bits != 0 {
                    let pos = w * 64 + bits.trailing_zeros() as usize;
                    self.origins.write(pos, offset - get(src), false);
                    bits &= bits - 1;
                }
            }
            if key & 1 == 0 {
                break;
            }
        }
    }
}

impl State {
    // Between prefix triggers, no automaton positions need saving and
    // neither of the last two report boundaries can be reached again.
    // Keep a full SIMD window so short writes need no variable-sized copy.
    #[inline]
    pub(in super::super) fn idle_history(&self) -> Option<[u8; super::prefix::WIDTH]> {
        (self.prefix_width != 0 && self.current.live.is_empty() && self.final_lf.is_none())
            .then_some(self.prefix_history)
    }

    pub(in super::super) fn load_history(
        &mut self,
        offset: u64,
        history: [u8; super::prefix::WIDTH],
    ) {
        debug_assert_ne!(self.prefix_width, 0);
        let n = offset.min(self.prefix_width.into()) as usize;
        self.offset = offset;
        self.previous = history[..n].last().copied();
        self.prefix_history = history;
    }

    pub(in super::super) fn save_stream(&self, out: &mut Vec<u8>) {
        if let Some(mpv) = &self.mpv {
            return mpv.pack(out);
        }
        if let Some(castle) = &self.castle {
            return castle.pack(out, self.offset);
        }
        if let RunState::Class(length) = self.run {
            return put(out, length);
        }
        let at = out.len();
        let mut flags = (self.pending_len as u8) << PENDING;
        out.push(0);
        // A literal window already contains the previous byte.
        if self.prefix_width != 0 {
            let n = self.offset.min(self.prefix_width.into()) as usize;
            out.extend_from_slice(&self.prefix_history[..n]);
            // A new trigger has to consume another byte before any
            // report can fire. With no live suffix, older offsets can
            // only be revisited by a postponed final-newline assertion.
            if self.current.live.is_empty() && self.final_lf.is_none() {
                return;
            }
        } else if let Some(b) = self.previous {
            flags |= PREVIOUS;
            out.push(b);
        }
        if self.prev_unicode_word {
            flags |= WORD;
        }
        out.extend_from_slice(&self.pending[..self.pending_len]);
        let current = self.checkpoint_positions();
        if !current.live.is_empty() {
            flags |= ACTIVE;
            current.save_live(out, self.offset);
        }
        if let Some(mask) = self.final_lf {
            flags |= FINAL;
            put(out, mask.into());
            if !self.next.live.is_empty() {
                flags |= DELAYED;
                self.next.save_live(out, self.offset);
            }
        }
        // Only the two most recent report boundaries can be revisited.
        for (w, pair) in self.reports.last.iter().enumerate() {
            for lag in 0..2 {
                let Some(offset) = self.offset.checked_sub(lag) else {
                    continue;
                };
                let last = pair[offset as usize & 1];
                if last.bits != 0 && last.offset == offset {
                    flags |= REPORTS;
                    put(out, 2 * w as u64 + lag + 1);
                    put_mask(out, last.bits);
                }
            }
        }
        if flags & REPORTS != 0 {
            out.push(0);
        }
        out[at] = flags;
    }
}

impl Limex {
    /// Restore into a reset worker. The caller supplies the scan offset
    /// including any buffered bytes of a partial UTF-8 code point.
    pub(in super::super) fn load_stream(&self, state: &mut State, bytes: &mut &[u8], offset: u64) {
        state.offset = offset;
        if let Some(mpv) = &self.mpv {
            let mut reader = Reader(bytes);
            mpv.unpack(state.mpv.as_mut().unwrap(), &mut reader, offset)
                .unwrap();
            *bytes = reader.0;
            return;
        }
        if let Some(castle) = &mut state.castle {
            let mut reader = Reader(bytes);
            castle.unpack(&mut reader, offset, false).unwrap();
            *bytes = reader.0;
            return;
        }
        if let RunState::Class(length) = &mut state.run {
            *length = get(bytes);
            return;
        }
        let flags = byte(bytes);
        state.pending_len = (flags >> PENDING) as usize;
        state.offset -= state.pending_len as u64;
        state.prev_unicode_word = flags & WORD != 0;
        if state.prefix_width != 0 {
            let n = state.offset.min(state.prefix_width.into()) as usize;
            let (history, rest) = bytes.split_at(n);
            state.prefix_history[..n].copy_from_slice(history);
            state.previous = history.last().copied();
            *bytes = rest;
            if flags == 0 {
                return;
            }
        } else if flags & PREVIOUS != 0 {
            state.previous = Some(byte(bytes));
        }
        let (pending, rest) = bytes.split_at(state.pending_len);
        state.pending[..state.pending_len].copy_from_slice(pending);
        *bytes = rest;
        if flags & ACTIVE != 0 {
            state.current.load_live(bytes, state.offset);
        }
        if flags & FINAL != 0 {
            state.final_lf = Some(get(bytes) as u32);
            if flags & DELAYED != 0 {
                state.next.load_live(bytes, state.offset);
            }
        }
        if flags & REPORTS != 0 {
            while let Some(key) = get(bytes).checked_sub(1) {
                let offset = state.offset - (key & 1);
                let slot = (key / 2) as usize;
                state.reports.mark_dirty(slot);
                state.reports.last[slot][offset as usize & 1] = Delivered {
                    offset,
                    bits: get_mask(bytes),
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use regex_syntax::hir::{Hir, Look};

    fn hir(expr: &str) -> Hir {
        regex_syntax::ParserBuilder::new()
            .unicode(false)
            .utf8(false)
            .build()
            .parse(expr)
            .unwrap()
    }

    fn compare(engine: &Limex, data: &[u8], max_size: usize) {
        for size in [1, 2, 7, 15, 16, 31, 257, data.len()] {
            let mut original = engine.start();
            let mut copied = engine.start();
            let mut offset = 0;
            let mut expected = Vec::new();
            let mut actual = Vec::new();
            let mut out = Vec::new();
            for part in data.chunks(size) {
                engine.scan(&mut original, part, false, |id, from, to| {
                    expected.push((id, from, to));
                    false
                });
                engine.scan(&mut copied, part, false, |id, from, to| {
                    actual.push((id, from, to));
                    false
                });
                offset += part.len() as u64;
                out.clear();
                copied.save_stream(&mut out);
                assert!(out.len() <= max_size, "size {} offset {offset}", out.len());
                out.push(0xfe);
                copied.reset();
                let mut bytes = out.as_slice();
                engine.load_stream(&mut copied, &mut bytes, offset);
                assert_eq!(bytes, [0xfe]);
                assert_eq!(copied.offset, original.offset);
                assert_eq!(copied.previous, original.previous);
                assert_eq!(copied.current.bits, original.current.bits);
                assert_eq!(copied.final_lf, original.final_lf);
            }
            engine.begin_close(&mut original);
            engine.begin_close(&mut copied);
            engine.scan(&mut original, &[], true, |id, from, to| {
                expected.push((id, from, to));
                false
            });
            engine.scan(&mut copied, &[], true, |id, from, to| {
                actual.push((id, from, to));
                false
            });
            assert_eq!(expected, actual, "write size {size}");
        }
    }

    #[test]
    fn rose_streams_save_one_origin_and_the_crossing_bytes() {
        let leftfix = hir("foo.*bar");
        let data = b"_foo_foo_bar_bar\nfoo___bar\nbar\nfoobar".repeat(12);
        let engine = Limex::compile_stream(&[(&leftfix, true)]).unwrap();
        assert!(engine.prefixes.is_some());
        assert_eq!(engine.positions(), 1);
        compare(&engine, &data, 10);

        let shared = hir("token=[a-z]{6}[01]");
        let engine = Limex::compile_stream(&[(&shared, true); 65]).unwrap();
        assert!(engine.prefixes.is_some());
        assert_eq!(engine.positions(), 0);
        compare(&engine, &b"_token=abcdef1".repeat(6), 13);

        let wide = hir("key=[0-9]{20}end");
        let engine = Limex::compile_stream(&[(&wide, true)]).unwrap();
        assert_eq!(engine.relative_width, 27);
        assert!(!engine.som);
        compare(&engine, &b"_key=00000000001111111111end".repeat(6), 12);
    }

    #[test]
    fn prefix_windows_remain_inline_across_write_boundaries() {
        let expressions: Vec<_> = (0..128)
            .map(|i| match i % 4 {
                0 => hir(&format!(r"\bservice-{i:03}:[a-z]{{2,6}}/[0-9]{{4,9}}\b")),
                1 => hir(&format!(
                    r"(?m:^component-{i:03}\s+(?:GET|POST)\s+/[a-z]+$)"
                )),
                2 => hir(&format!(r"(?i:task{i:03}-(?:ok|retry):[a-f0-9]{{5,13}})")),
                _ => hir(&format!(r"\[node{i:03}\]\s+id=[a-z]+:[0-9]{{1,6}}")),
            })
            .collect();
        for som in [false, true] {
            let patterns: Vec<_> = expressions.iter().map(|h| (h, som)).collect();
            let mut engine = Limex::compile(&patterns).unwrap();
            engine.enable_multiline(
                expressions
                    .iter()
                    .enumerate()
                    .filter_map(|(i, h)| {
                        h.properties()
                            .look_set_suffix()
                            .contains(Look::EndLF)
                            .then_some(i)
                    })
                    .collect(),
            );
            engine.enable_prefixes(true);
            assert!(engine.prefixes.is_some());
            let data=b"task002-ok:0123456\ncomponent-005 POST /somepage\n[node007] id=agent:66481\n service-124:data/12345\ncomponent-125 GET /sample\n".repeat(4);
            compare(&engine, &data, 30);
        }
    }

    #[test]
    fn restore_interleaved_engines_and_unfinished_scalars() {
        let data = "aaaaabαβcaaab☕ xxxxx aaababcdeftabcdeft\n".repeat(3);
        for exprs in [
            vec!["abcdeft[a-z]{3,70}", "a[a-z]{1,8}"],
            vec!["a{2,7}", r"\A[a-z]{2,70}", "[a-z]+"],
            vec!["a{2,7}"],
            vec!["ab|cdef"],
            vec![r"(?u:\b)\w+", r"(?u:\w+\b)"],
            vec![r"a{2,7}b\z", "b*", "[a-z]+\n"],
        ] {
            let hirs: Vec<_> = exprs.into_iter().map(hir).collect();
            for som in [false, true] {
                let patterns: Vec<_> = hirs.iter().map(|h| (h, som)).collect();
                let engine = Limex::compile(&patterns).unwrap();
                compare(&engine, data.as_bytes(), usize::MAX);
            }
        }
        let shared = hir("shared.*end");
        let many = Limex::compile(&[(&shared, true); 129]).unwrap();
        compare(&many, b"shared abc end shared end", usize::MAX);
    }

    #[test]
    fn checkpoints_ignore_unused_prefix_history_bytes() {
        let hirs: Vec<_> = (0..8)
            .map(|i| hir(&format!("(?m:^unit{i}:[a-z]+$)")))
            .collect();
        let patterns: Vec<_> = hirs.iter().map(|h| (h, true)).collect();
        let mut engine = Limex::compile(&patterns).unwrap();
        engine.enable_prefixes(true);
        let mut state = engine.start();
        assert!(state.prefix_width > 3);
        engine.scan(&mut state, b"uni", false, |_, _, _| panic!());
        let mut expected = Vec::new();
        state.pack(&mut expected);
        // The entire vector can be copied during scanning, but the
        // padding must have no effect on a persisted stream.
        state.prefix_history[3..].fill(0xfa);
        let mut actual = Vec::new();
        state.pack(&mut actual);
        assert_eq!(actual, expected);
    }

    #[test]
    fn masks_and_counters_round_trip() {
        for bits in [1, 1 << 63, 0x12345, 0xff00, 0xf100_8080_8080_0001, u64::MAX] {
            let mut data = Vec::new();
            put_mask(&mut data, bits);
            put(&mut data, bits);
            let mut src = data.as_slice();
            assert_eq!(get_mask(&mut src), bits);
            assert_eq!(get(&mut src), bits);
            assert!(src.is_empty());
        }
    }
}
