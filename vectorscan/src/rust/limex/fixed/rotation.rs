// Tiny writes would otherwise shift every live word for every byte.
// Keep the graph's positions in the spare mask vector with a rotating
// origin. Larger writes and both stream codecs see canonical positions.
use super::{Active, Chain, Delivered, State, FIRST, LAST, REPEAT, SECOND};
use std::borrow::Cow;

#[derive(Clone, Copy, Debug)]
pub(in super::super) struct Rotation {
    width: u16,
    head: u16,
    since_start: u16,
}

#[derive(Clone, Copy, Debug)]
pub(in super::super) enum RunState {
    Plain,
    Class(u64),
    Rotated(Rotation),
    Ending(super::ending::Queue),
}

impl Rotation {
    fn restore(self, bits: &[u64], dst: &mut Active) {
        let width = usize::from(self.width);
        let mut pos = usize::from(self.head);
        for w in 0..bits.len() {
            let shift = pos % 64;
            let mut mask = bits[pos / 64] >> shift;
            if shift != 0 && pos / 64 + 1 < bits.len() {
                mask |= bits[pos / 64 + 1] << (64 - shift);
            }
            if width - pos < 64 {
                mask |= bits[0] << (width - pos);
            }
            if w + 1 == bits.len() {
                mask &= super::through_bit(width - 1);
            }
            super::insert_word(dst, w, mask);
            pos += 64;
            if pos >= width {
                pos -= width;
            }
        }
    }
}

impl State {
    pub(in super::super) fn checkpoint_positions(&self) -> Cow<'_, Active> {
        if let RunState::Rotated(r) = self.run {
            let mut canonical = self.current.clone();
            r.restore(&self.next.bits, &mut canonical);
            Cow::Owned(canonical)
        } else if let RunState::Ending(queue) = self.run {
            let mut canonical = self.current.clone();
            canonical.bits.fill(0);
            queue.restore(&self.current.bits, &mut canonical);
            Cow::Owned(canonical)
        } else {
            Cow::Borrowed(&self.current)
        }
    }

    pub(super) fn unrotate(&mut self) {
        if let RunState::Rotated(r) = self.run {
            r.restore(&self.next.bits, &mut self.current);
            self.next.bits.fill(0);
            self.run = RunState::Plain;
        }
    }
}

#[inline]
fn replace(bits: &mut [u64], pos: usize, set: bool) {
    let mask = 1u64 << (pos % 64);
    let word = &mut bits[pos / 64];
    *word = (*word & !mask) | if set { mask } else { 0 };
}

impl Chain {
    pub(super) fn short(
        &self,
        state: &mut State,
        base: u64,
        data: &[u8],
        mut report: impl FnMut(u64, u64) -> bool,
    ) -> bool {
        if matches!(state.run, RunState::Plain) {
            state.next.clear();
            std::mem::swap(&mut state.current.bits, &mut state.next.bits);
            state.current.live.clear();
            state.run = RunState::Rotated(Rotation {
                width: self.width,
                head: 0,
                since_start: 0,
            });
        }
        let RunState::Rotated(r) = &mut state.run else {
            unreachable!()
        };
        let bits = &mut state.next.bits;
        for (i, &byte) in data.iter().enumerate() {
            let flags = self.classes[byte as usize];
            let first = usize::from(r.head);
            let last = if first == 0 {
                self.width() - 1
            } else {
                first - 1
            };
            let before = if last == 0 {
                self.width() - 1
            } else {
                last - 1
            };
            let second = flags & SECOND != 0 && bits[first / 64] & (1 << (first % 64)) != 0;
            let accept = flags & LAST != 0 && bits[before / 64] & (1 << (before % 64)) != 0;
            // Shifting the origin advances all R positions together.
            // An escape invalidates them, but A, B and Z are independent.
            if flags & REPEAT == 0 {
                bits.fill(0);
            }
            replace(bits, last, flags & FIRST != 0);
            replace(bits, first, second);
            replace(bits, before, accept);
            r.head = last as u16;
            r.since_start = if flags & FIRST != 0 {
                0
            } else {
                r.since_start + 1
            };
            if accept {
                let offset = base + i as u64 + 1;
                state.reports.mark_dirty(0);
                state.reports.last[0][offset as usize & 1] = Delivered { offset, bits: 1 };
                if report(0, offset) {
                    state.offset = offset;
                    state.previous = Some(byte);
                    return true;
                }
            }
        }
        // A full turn without a new A has overwritten every slot.
        // Return to accelerated prefix search on the next write.
        if r.since_start >= r.width {
            debug_assert!(bits.iter().all(|&word| word == 0));
            state.run = RunState::Plain;
        }
        state.offset = base + data.len() as u64;
        state.previous = data.last().copied();
        false
    }
}
