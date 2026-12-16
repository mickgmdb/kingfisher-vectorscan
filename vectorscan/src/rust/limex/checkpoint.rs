use super::super::checkpoint::Reader;
use super::*;

impl Active {
    fn pack(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.live.len() as u32).to_le_bytes());
        for &word in &self.live {
            out.extend_from_slice(&(word as u32).to_le_bytes());
            let mut bits = self.bits[word];
            out.extend_from_slice(&bits.to_le_bytes());
            if self.origins.tracked() {
                while bits != 0 {
                    let pos = word * 64 + bits.trailing_zeros() as usize;
                    out.extend_from_slice(&self.origins.get(pos).to_le_bytes());
                    bits &= bits - 1;
                }
            }
        }
    }
    fn unpack(&mut self, r: &mut Reader<'_>, positions: usize, offset: u64) -> Option<()> {
        let count = r.u32()? as usize;
        if count > self.bits.len() {
            return None;
        }
        for _ in 0..count {
            let w = r.u32()? as usize;
            let mut bits = r.u64()?;
            if *self.bits.get(w)? != 0
                || bits == 0
                || w * 64 + 64 - bits.leading_zeros() as usize > positions
            {
                return None;
            }
            self.insert(w, bits);
            if self.origins.tracked() {
                while bits != 0 {
                    let pos = w * 64 + bits.trailing_zeros() as usize;
                    let origin = r.u64()?;
                    if origin > offset {
                        return None;
                    }
                    self.origins.write(pos, origin, false);
                    bits &= bits - 1;
                }
            }
        }
        Some(())
    }
}

impl State {
    pub(in super::super) fn pack(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.offset.to_le_bytes());
        if let Some(mpv) = &self.mpv {
            return mpv.pack(out);
        }
        if let Some(castle) = &self.castle {
            return castle.pack(out, self.offset);
        }
        if self.prefix_width != 0 {
            // Fixed-width loads may include unused scratch bytes.
            // Persist only the logical history followed by zero padding.
            let n = self.offset.min(self.prefix_width.into()) as usize;
            let mut history = [0; super::prefix::WIDTH];
            history[..n].copy_from_slice(&self.prefix_history[..n]);
            out.extend_from_slice(&history);
        }
        if let RunState::Class(length) = self.run {
            out.extend_from_slice(&length.to_le_bytes());
        }
        out.extend_from_slice(&[
            self.previous.is_some() as u8,
            self.previous.unwrap_or(0),
            self.prev_unicode_word as u8,
            self.pending_len as u8,
        ]);
        out.extend_from_slice(&self.pending);
        out.extend_from_slice(&self.final_lf.unwrap_or(0).to_le_bytes());
        self.checkpoint_positions().pack(out);
        if self.final_lf.is_some() {
            self.next.pack(out);
        }
        // Older offsets cannot be revisited by a future write. Keep
        // only flags for this boundary and a possible delayed final LF.
        for pair in &self.reports.last {
            for lag in 0..2 {
                let offset = self.offset.wrapping_sub(lag);
                let seen = pair[offset as usize & 1];
                let bits = if lag <= self.offset && seen.offset == offset {
                    seen.bits
                } else {
                    0
                };
                out.extend_from_slice(&bits.to_le_bytes());
            }
        }
    }
}

impl Limex {
    pub(in super::super) fn unpack(
        &self,
        state: &mut State,
        r: &mut Reader<'_>,
        offset: u64,
        terminated: bool,
    ) -> Option<()> {
        state.offset = r.u64()?;
        if self.mpv.is_some() || self.castle.is_some() {
            if state.offset > offset || (!terminated && state.offset != offset) {
                return None;
            }
            return if let Some(mpv) = &self.mpv {
                mpv.unpack(state.mpv.as_mut()?, r, state.offset)
            } else {
                state.castle.as_mut()?.unpack(r, state.offset, terminated)
            };
        }
        if self.prefixes.is_some() {
            state.prefix_history = r.bytes()?;
        }
        if matches!(state.run, RunState::Class(_)) {
            let length = r.u64()?;
            if length > state.offset {
                return None;
            }
            state.run = RunState::Class(length);
        }
        let has_prev = r.boolean()?;
        state.previous = has_prev.then_some(r.bytes::<1>()?[0]);
        state.prev_unicode_word = r.boolean()?;
        state.pending_len = r.bytes::<1>()?[0] as usize;
        state.pending = r.bytes()?;
        let width = match state.pending[0] {
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => 1,
        };
        if state.pending_len > 4
            || state.offset > offset
            || (!terminated
                && (offset - state.offset != state.pending_len as u64
                    || state.pending_len >= width))
        {
            return None;
        }
        let mask = r.u32()?;
        if mask != 0 {
            if state.offset == 0 || state.previous != Some(b'\n') {
                return None;
            }
            state.final_lf = Some(mask);
        }
        state.current.unpack(r, self.positions(), offset)?;
        if let Some(dfa) = &self.dfa {
            if !dfa.recognizes(&state.current, state.offset) || state.final_lf.is_some() {
                return None;
            }
        }
        if state.final_lf.is_some() {
            state.next.unpack(r, self.positions(), offset)?
        }
        for (word, pair) in state.reports.last.iter_mut().enumerate() {
            for lag in 0..2 {
                let bits = r.u64()?;
                if bits == 0 {
                    continue;
                }
                if word * 64 + 64 - bits.leading_zeros() as usize > self.reports {
                    return None;
                }
                let offset = state.offset.checked_sub(lag)?;
                pair[offset as usize & 1] = Delivered { offset, bits };
            }
        }
        Some(())
    }
}
