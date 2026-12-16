//! Stream checkpoints store live state and bounded literal history.
//! A checksum identifies the program. No database pointers are retained.
use super::*;

// Version 5 encodes deterministic states and short literals by ID. Older layouts cannot
// be restored into these states, even when the program checksum matches.
const MAGIC: &[u8; 4] = b"VSS\x05";

pub(super) struct Reader<'a>(pub &'a [u8]);

impl Reader<'_> {
    pub fn bytes<const N: usize>(&mut self) -> Option<[u8; N]> {
        let field = self.0.get(..N)?.try_into().ok()?;
        self.0 = &self.0[N..];
        Some(field)
    }
    pub fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.bytes()?))
    }
    pub fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.bytes()?))
    }
    pub fn boolean(&mut self) -> Option<bool> {
        match self.bytes()? {
            [0] => Some(false),
            [1] => Some(true),
            _ => None,
        }
    }
}

impl Scanner {
    /// Save resumable stream state at a chunk boundary.
    pub fn compress(&self) -> Result<Vec<u8>, Error> {
        if !self.db.mode().contains(ScanMode::STREAM) {
            return Err(Error::from(-7));
        }
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&self.db.checksum());
        let scratch = &self.scratch;
        out.extend_from_slice(&scratch.offset.to_le_bytes());
        out.push(scratch.terminated as u8);
        scratch.last.pack(&mut out).ok_or(Error::from(-1))?;
        scratch.logic.pack(&mut out);
        let hist = scratch.floating.history_slice();
        out.extend_from_slice(&(hist.len() as u32).to_le_bytes());
        out.extend_from_slice(hist);
        if let Some(state) = &scratch.state {
            state.pack(&mut out);
        } else {
            out.extend_from_slice(&scratch.prefix[..self.db.0.prefix_bytes()]);
        }
        let sum = database::crc32c(&out);
        out.extend_from_slice(&sum.to_le_bytes());
        Ok(out)
    }
}

impl CompiledDatabase {
    fn checksum(&self) -> [u8; 4] {
        if let Some(sum) = self.0.checksum.get() {
            return *sum;
        }
        // Encoding fills the shared cache once per program. Most C ABI
        // databases already serialized their inputs at construction time.
        let _ = self.serialize_source();
        *self.0.checksum.get().unwrap()
    }
    /// Resume a stream previously compressed for this program.
    pub fn expand(&self, bytes: &[u8]) -> Result<Scanner, Error> {
        if !self.mode().contains(ScanMode::STREAM) {
            return Err(Error::from(-7));
        }
        self.decode_checkpoint(bytes).ok_or_else(|| Error::from(-1))
    }

    fn decode_checkpoint(&self, bytes: &[u8]) -> Option<Scanner> {
        let (body, sum) = bytes.split_at(bytes.len().checked_sub(4)?);
        if database::crc32c(body).to_le_bytes() != sum {
            return None;
        }
        let mut reader = Reader(body.strip_prefix(MAGIC)?.strip_prefix(&self.checksum())?);
        let mut scanner = self.scanner();
        let s = &mut scanner.scratch;
        s.offset = reader.u64()?;
        s.terminated = reader.boolean()?;
        s.last.unpack(&mut reader, s.offset)?;
        s.logic.unpack(&mut reader)?;
        if !self
            .0
            .logic
            .valid_checkpoint(&s.logic, s.offset, s.terminated)
        {
            return None;
        }
        let history = reader.u32()? as usize;
        if let Some(groups) = &self.0.groups {
            let required = s.offset.min(groups.history() as u64) as usize;
            if history > required || (!s.terminated && history != required) {
                return None;
            }
        } else if history > self.0.floating.as_ref().map_or(0, |f| f.history)
            || history as u64 > s.offset
        {
            return None;
        }
        s.floating
            .history
            .extend_from_slice(reader.0.get(..history)?);
        reader.0 = &reader.0[history..];
        if let Engine::Outfix(dfa, once) = &self.0.engine {
            s.prefix[0] = reader.bytes::<1>()?[0];
            if dfa.state_bytes() == 2 {
                s.prefix[1] = reader.bytes::<1>()?[0];
            }
            let valid = if s.offset == 0 {
                s.prefix == [0; 2] || s.prefix == dfa.start()
            } else {
                usize::from(u16::from_le_bytes(s.prefix)) < dfa.states()
                    || (*once && s.prefix == dfa.exhausted())
            };
            return (reader.0.is_empty() && valid).then_some(scanner);
        }
        if let Engine::Noodle(noodle) = &self.0.engine {
            s.prefix[0] = reader.bytes::<1>()?[0];
            return (reader.0.is_empty() && noodle.valid(s.prefix[0], s.offset)).then_some(scanner);
        }
        let Engine::Limex(engine) = &self.0.engine else {
            return None;
        };
        let nfa_offset = if self.0.floating.as_ref().is_some_and(|f| f.residual == 0) {
            0
        } else {
            s.offset
        };
        engine.unpack(s.state.as_mut()?, &mut reader, nfa_offset, s.terminated)?;
        reader.0.is_empty().then_some(scanner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restored_stream_cannot_wrap_back_to_zero() {
        let db = CompiledDatabase::compile(
            vec![Pattern::new(b"abc".to_vec(), Flag::empty(), Some(1))],
            vec![],
            ScanMode::STREAM,
            false,
        )
        .unwrap();
        let mut scanner = db.scanner();
        scanner.scratch.offset = u64::MAX;
        let mut restored = db.expand(&scanner.compress().unwrap()).unwrap();
        assert!(matches!(
            restored.scan(b"abc", |_, _, _, _| panic!()),
            Scan::Terminate
        ));
        assert_eq!(restored.scratch.offset, u64::MAX);
    }

    #[test]
    fn resume_and_validate() {
        let mk = |expr: &str| {
            CompiledDatabase::compile(
                vec![Pattern::new(
                    expr.as_bytes().to_vec(),
                    Flag::SOM_LEFTMOST,
                    Some(1),
                )],
                vec![],
                ScanMode::STREAM | ScanMode::SOM_LARGE,
                false,
            )
            .unwrap()
        };
        let db = mk("foo.*bar$");
        let mut stream = db.scanner();
        stream.scan(b"x foo baz", |_, _, _, _| Scan::Continue);
        let saved = stream.compress().unwrap();
        for version in [1, 2, 3, 4] {
            let mut old = saved.clone();
            old[3] = version;
            let (data, checksum) = old.split_at_mut(saved.len() - 4);
            checksum.copy_from_slice(&database::crc32c(data).to_le_bytes());
            assert!(db.expand(&old).is_err());
        }
        for n in 0..saved.len() {
            assert!(db.expand(&saved[..n]).is_err());
        }
        assert!(mk("different").expand(&saved).is_err());
        let mut copy = db.expand(&saved).unwrap();
        let mut events = vec![];
        copy.scan(b" bar\n", |_, _, _, _| Scan::Continue);
        copy.finish(|id, from, to, _| {
            events.push((id, from, to));
            Scan::Continue
        });
        assert_eq!(events, [(1, 2, 13)]);
    }

    #[test]
    fn logical_active_mask_and_anchor_lifetime() {
        let patterns = vec![
            Pattern::new(b"^a.*b".to_vec(), Flag::QUIET, Some(1)),
            Pattern::new(b"^c".to_vec(), Flag::QUIET, Some(2)),
            Pattern::new(b"1 | 2".to_vec(), Flag::COMBINATION, Some(3)),
            Pattern::new(b"!2".to_vec(), Flag::COMBINATION, Some(4)),
        ];
        let db = CompiledDatabase::compile(patterns, vec![], ScanMode::STREAM, false).unwrap();
        let mut scanner = db.scanner();
        scanner.scan(b"ax", |_, _, _, _| unreachable!());
        let mut scanner = db.expand(&scanner.compress().unwrap()).unwrap();
        scanner.scan(b"b", |_, _, _, _| unreachable!());
        let mut scanner = db.expand(&scanner.compress().unwrap()).unwrap();
        let mut events = Vec::new();
        scanner.finish(|id, _, end, _| {
            events.push((id, end));
            Scan::Continue
        });
        assert_eq!(events, [(3, 3), (4, 3)]);
    }

    #[test]
    fn large_sparse_bank_preserves_single_match() {
        let patterns = (0..600)
            .map(|i| {
                Pattern::new(
                    format!("prefix{i:04}").into_bytes(),
                    Flag::SINGLEMATCH,
                    Some(i),
                )
            })
            .collect();
        let db = CompiledDatabase::compile(patterns, vec![], ScanMode::STREAM, false).unwrap();
        let mut s = db.scanner();
        let mut events = vec![];
        s.scan(b"prefix0599 prefix", |id, _, _, _| {
            events.push(id);
            Scan::Continue
        });
        let packed = s.compress().unwrap();
        let mut s = db.expand(&packed).unwrap();
        s.scan(b"0007 prefix0599", |id, _, _, _| {
            events.push(id);
            Scan::Continue
        });
        assert_eq!(events, [599, 7]);
        assert!(packed.len() < 600 * 8);
    }
}
