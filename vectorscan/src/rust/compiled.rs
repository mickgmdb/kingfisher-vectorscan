//! The dynamic mode API is shared by Rust applications and the C ABI.
//! Unlike a borrowed BlockScanner, a Scanner owns a reference to the program.
use super::*;
use crate::ScanMode;
use regex_syntax::hir::{Class, ClassBytes, ClassBytesRange, Hir};

/// Match constraints. Omitted offsets and distances impose no restrictions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ext {
    pub min_offset: u64,
    pub max_offset: Option<u64>,
    pub min_length: u64,
    pub edit_distance: u32,
    pub hamming_distance: u32,
}

impl Ext {
    pub(super) fn accepts(self, from: u64, to: u64) -> bool {
        to >= self.min_offset
            && to <= self.max_offset.unwrap_or(u64::MAX)
            && to.saturating_sub(from) >= self.min_length
    }
}

#[derive(Clone, Debug)]
pub struct CompiledDatabase(pub(super) Arc<Program>);

impl CompiledDatabase {
    pub fn compile(
        patterns: Vec<Pattern>,
        ext: Vec<Ext>,
        mode: ScanMode,
        literal: bool,
    ) -> Result<Self, Error> {
        info::validate_mode(mode).map_err(|msg| Error::HyperscanCompile(msg.into(), -1))?;
        if !ext.is_empty() && ext.len() != patterns.len() {
            return Err(Error::HyperscanCompile(
                "Invalid extended parameters.".into(),
                -1,
            ));
        }
        Program::build(patterns, mode, ext, literal).map(Self)
    }

    pub fn mode(&self) -> ScanMode {
        self.0.mode
    }
    pub fn size(&self) -> usize {
        self.0.size()
    }
    #[inline]
    pub fn scanner(&self) -> Scanner {
        Scanner {
            db: self.clone(),
            scratch: Scratch::new(&self.0),
            transfer: Vec::new(),
        }
    }
    /// Minimum number of NFA positions for a shared scratch area.
    pub fn positions(&self) -> usize {
        match &self.0.engine {
            Engine::Rose(_) | Engine::Noodle(_) | Engine::Outfix(..) => 0,
            Engine::Limex(nfa) => nfa.positions(),
        }
    }
    pub fn same_program(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Portable snapshot, including validated scan tables when supported.
    pub fn serialize(&self) -> Vec<u8> {
        database::encode(&self.0)
    }
    /// Exact number of bytes `serialize` will write, without allocating a snapshot.
    pub fn serialized_size(&self) -> usize {
        database::encoded_size(&self.0)
    }
    /// Store only the portable compiler inputs, including scan mode.
    /// Useful for an embedded handle that already owns the compiled tables.
    /// Loading these smaller snapshots invokes the compiler.
    /// Standalone Sheng imports have no source and store the portable DFA.
    pub fn serialize_source(&self) -> Vec<u8> {
        database::encode_source(&self.0)
    }
    /// Verify archive framing and checksum before using the stored payload.
    pub fn valid_archive(bytes: &[u8]) -> bool {
        Self::serialized_mode(bytes).is_ok()
    }
    pub fn serialized_mode(bytes: &[u8]) -> Result<ScanMode, Error> {
        if NativeDatabaseInfo::has_magic(bytes) {
            return Ok(NativeDatabaseInfo::parse(bytes)?.mode);
        }
        database::validate(bytes)
    }
    pub fn deserialize(bytes: &[u8]) -> Result<Self, Error> {
        if NativeDatabaseInfo::has_magic(bytes) {
            return database::native::restore(bytes);
        }
        database::restore(bytes)
    }
}

#[derive(Clone, Debug)]
pub struct Scanner {
    pub(super) db: CompiledDatabase,
    pub(super) scratch: Scratch,
    pub(super) transfer: Vec<u8>,
}
impl Scanner {
    pub fn database(&self) -> &CompiledDatabase {
        &self.db
    }
    pub fn size(&self) -> usize {
        self.scratch.size().unwrap() + size_of::<Self>() - size_of::<Scratch>()
            + self.transfer.capacity()
    }
    pub fn reset(&mut self) {
        self.transfer.clear();
        self.scratch.reset()
    }
    pub fn scan(&mut self, data: &[u8], on_match: impl FnMut(u32, u64, u64, u32) -> Scan) -> Scan {
        self.transfer.clear();
        let block = self.db.mode().contains(ScanMode::BLOCK);
        if block {
            self.reset();
        }
        self.db.0.run(&mut self.scratch, data, block, on_match)
    }
    /// Scan a complete logical block split across slices. Each call starts
    /// at offset zero and reports end-of-data assertions exactly once, even
    /// when all slices are empty. Only vectored databases support this API.
    pub fn scan_vectored<'a>(
        &mut self,
        buffers: impl IntoIterator<Item = &'a [u8]>,
        mut on_match: impl FnMut(u32, u64, u64, u32) -> Scan,
    ) -> Result<Scan, Error> {
        if !self.db.mode().contains(ScanMode::VECTORED) {
            return Err(Error::from(-7));
        }
        self.reset();
        for data in buffers {
            if !data.is_empty() && matches!(self.scan(data, &mut on_match), Scan::Terminate) {
                return Ok(Scan::Terminate);
            }
        }
        Ok(self.finish(on_match))
    }
    /// Flush end-of-data assertions for a stream or the last vector.
    pub fn finish(&mut self, on_match: impl FnMut(u32, u64, u64, u32) -> Scan) -> Scan {
        self.transfer.clear();
        self.db.0.run(&mut self.scratch, &[], true, on_match)
    }
    pub fn offset(&self) -> u64 {
        self.scratch.offset
    }
    pub fn terminated(&self) -> bool {
        self.scratch.terminated
    }
}

pub(super) fn literal_hir(p: &Pattern) -> Hir {
    if !p.flags.contains(Flag::CASELESS) {
        return Hir::literal(p.expression.clone());
    }
    Hir::concat(
        p.expression
            .iter()
            .map(|&b| {
                if b.is_ascii_alphabetic() {
                    let upper = b.to_ascii_uppercase();
                    let lower = b.to_ascii_lowercase();
                    Hir::class(Class::Bytes(ClassBytes::new([
                        ClassBytesRange::new(upper, upper),
                        ClassBytesRange::new(lower, lower),
                    ])))
                } else {
                    Hir::literal([b])
                }
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn scanner(mode: ScanMode) -> Scanner {
        let p = Pattern::new(b"fo+x$".to_vec(), Flag::SOM_LEFTMOST, Some(9));
        CompiledDatabase::compile(vec![p], vec![], mode, false)
            .unwrap()
            .scanner()
    }

    #[test]
    fn vectored_resets_between_calls_and_offsets_span_buffers() {
        let mut scanner = scanner(ScanMode::VECTORED);
        let mut events = vec![];
        for _ in 0..2 {
            let inputs: &[&[u8]] = &[b"", b" fo", b"o", b"", b"x", b""];
            let result = scanner
                .scan_vectored(inputs.iter().copied(), |id, from, to, flags| {
                    events.push((id, from, to, flags));
                    Scan::Terminate
                })
                .unwrap();
            assert!(matches!(result, Scan::Terminate));
        }
        assert_eq!(events, [(9, 1, 5, 0); 2]);
        let result = scanner.scan_vectored([], |_, _, _, _| panic!()).unwrap();
        assert!(matches!(result, Scan::Continue));
        assert_eq!(scanner.offset(), 0);
        assert!(scanner.compress().is_err());
    }

    #[test]
    fn vectored_rejects_wrong_mode_before_reading() {
        let mut block = scanner(ScanMode::BLOCK);
        let input = std::iter::from_fn(|| -> Option<&[u8]> { panic!("read input") });
        assert!(matches!(
            block.scan_vectored(input, |_, _, _, _| panic!()),
            Err(Error::Hyperscan(_, -7))
        ));
    }
}
