//! Multiplex a streaming worker across independent inputs. Only the current
//! input needs an expanded NFA, transition cache and temporary report buffers.
//! Switching inputs saves live positions and history without archiving the
//! database or hashing bytes. Consecutive writes do no packing at all.
use super::{
    checkpoint::Reader, CompiledDatabase, Engine, Error, Program, Scan, ScanMode, Scanner, Scratch,
    StreamingDatabase,
};
use std::cell::UnsafeCell;
use std::mem::{replace, size_of};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

const SCANNING: u64 = 1 << 63;
const POOL_BUSY: u64 = 1 << 62;
const KEY_MASK: u64 = POOL_BUSY - 1;
const NONE: u64 = 0;
const INLINE_IDLE: u64 = 1;

#[inline(always)]
fn encode_active(key: Active) -> u64 {
    match key {
        Active::History(index) => 1 + u64::from(index),
        Active::General(index) => 256 + index as u64,
    }
}

#[inline(always)]
fn decode_active(bits: u64) -> Option<Active> {
    let key = bits & KEY_MASK;
    if key == NONE {
        None
    } else if key < 256 {
        Some(Active::History((key - 1) as u8))
    } else {
        Some(Active::General((key - 256) as usize))
    }
}

#[cfg_attr(
    all(target_arch = "aarch64", not(target_feature = "lse")),
    inline(never)
)]
#[cfg_attr(
    not(all(target_arch = "aarch64", not(target_feature = "lse"))),
    inline(always)
)]
fn try_lease(lease: &AtomicU64, expected: u64, next: u64) -> Result<u64, u64> {
    lease.compare_exchange(expected, next, Ordering::Acquire, Ordering::Relaxed)
}

const INLINE: usize = 30;

#[derive(Clone, Debug)]
enum Slot {
    New,
    Inline(u8, [u8; INLINE]),
    Prefix(u64, [u8; 16]),
    Heap(Box<[u8]>),
    Terminated(u64),
}

impl Slot {
    fn save(scratch: &Scratch, buffer: &mut Vec<u8>, db: &Program) -> Self {
        buffer.clear();
        if scratch.terminated {
            return Self::Terminated(scratch.offset);
        }
        if matches!(scratch.last, super::report::State::Direct) && db.floating.is_none() {
            if let Some(history) = scratch.state.as_ref().and_then(|s| s.idle_history()) {
                return Self::Prefix(scratch.offset, history);
            }
        }
        buffer.extend_from_slice(&scratch.offset.to_le_bytes());
        scratch.last.pack(buffer).expect("valid report layout");
        if !scratch.logic.is_empty() {
            scratch.logic.pack(buffer);
        }
        if db.groups.is_some() {
            buffer.extend_from_slice(scratch.floating.history_slice());
        }
        if let Some(bank) = &db.floating {
            let hist = scratch.floating.history_slice();
            buffer.extend_from_slice(&(hist.len() as u32).to_le_bytes());
            buffer.extend_from_slice(hist);
            if bank.residual == 0 {
                return Self::packed(buffer);
            }
        }
        if let Some(state) = &scratch.state {
            state.save_stream(buffer);
        } else {
            buffer.extend_from_slice(&scratch.prefix[..db.prefix_bytes()]);
        }
        Self::packed(buffer)
    }

    fn packed(buffer: &[u8]) -> Self {
        if buffer.len() <= INLINE {
            let mut inline = [0; INLINE];
            inline[..buffer.len()].copy_from_slice(buffer);
            Self::Inline(buffer.len() as u8, inline)
        } else {
            Self::Heap(buffer.into())
        }
    }

    fn restore(&self, scratch: &mut Scratch, db: &Program) {
        scratch.reset();
        let mut reader = Reader(match self {
            Self::New => return,
            Self::Prefix(offset, history) => {
                scratch.offset = *offset;
                scratch
                    .state
                    .as_mut()
                    .unwrap()
                    .load_history(*offset, *history);
                return;
            }
            Self::Terminated(offset) => {
                scratch.offset = *offset;
                scratch.terminated = true;
                return;
            }
            Self::Inline(len, bytes) => &bytes[..*len as usize],
            Self::Heap(bytes) => bytes,
        });
        scratch.offset = reader.u64().unwrap();
        scratch.last.unpack(&mut reader, scratch.offset).unwrap();
        if !scratch.logic.is_empty() {
            scratch.logic.unpack(&mut reader).unwrap();
        }
        if let Some(groups) = &db.groups {
            let n = scratch.offset.min(groups.history() as u64) as usize;
            scratch.floating.history.extend_from_slice(&reader.0[..n]);
            reader.0 = &reader.0[n..];
        }
        if let Some(bank) = &db.floating {
            let len = reader.u32().unwrap() as usize;
            scratch.floating.history.extend_from_slice(&reader.0[..len]);
            reader.0 = &reader.0[len..];
            if bank.residual == 0 {
                debug_assert!(reader.0.is_empty());
                return;
            }
        }
        let Engine::Limex(engine) = &db.engine else {
            scratch.prefix[..db.prefix_bytes()].copy_from_slice(reader.0);
            return;
        };
        engine.load_stream(
            scratch.state.as_mut().unwrap(),
            &mut reader.0,
            scratch.offset,
        );
        debug_assert!(reader.0.is_empty());
    }
}

// A handle with a short history stores its offset directly and uses the
// transition byte to index the history. Further handles use ordinary slots.
const GENERAL: u8 = u8::MAX;
type History = [u8; 8];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Active {
    History(u8),
    General(usize),
}

#[derive(Debug)]
struct Pool {
    inline_open: usize,
    histories: Vec<History>,
    free_history: u8,
    slots: Vec<Saved>,
    free: usize,
    buffer: Vec<u8>,
}

fn append<T>(items: &mut Vec<T>, value: T) -> usize {
    let index = items.len();
    // Keep small pools tight. Large pools grow geometrically.
    if index < 64 {
        items.reserve_exact(1);
    }
    items.push(value);
    index
}

// On Windows ARM64 LLVM can spill a register between LDAXRB and STXRB
// when inlining a mutex acquisition into a callback-heavy scan. A store
// in the same reservation granule can make every retry fail. Keep the
// exclusive sequence in a small function on targets without LSE.
#[cfg_attr(
    all(target_arch = "aarch64", not(target_feature = "lse")),
    inline(never)
)]
fn lock(pool: &Mutex<Pool>) -> std::sync::MutexGuard<'_, Pool> {
    pool.lock().unwrap()
}

impl Pool {
    fn open(&mut self) -> usize {
        let index = self.free;
        if index == usize::MAX {
            return append(&mut self.slots, Saved::New);
        }
        let Saved::Free(next) = replace(&mut self.slots[index], Saved::New) else {
            unreachable!()
        };
        self.free = next;
        index
    }

    fn open_history(&mut self) -> Option<u8> {
        let index = self.free_history;
        if index != GENERAL {
            let bytes = &mut self.histories[index as usize];
            self.free_history = bytes[0];
            *bytes = [0; 8];
            Some(index)
        } else if self.histories.len() < GENERAL as usize {
            Some(append(&mut self.histories, [0; 8]) as u8)
        } else {
            None
        }
    }

    fn release(&mut self, key: Active) {
        match key {
            Active::General(index) => {
                self.slots[index] = Saved::Free(self.free);
                self.free = index;
            }
            Active::History(index) => {
                self.histories[index as usize][0] = self.free_history;
                self.free_history = index;
                self.inline_open -= 1;
            }
        }
    }
}

/// A worker for one streaming database. Use independent clones for simultaneous
/// scans. Interleave writes to any number of streams on the same worker.
#[derive(Debug)]
pub struct StreamingScanner<'db> {
    db: &'db StreamingDatabase,
    lease: AtomicU64,
    worker: UnsafeCell<Box<Scratch>>,
    pool: Mutex<Pool>,
    inline: bool,
    history: bool,
}

// SAFETY: exclusive access to `worker` is enforced by `lease` (Acquire/Release)
// and `pool` for stream switches and inspection. `Scratch: Send`, `StreamingDatabase: Sync`.
unsafe impl Send for StreamingScanner<'_> {}
unsafe impl Sync for StreamingScanner<'_> {}

impl Clone for StreamingScanner<'_> {
    fn clone(&self) -> Self {
        Self::new(self.db).unwrap()
    }
}

impl<'db> StreamingScanner<'db> {
    pub fn new(db: &'db StreamingDatabase) -> Result<Self, Error> {
        let inline = inline_stream(&db.0);
        Ok(Self {
            db,
            lease: AtomicU64::new(if inline { INLINE_IDLE } else { NONE }),
            worker: UnsafeCell::new(Box::new(Scratch::new(&db.0))),
            inline,
            history: short_history(&db.0),
            pool: Mutex::new(Pool {
                inline_open: 0,
                slots: Vec::new(),
                histories: Vec::new(),
                free_history: GENERAL,
                free: usize::MAX,
                buffer: Vec::new(),
            }),
        })
    }

    #[cold]
    fn acquire_slow(&self, stream: Stream, expected: u64) -> Result<Lease<'_>, Error> {
        let mut pool = lock(&self.pool);
        let cur = self.lease.load(Ordering::Acquire);
        if cur & SCANNING != 0 || try_lease(&self.lease, cur, SCANNING | cur).is_err() {
            return Err(Error::from(-10));
        }
        // SAFETY: holding SCANNING (Acquire) and `pool` mutex gives exclusive access to `worker`.
        let scratch = unsafe { &mut **self.worker.get() };
        let mut loan = Lease {
            lease: &self.lease,
            scratch,
            restore: cur,
        };
        if self.inline {
            stream.load_inline(loan.scratch);
        } else if cur != expected {
            let db = &self.db.0;
            match decode_active(cur) {
                Some(Active::General(old)) => {
                    let saved = Slot::save(loan.scratch, &mut pool.buffer, db);
                    pool.slots[old].replace(saved);
                }
                Some(Active::History(old)) => {
                    save_history(db, loan.scratch, &mut pool.histories[old as usize]);
                }
                None => {}
            }
            match stream.key() {
                Active::General(index) => {
                    pool.slots[index].expand().restore(loan.scratch, db);
                    pool.slots[index] = Saved::New;
                }
                Active::History(index) => {
                    load_history(
                        db,
                        loan.scratch,
                        stream.cursor,
                        false,
                        &pool.histories[index as usize],
                    );
                }
            }
            self.lease.store(SCANNING | expected, Ordering::Relaxed);
        }
        loan.restore = expected;
        Ok(loan)
    }

    pub fn open_stream(&self) -> Result<StreamScanner<'_>, Error> {
        let mut pool = lock(&self.pool);
        let byte = if self.inline {
            0
        } else if self.history {
            pool.open_history().unwrap_or(GENERAL)
        } else {
            GENERAL
        };
        let cursor = if byte == GENERAL {
            pool.open() as u64
        } else {
            pool.inline_open += 1;
            0
        };
        Ok(StreamScanner {
            scanner: self,
            stream: Stream {
                cursor,
                byte,
                terminated: false,
            },
        })
    }

    /// Estimated worker bytes excluding stream slots and the shared database.
    pub fn scratch_size(&self) -> Result<usize, Error> {
        let pool = lock(&self.pool);
        let cur = self.lease.load(Ordering::Acquire);
        if cur & SCANNING != 0 || try_lease(&self.lease, cur, POOL_BUSY | cur).is_err() {
            return Err(Error::from(-10));
        }
        // SAFETY: holding POOL_BUSY (Acquire) and `pool` mutex prevents any concurrent scan.
        let size = unsafe { (*self.worker.get()).size() };
        self.lease.store(cur, Ordering::Release);
        Ok(size_of::<Self>() + size? + pool.buffer.capacity())
    }

    /// Estimated retained storage for all stream slots and active handles,
    /// including spare slots and histories that outgrew their inline storage.
    pub fn streams_size(&self) -> usize {
        let pool = lock(&self.pool);
        size_of::<StreamScanner>() * pool.inline_open
            + size_of::<History>() * pool.histories.capacity()
            + size_of::<Saved>() * pool.slots.capacity()
            + pool
                .slots
                .iter()
                .map(|slot| match slot {
                    Saved::Free(_) => 0,
                    _ => size_of::<StreamScanner>() + slot.heap_bytes(),
                })
                .sum::<usize>()
    }
}

/// The cursor holds a byte offset for small automata or a slot index
/// for general graphs. Packed handles keep arrays of small streams dense.
/// All packed fields are copied by value.
#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct Stream {
    cursor: u64,
    byte: u8,
    terminated: bool,
}

#[repr(C, packed)]
#[derive(Debug)]
pub struct StreamScanner<'ss> {
    scanner: &'ss StreamingScanner<'ss>,
    stream: Stream,
}

impl Drop for StreamScanner<'_> {
    fn drop(&mut self) {
        let scanner = self.scanner;
        let mut pool = lock(&scanner.pool);
        if scanner.inline {
            pool.inline_open -= 1;
        } else {
            let key = self.stream.key();
            let encoded = encode_active(key);
            if scanner.lease.load(Ordering::Acquire) == encoded {
                scanner.lease.store(NONE, Ordering::Release);
            }
            pool.release(key);
        }
    }
}

// Return the worker even when a user callback unwinds. No lock is held
// across callbacks. Recursive scans fail with HS_SCRATCH_IN_USE.
struct Lease<'a> {
    lease: &'a AtomicU64,
    scratch: &'a mut Scratch,
    restore: u64,
}
impl Drop for Lease<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.scratch.terminated = true;
        }
        self.lease.store(self.restore, Ordering::Release);
    }
}

impl StreamScanner<'_> {
    fn run(
        &mut self,
        data: &[u8],
        eod: bool,
        cb: impl FnMut(u32, u64, u64, u32) -> Scan,
    ) -> Result<Scan, Error> {
        let scanner = self.scanner;
        let db = &scanner.db.0;
        if self.stream.terminated {
            return Ok(Scan::Terminate);
        }
        let expected = if scanner.inline {
            INLINE_IDLE
        } else {
            encode_active(self.stream.key())
        };
        let loan = match try_lease(&scanner.lease, expected, SCANNING | expected) {
            Ok(_) => {
                // SAFETY: SCANNING transitioned 0 -> 1 with Acquire while POOL_BUSY was 0.
                let scratch = unsafe { &mut **scanner.worker.get() };
                if scanner.inline {
                    self.stream.load_inline(scratch);
                }
                Lease {
                    lease: &scanner.lease,
                    scratch,
                    restore: expected,
                }
            }
            Err(actual) if actual & SCANNING != 0 => return Err(Error::from(-10)),
            Err(_) => scanner.acquire_slow(self.stream, expected)?,
        };
        // If the callback panics the partial scan cannot be resumed.
        self.stream.terminated = true;
        let result = db.run(loan.scratch, data, eod, cb);
        if scanner.inline {
            self.stream = Stream::save_inline(loan.scratch);
        } else {
            self.stream.terminated = loan.scratch.terminated;
            if self.stream.byte != GENERAL {
                self.stream.cursor = loan.scratch.offset;
            }
        }
        let restore = loan.restore;
        std::mem::forget(loan);
        scanner.lease.store(restore, Ordering::Release);
        Ok(result)
    }

    pub fn scan(
        &mut self,
        data: &[u8],
        on_match: impl FnMut(u32, u64, u64, u32) -> Scan,
    ) -> Result<Scan, Error> {
        self.run(data, false, on_match)
    }

    /// Flush end-of-data assertions and release the stream slot.
    pub fn close(
        mut self,
        on_match: impl FnMut(u32, u64, u64, u32) -> Scan,
    ) -> Result<Scan, Error> {
        self.run(&[], true, on_match)
    }
}

impl Stream {
    fn key(self) -> Active {
        if self.byte == GENERAL {
            Active::General(self.cursor as usize)
        } else {
            Active::History(self.byte)
        }
    }

    fn load_inline(self, scratch: &mut Scratch) {
        scratch.reset();
        scratch.offset = self.cursor;
        scratch.terminated = self.terminated;
        if let Some(state) = &mut scratch.state {
            state.load_dfa(self.byte, self.cursor);
        } else {
            scratch.prefix[0] = self.byte;
        }
    }

    fn save_inline(scratch: &Scratch) -> Self {
        Self {
            cursor: scratch.offset,
            byte: scratch
                .state
                .as_ref()
                .map_or(scratch.prefix[0], |s| s.save_dfa()),
            terminated: scratch.terminated,
        }
    }
}

/// A stream with one transition byte for short literals and small DFAs.
pub type CompactStream<'db> = InlineStream<'db, 1>;

/// Stream state for one transition byte or a bounded Rose history.
/// The program determines whether 1, 6, 8 or 24 payload bytes are required.
/// Use [StreamState] for programs with variable-sized state.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug)]
pub struct InlineStream<'db, const N: usize> {
    program: &'db CompiledDatabase,
    cursor: u64,
    bytes: [u8; N],
    terminated: bool,
}

impl<'db, const N: usize> InlineStream<'db, N> {
    /// Returns None if the database needs a different state layout.
    pub fn new(program: &'db CompiledDatabase) -> Option<Self> {
        if !program.mode().contains(ScanMode::STREAM) || !inline_width(&program.0, N) {
            return None;
        }
        Some(Self {
            program,
            cursor: 0,
            bytes: [0; N],
            terminated: false,
        })
    }

    pub fn database(&self) -> &'db CompiledDatabase {
        self.program
    }
    pub fn reset(&mut self) {
        self.cursor = 0;
        self.bytes = [0; N];
        self.terminated = false;
    }
    pub fn terminated(&self) -> bool {
        self.terminated
    }

    pub fn load(&self, scanner: &mut Scanner) -> Result<(), Error> {
        if !scanner.database().same_program(self.program) {
            return Err(Error::from(-1));
        }
        scanner.transfer.clear();
        let scratch = &mut scanner.scratch;
        if N == 1 {
            Stream {
                cursor: self.cursor,
                byte: self.bytes[0],
                terminated: self.terminated,
            }
            .load_inline(scratch);
        } else {
            let bytes = self.bytes;
            load_history(
                &self.program.0,
                scratch,
                self.cursor,
                self.terminated,
                &bytes,
            );
        }
        Ok(())
    }

    pub fn save(&mut self, scanner: &Scanner) -> Result<(), Error> {
        if !scanner.database().same_program(self.program) {
            return Err(Error::from(-1));
        }
        let scratch = &scanner.scratch;
        if N == 1 {
            self.bytes[0] = Stream::save_inline(scratch).byte;
        } else {
            let mut bytes = [0; N];
            save_history(&self.program.0, scratch, &mut bytes);
            self.bytes = bytes;
        }
        self.cursor = scratch.offset;
        self.terminated = scratch.terminated;
        Ok(())
    }
}

fn load_history(db: &Program, scratch: &mut Scratch, cursor: u64, terminated: bool, bytes: &[u8]) {
    scratch.reset();
    scratch.offset = cursor;
    scratch.terminated = terminated;
    if let Some(bank) = &db.floating {
        bank.load_history(&mut scratch.floating, cursor, bytes);
    } else if let Engine::Limex(engine) = &db.engine {
        engine.load_history(scratch.state.as_mut().unwrap(), cursor, bytes);
    } else {
        unreachable!()
    }
}

fn save_history(db: &Program, scratch: &Scratch, bytes: &mut [u8]) {
    if let Some(bank) = &db.floating {
        bank.save_history(&scratch.floating, bytes);
    } else if let Engine::Limex(engine) = &db.engine {
        engine.save_history(scratch.state.as_ref().unwrap(), bytes);
    } else {
        unreachable!()
    }
}

fn short_history(db: &Program) -> bool {
    inline_width(db, 6) || inline_width(db, 8)
}

fn inline_stream(db: &Program) -> bool {
    inline_width(db, 1)
}

fn inline_width(db: &Program, width: usize) -> bool {
    let fits = if let Some(bank) = &db.floating {
        width == 8 && bank.inline()
    } else {
        match &db.engine {
            Engine::Noodle(_) => width == 1,
            Engine::Outfix(dfa, _) => width == 1 && dfa.state_bytes() == 1,
            Engine::Limex(engine) if width == 1 => engine.byte_dfa(),
            Engine::Limex(engine) => engine.inline_history() == Some(width),
            Engine::Rose(_) => false,
        }
    };
    // Only consuming transitions can report. Duplicate IDs at the same
    // offset are still coalesced within a write, never across two writes.
    fits && db.ext.is_empty()
        && !db.patterns.iter().any(|p| {
            p.flags
                .intersects(super::Flag::SINGLEMATCH | super::Flag::COMBINATION)
        })
}

pub(super) fn initial_size(db: &Program) -> usize {
    size_of::<StreamScanner>()
        + if inline_stream(db) {
            0
        } else if short_history(db) {
            size_of::<History>()
        } else {
            size_of::<Saved>()
        }
}

// Independent streams keep short histories in the handle. Full offsets,
// longer histories and arbitrary active positions always have a lossless
// fallback. A vacant pool slot holds the next free slot index.
#[derive(Clone, Debug)]
enum Saved {
    Free(usize),
    New,
    Bytes(u8, [u8; 14]),
    Prefix(u32, [u8; 11]),
    Full(Box<Slot>),
    Terminated(u64),
}
impl Saved {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::Full(slot) => {
                size_of::<Slot>()
                    + match &**slot {
                        Slot::Heap(bytes) => bytes.len(),
                        _ => 0,
                    }
            }
            _ => 0,
        }
    }
    fn replace(&mut self, slot: Slot) {
        *self = match slot {
            Slot::Inline(len, bytes) if len <= 14 => {
                Self::Bytes(len, bytes[..14].try_into().unwrap())
            }
            Slot::Prefix(offset, bytes) if offset <= u32::MAX as u64 && bytes[11..] == [0; 5] => {
                Self::Prefix(offset as u32, bytes[..11].try_into().unwrap())
            }
            Slot::Terminated(offset) => Self::Terminated(offset),
            slot => {
                if let Self::Full(storage) = self {
                    **storage = slot;
                    return;
                } else {
                    Self::Full(Box::new(slot))
                }
            }
        };
    }
    fn expand(&self) -> std::borrow::Cow<'_, Slot> {
        std::borrow::Cow::Owned(match self {
            Self::Free(_) => unreachable!("no live stream can reference a free slot"),
            Self::New => Slot::New,
            Self::Terminated(n) => Slot::Terminated(*n),
            Self::Full(slot) => return std::borrow::Cow::Borrowed(slot),
            Self::Prefix(n, bytes) => {
                let mut history = [0; 16];
                history[..11].copy_from_slice(bytes);
                Slot::Prefix(u64::from(*n), history)
            }
            Self::Bytes(len, bytes) => Slot::packed(&bytes[..*len as usize]),
        })
    }
}

/// A movable stream that can use different workers between writes. Cloning
/// forks the stream at its current offset. Use it with workers made from the
/// same compiled database. For portable checkpoints use [Scanner::compress].
#[derive(Debug, Clone)]
pub struct StreamState {
    program: CompiledDatabase,
    slot: Saved,
}

impl StreamState {
    pub fn new(program: &CompiledDatabase) -> Result<Self, Error> {
        if !program.mode().contains(ScanMode::STREAM) {
            return Err(Error::from(-7));
        }
        Ok(Self {
            program: program.clone(),
            slot: Saved::New,
        })
    }

    pub fn database(&self) -> &CompiledDatabase {
        &self.program
    }

    pub fn size(&self) -> usize {
        size_of::<Self>() + self.slot.heap_bytes()
    }

    pub fn terminated(&self) -> bool {
        matches!(self.slot, Saved::Terminated(_))
    }

    pub fn reset(&mut self) {
        self.slot = Saved::New;
    }

    /// Load the stream into a worker, replacing the worker's prior input.
    pub fn load(&self, scanner: &mut Scanner) -> Result<(), Error> {
        if !scanner.database().same_program(&self.program) {
            return Err(Error::from(-1));
        }
        // The transfer buffer is the last complete state saved by this
        // worker. All mutations invalidate it. Compare the entire state so
        // handle reuse, copies and changes of worker require no identity
        // token or lifetime assumptions.
        let slot = self.slot.expand();
        let cached = match &*slot {
            Slot::Prefix(offset, history) => {
                scanner.scratch.offset == *offset
                    && !scanner.scratch.terminated
                    && scanner
                        .scratch
                        .state
                        .as_ref()
                        .and_then(|s| s.idle_history())
                        == Some(*history)
            }
            Slot::Inline(len, bytes) => scanner.transfer == bytes[..*len as usize],
            Slot::Heap(bytes) => scanner.transfer == **bytes,
            _ => false,
        };
        if !cached {
            scanner.transfer.clear();
            slot.restore(&mut scanner.scratch, &self.program.0);
        }
        Ok(())
    }

    /// Record a worker's live state without retaining the worker's cache.
    pub fn save(&mut self, scanner: &mut Scanner) -> Result<(), Error> {
        if !scanner.database().same_program(&self.program) {
            return Err(Error::from(-1));
        }
        self.slot.replace(Slot::save(
            &scanner.scratch,
            &mut scanner.transfer,
            &self.program.0,
        ));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Flag, Pattern};
    fn database(exprs: &[&str]) -> StreamingDatabase {
        StreamingDatabase::new(
            exprs
                .iter()
                .enumerate()
                .map(|(i, x)| Pattern::new(x.as_bytes().to_vec(), Flag::empty(), Some(i as u32)))
                .collect(),
        )
        .unwrap()
    }

    #[test]
    fn saved_states_preserve_large_offsets_and_every_prefix_byte() {
        for offset in [0, 1, u32::MAX as u64, u32::MAX as u64 + 1, u64::MAX] {
            for len in 0..=16 {
                let mut bytes = [0; 16];
                bytes[..len].fill(0xf7);
                let mut slot = Saved::New;
                slot.replace(Slot::Prefix(offset, bytes));
                assert!(matches!(&*slot.expand(),Slot::Prefix(n,s) if *n==offset && *s==bytes));
                slot.replace(Slot::Terminated(offset));
                assert!(matches!(&*slot.expand(),Slot::Terminated(n) if *n==offset));
            }
        }
        let mut slot = Saved::New;
        for n in (1..=64).chain((1..=64).rev()) {
            let bytes = (0..n).collect::<Vec<u8>>();
            slot.replace(Slot::packed(&bytes));
            match &*slot.expand() {
                Slot::Inline(length, copy) => assert_eq!(&copy[..*length as usize], bytes),
                Slot::Heap(copy) => assert_eq!(&**copy, bytes),
                _ => panic!(),
            }
        }
    }

    #[test]
    fn compact_literal_history_survives_worker_switch_and_checkpoint() {
        for words in [
            (0..128).map(|i| format!("{i:016}")).collect::<Vec<_>>(),
            (0..128).map(|i| format!("ABABABAB{i:03}")).collect(),
            (0..128).map(|i| format!("word{i:03}")).collect(),
        ] {
            let db = database(&words.iter().map(String::as_str).collect::<Vec<_>>());
            let p = CompiledDatabase(db.0.clone());
            let mut input = Vec::new();
            for byte in 0..=255 {
                let w = words[byte as usize % 128].as_bytes();
                input.extend_from_slice(w);
                input.extend_from_slice(&w[..w.len() - 1]);
                input.push(byte);
            }
            let mut expected = Vec::new();
            p.scanner().scan(&input, |id, from, to, f| {
                expected.push((id, from, to, f));
                Scan::Continue
            });
            assert!(expected.len() >= 256);
            for step in [1, 3, 7, 8, 16, 17, 65] {
                let mut state = InlineStream::<8>::new(&p).unwrap();
                let mut workers = [p.scanner(), p.scanner()];
                let mut actual = Vec::new();
                for (i, part) in input.chunks(step).enumerate() {
                    let worker = &mut workers[i % 2];
                    state.load(worker).unwrap();
                    worker.scan(part, |id, from, to, f| {
                        actual.push((id, from, to, f));
                        Scan::Continue
                    });
                    state.save(worker).unwrap();
                    if i % 101 == 0 {
                        state.load(worker).unwrap();
                        let expanded = p.expand(&worker.compress().unwrap()).unwrap();
                        state.save(&expanded).unwrap();
                    }
                }
                assert_eq!(actual, expected, "{step}");
            }
        }
    }

    #[test]
    fn short_histories_survive_pool_spill_and_reuse() {
        for suffix in [false, true] {
            let words = (0..128)
                .map(|i| {
                    if suffix {
                        format!("[a-z0-9]{{2,6}}(?:token{i:03}|name{i:03})")
                    } else {
                        format!("word{i:03}")
                    }
                })
                .collect::<Vec<_>>();
            let db = database(&words.iter().map(String::as_str).collect::<Vec<_>>());
            let worker = db.create_scanner().unwrap();
            assert!(worker.history);
            for round in 0..3 {
                let mut streams: Vec<_> = (0..290).map(|_| worker.open_stream().unwrap()).collect();
                assert_eq!(streams[254].stream.byte, 254);
                assert_eq!(streams[255].stream.byte, GENERAL);
                let word = if suffix { "aatoken" } else { "word" };
                for (i, stream) in streams.iter_mut().enumerate() {
                    let text = format!("{}{word}{:03}", " ".repeat(i), (i + round) % 128);
                    stream
                        .scan(&text.as_bytes()[..text.len() - 1], |_, _, _, _| panic!())
                        .unwrap();
                }
                for i in (0..streams.len()).rev() {
                    let stream = &mut streams[i];
                    let id = (i + round) % 128;
                    let mut hits = Vec::new();
                    stream.scan(&[], |_, _, _, _| panic!()).unwrap();
                    stream
                        .scan(&[b'0' + (id % 10) as u8], |got, _, end, _| {
                            hits.push((got, end));
                            Scan::Continue
                        })
                        .unwrap();
                    assert_eq!(hits, [(id as u32, (i + word.len() + 3) as u64)]);
                }
                while let Some(stream) = streams.pop() {
                    stream.close(|_, _, _, _| panic!()).unwrap();
                }
            }
        }
    }

    #[test]
    fn short_literal_prefix_survives_every_split_and_checkpoint() {
        let db = database(&["ababa"]);
        let program = CompiledDatabase(db.0.clone());
        let worker = db.create_scanner().unwrap();
        let data = b"ababababa!ababa";
        for split in 0..=data.len() {
            let mut stream = worker.open_stream().unwrap();
            let mut scanner = program.scanner();
            let mut direct = Vec::new();
            let mut restored = Vec::new();
            for slice in [&data[..split], &[], &data[split..]] {
                stream
                    .scan(slice, |_, _, to, _| {
                        direct.push(to);
                        Scan::Continue
                    })
                    .unwrap();
                scanner.scan(slice, |_, _, to, _| {
                    restored.push(to);
                    Scan::Continue
                });
                scanner = program.expand(&scanner.compress().unwrap()).unwrap();
            }
            assert_eq!(worker.streams_size(), db.stream_size().unwrap());
            stream.close(|_, _, _, _| panic!()).unwrap();
            assert_eq!(direct, [5, 7, 9, 15]);
            assert_eq!(restored, direct);
        }
        assert_eq!(worker.streams_size(), 0);
    }

    #[test]
    fn one_byte_dfa_handles_duplicate_ids_across_writes() {
        let db = StreamingDatabase::new(
            ["hello", "world", "hello.*world"]
                .iter()
                .map(|p| Pattern::new(p.as_bytes().to_vec(), Flag::empty(), None))
                .collect(),
        )
        .unwrap();
        let worker = db.create_scanner().unwrap();
        assert!(worker.inline);
        let mut streams: Vec<_> = (0..64).map(|_| worker.open_stream().unwrap()).collect();
        for (i, s) in streams.iter_mut().enumerate() {
            s.scan(&vec![b' '; i], |_, _, _, _| panic!()).unwrap();
            s.scan(b"he", |_, _, _, _| panic!()).unwrap();
        }
        assert_eq!(worker.streams_size(), 64 * db.stream_size().unwrap());
        for (i, mut s) in streams.into_iter().enumerate().rev() {
            let mut hits = Vec::new();
            for chunk in [b"llo w".as_slice(), b"orl", b"d"] {
                s.scan(chunk, |_, _, to, _| {
                    hits.push(to);
                    Scan::Continue
                })
                .unwrap();
            }
            assert_eq!(hits, [i as u64 + 5, i as u64 + 11]);
        }
        assert_eq!(worker.streams_size(), 0);
    }

    #[test]
    fn saved_prefix_switches_workers_and_distinguishes_equal_offsets() {
        let rules: Vec<_> = (0..128)
            .map(|i| {
                Pattern::new(
                    format!(r"service-{i:03}:[a-z]{{2,6}}/[0-9]{{4,9}}\b").into_bytes(),
                    Flag::empty(),
                    Some(i),
                )
            })
            .collect();
        let program = CompiledDatabase::compile(rules, vec![], ScanMode::STREAM, false).unwrap();
        let mut worker = program.scanner();
        let mut states = Vec::new();
        for text in [b"  service-00", b"  service-01"] {
            let mut s = StreamState::new(&program).unwrap();
            s.load(&mut worker).unwrap();
            worker.scan(text, |_, _, _, _| panic!());
            s.save(&mut worker).unwrap();
            assert!(matches!(&*s.slot.expand(), Slot::Prefix(..)));
            states.push(s);
        }
        for i in [1, 0, 1, 1, 0] {
            states[i].load(&mut worker).unwrap();
            let mut hits = Vec::new();
            worker.scan(b"2:abc/1234 ", |id, _, to, _| {
                hits.push((id, to));
                Scan::Continue
            });
            assert_eq!(hits, [(2 + 10 * i as u32, 22)]);
            worker = program.scanner();
        }
    }

    #[test]
    fn interleaved_inputs_preserve_history_and_offsets() {
        let mut rules = vec!["key=a.*z", "z$", "[xy]{2,4}"];
        let literals: Vec<_> = (0..32).map(|i| format!("token-{i}")).collect();
        rules.extend(literals.iter().map(String::as_str));
        let db = database(&rules);
        let worker = db.create_scanner().unwrap();
        let mut streams: Vec<_> = (0..64).map(|_| worker.open_stream().unwrap()).collect();
        for (i, input) in streams.iter_mut().enumerate() {
            input.scan(&vec![b' '; i], |_, _, _, _| panic!()).unwrap();
            input
                .scan(b"key=axy tok", |_, _, _, _| Scan::Continue)
                .unwrap();
        }
        for (i, mut input) in streams.into_iter().enumerate().rev() {
            let mut hits = vec![];
            let mut cb = |id, _, end, _| {
                hits.push((id, end));
                Scan::Continue
            };
            input.scan(b"en-0 z", &mut cb).unwrap();
            input.close(cb).unwrap();
            assert_eq!(
                hits,
                [(3, i as u64 + 15), (0, i as u64 + 17), (1, i as u64 + 17)]
            );
        }
        assert!(worker.streams_size() <= 64 * db.stream_size().unwrap());
        let mut new = worker.open_stream().unwrap();
        new.scan(b"z", |_, _, _, _| panic!()).unwrap();
        new.close(|id, _, end, _| {
            assert_eq!((id, end), (1, 1));
            Scan::Continue
        })
        .unwrap();
    }

    #[test]
    fn reentrant_scan_fails_and_drop_is_safe_in_callback() {
        let db = database(&["a"]);
        let worker = db.create_scanner().unwrap();
        let mut a = worker.open_stream().unwrap();
        let mut b = worker.open_stream().unwrap();
        a.scan(b"a", |_, _, _, _| {
            let c = worker.open_stream().unwrap();
            assert!(matches!(
                b.scan(b"a", |_, _, _, _| panic!()),
                Err(Error::Hyperscan(_, -10))
            ));
            drop(c);
            Scan::Terminate
        })
        .unwrap();
        b.scan(b"a", |_, _, end, _| {
            assert_eq!(end, 1);
            Scan::Continue
        })
        .unwrap();
        assert!(matches!(
            a.scan(b"a", |_, _, _, _| panic!()).unwrap(),
            Scan::Terminate
        ));
        let other = worker.clone();
        let mut c = other.open_stream().unwrap();
        c.scan(b"a", |_, _, end, _| {
            assert_eq!(end, 1);
            Scan::Continue
        })
        .unwrap();
    }

    #[test]
    fn interleaved_singlematch_and_logical_operands() {
        let db = StreamingDatabase::new(vec![
            Pattern::new(b"first".to_vec(), Flag::SINGLEMATCH, Some(1)),
            Pattern::new(b"second".to_vec(), Flag::QUIET, Some(2)),
            Pattern::new(b"1&2".to_vec(), Flag::COMBINATION, Some(3)),
        ])
        .unwrap();
        let worker = db.create_scanner().unwrap();
        let mut a = worker.open_stream().unwrap();
        let mut b = worker.open_stream().unwrap();
        let mut hits = vec![];
        let mut cb = |id, _, to, _| {
            hits.push((id, to));
            Scan::Continue
        };
        a.scan(b"first", &mut cb).unwrap();
        b.scan(b"second", |_, _, _, _| panic!()).unwrap();
        a.scan(b" first second", &mut cb).unwrap();
        b.close(|_, _, _, _| panic!()).unwrap();
        a.close(cb).unwrap();
        assert_eq!(hits, [(1, 5), (3, 18)]);
    }

    #[test]
    fn callback_unwind_returns_scratch() {
        let db = database(&["42"]);
        let worker = db.create_scanner().unwrap();
        let mut a = worker.open_stream().unwrap();
        let mut b = worker.open_stream().unwrap();
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            a.scan(b"42", |_, _, _, _| panic!("intentional")).unwrap();
        }));
        assert!(panic.is_err());
        let mut hits = 0;
        b.scan(b"42", |_, _, _, _| {
            hits += 1;
            Scan::Continue
        })
        .unwrap();
        assert_eq!(hits, 1);
    }
}
