//! C mappings may disappear without a call into the library. Share the
//! decoded program while at least one scanner or stream owns it, without
//! holding any reference to the caller's storage or an extra strong Arc.
//! The index is consulted only on binding, never by the scanning loop.

use super::{CompiledDatabase, Error, Program};
use std::{
    num::NonZeroU8,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, MutexGuard, Weak,
    },
};

#[derive(Clone, Copy, PartialEq)]
struct Key {
    domain: usize,
    address: usize,
    generation: usize,
    length: usize,
    checksum: [u8; 4],
}

struct Entry {
    key: Key,
    program: Weak<Program>,
}

const CAPACITY: usize = 32;
const EMPTY: Option<Entry> = None;
struct Slots {
    fixed: [Option<Entry>; CAPACITY],
    overflow: Vec<Entry>,
}
#[cfg_attr(
    all(target_arch = "aarch64", not(target_feature = "lse")),
    inline(never)
)]
fn slots() -> MutexGuard<'static, Slots> {
    static INDEX: Mutex<Slots> = Mutex::new(Slots {
        fixed: [EMPTY; CAPACITY],
        overflow: Vec::new(),
    });
    INDEX.lock().unwrap_or_else(|err| err.into_inner())
}

#[derive(Debug)]
pub(super) struct Token(NonZeroU8);

impl Drop for Token {
    fn drop(&mut self) {
        let mut entries = slots();
        let index = usize::from(self.0.get()) - 1;
        if let Some(slot) = entries.fixed.get_mut(index) {
            *slot = None;
        } else {
            // Overflow entries move when earlier bindings are released.
            // The last strong reference is already gone when this runs.
            entries.overflow.retain(|e| e.program.strong_count() != 0);
            let live = entries.overflow.len();
            let capacity = entries.overflow.capacity();
            if live == 0 {
                entries.overflow = Vec::new();
            } else if capacity > 2 * CAPACITY && live <= capacity / 4 {
                // A spike in concurrent mappings should not set the
                // memory budget for an unrelated long-lived mapping.
                entries.overflow.shrink_to(2 * live);
            }
        }
    }
}

fn find(slots: &Slots, key: Key) -> Option<CompiledDatabase> {
    slots
        .fixed
        .iter()
        .flatten()
        .chain(&slots.overflow)
        .filter(|e| e.key == key)
        .find_map(|e| e.program.upgrade())
        .map(CompiledDatabase)
}

fn identical(db: &CompiledDatabase, bytes: &[u8]) -> bool {
    // A reused address and CRC are only hints. Compare the complete
    // reconstructed archive outside the lock, including every checksum.
    if bytes.starts_with(b"VSRD\x01\0\0\0") {
        db.serialize_source() == bytes
    } else {
        db.serialize() == bytes
    }
}

/// Each user owns a private sequence of mapping generations. Index
/// entries contain only numeric identities and weak program references.
#[doc(hidden)]
pub struct MappingIndex(AtomicUsize);
impl MappingIndex {
    pub const fn new() -> Self {
        Self(AtomicUsize::new(1))
    }
    pub fn generation(&self) -> usize {
        loop {
            let n = self.0.fetch_add(1, Ordering::Relaxed);
            if n != 0 {
                return n;
            }
        }
    }
    fn key(&'static self, storage: &[u8], generation: usize) -> Option<Key> {
        // Small source archives and compressed tables can expand into
        // large programs. Every live mapping can share a decoded copy.
        let checksum = storage.len().checked_sub(4)?;
        Some(Key {
            domain: self as *const Self as usize,
            address: storage.as_ptr() as usize,
            generation,
            length: storage.len(),
            checksum: storage[checksum..].try_into().unwrap(),
        })
    }
    /// Reopen a stream on a live, immutable mapping. As for a scratch
    /// binding, every initialization must use a fresh generation.
    pub fn reopen(&'static self, storage: &[u8], generation: usize) -> Option<CompiledDatabase> {
        let key = self.key(storage, generation)?;
        find(&slots(), key)
    }
    /// Validate the complete decoded archive even when a live program
    /// already shares this storage address. Only stream reopening can
    /// rely directly on an existing binding.
    pub fn bind(
        &'static self,
        storage: &[u8],
        bytes: &[u8],
        generation: usize,
    ) -> Result<CompiledDatabase, Error> {
        match self.key(storage, generation) {
            None => CompiledDatabase::deserialize(bytes),
            Some(key) => CompiledDatabase::bind(bytes, key),
        }
    }
}
impl Default for MappingIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl CompiledDatabase {
    fn bind(bytes: &[u8], key: Key) -> Result<Self, Error> {
        let hit = find(&slots(), key);
        if let Some(db) = hit {
            return if identical(&db, bytes) {
                Ok(db)
            } else {
                Self::deserialize(bytes)
            };
        }
        let mut db = Self::deserialize(bytes)?;
        let mut index = slots();
        // A second thread could have finished validation first.
        if let Some(other) = find(&index, key) {
            drop(index);
            return Ok(if identical(&other, bytes) { other } else { db });
        }
        if let Some(program) = Arc::get_mut(&mut db.0) {
            // Keep the common case allocation-free. CAPACITY denotes any
            // overflow entry, so a token still fits in a single byte.
            let i = index
                .fixed
                .iter()
                .position(Option::is_none)
                .unwrap_or(CAPACITY);
            program.binding = Some(Token(NonZeroU8::new((i + 1) as u8).unwrap()));
            let entry = Entry {
                key,
                program: Arc::downgrade(&db.0),
            };
            if let Some(slot) = index.fixed.get_mut(i) {
                *slot = Some(entry);
            } else {
                index.overflow.push(entry);
            }
        }
        drop(index);
        Ok(db)
    }
}
