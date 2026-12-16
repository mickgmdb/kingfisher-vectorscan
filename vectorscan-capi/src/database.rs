//! Layout of the public handle follows src/database.h through bytecode.
//! The payload is a versioned Rust archive. Caller-owned databases must be
//! self contained: hs_deserialize_database_at may be discarded without free.
mod storage;

use super::*;
use alloc::Kind;
use std::{borrow::Cow, mem::size_of, num::NonZeroUsize, ptr, slice};
use vectorscan::{CompiledDatabase, Error, Ext, NativeDatabaseInfo, Pattern, ScanMode};

// An _at mapping carries no pointers or Rust owners. Bind a scanner to
// one initialization, even when the caller reuses the same region. Also
// check the address, size and archive CRC for copies and remapped files.
#[derive(Clone, Copy, PartialEq)]
pub(crate) struct Mapping {
    address: NonZeroUsize,
    generation: usize,
    length: u32,
    checksum: u32,
}

static MAPPINGS: vectorscan::MappingIndex = vectorscan::MappingIndex::new();

// Owned handles already have decoded tables. For V3 retain the source
// archive and emit the tables from the program only when serializing.
// Caller-owned mappings carry the complete V3 archive.
// The native serializer reserves sizeof(hs_database) but writes only
// eight header words before the bytecode. The final 72 bytes are unused.
// That leaves room for this handle and a portable source checksum when
// a translated program is too large for the native mapping.
const NATIVE_TAIL: usize = 104 - 32;
const _: () = assert!(NATIVE_TAIL >= size_of::<hs_database_t>() + 4);

const OWNER: u32 = 1;
const TABLE_OWNER: u32 = 2;
const STREAM_TABLES: &[u8; 8] = b"VSRD\x03\0\0\0";

const MAGIC: u32 = 0xdbdbdbdb;
const VERSION: u32 = HS_VERSION_32BIT;
// The payload offset below assumes a 16-byte multiple. In the i686
// SysV ABI a u64 has only 4-byte alignment, so a trailing pointer
// otherwise leaves the header four bytes short of the next boundary.
const PADDING: usize = 24 - 2 * size_of::<usize>();
#[repr(C)]
pub struct hs_database_t {
    magic: u32,
    version: u32,
    length: u32,
    mode: u32,
    platform: u64,
    checksum: u32,
    owned: u32,
    reserved: u32,
    bytecode: u32,
    compiled: *mut CompiledDatabase,
    association: usize,
    padding: [u8; PADDING],
}

const _: () = assert!(size_of::<hs_database_t>() == 64);

fn db_size(n: usize) -> usize {
    size_of::<hs_database_t>() + n
}

unsafe fn initialize(
    out: *mut hs_database_t,
    bytes: &[u8],
    mode: ScanMode,
    program: Option<CompiledDatabase>,
    owned: u32,
) {
    let offset = size_of::<hs_database_t>() - (out as usize & 15);
    let sum = u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap());
    let compiled = program.map_or(ptr::null_mut(), |db| Box::into_raw(Box::new(db)));
    out.write(hs_database_t {
        magic: MAGIC,
        version: VERSION,
        length: bytes.len() as u32,
        mode: mode.bits(),
        platform: 0,
        checksum: sum,
        owned,
        reserved: !(bytes.len() as u32),
        bytecode: offset as u32,
        compiled,
        association: if compiled.is_null() {
            MAPPINGS.generation()
        } else {
            out as usize ^ compiled as usize ^ owned as usize
        },
        padding: [0; PADDING],
    });
    let target = out.cast::<u8>().add(offset);
    ptr::copy_nonoverlapping(bytes.as_ptr(), target, bytes.len());
    // An eight-byte-aligned handle can put the payload in the last
    // eight header bytes. Initialize the spare tail in that case.
    ptr::write_bytes(
        target.add(bytes.len()),
        0,
        size_of::<hs_database_t>() - offset,
    );
}

unsafe fn allocate(db: CompiledDatabase, bytes: &[u8]) -> Result<*mut hs_database_t, i32> {
    // The entire extent returned by hs_database_size must be readable.
    // hs_serialized_database_size separately sizes an _at mapping.
    check(
        bytes.len() <= u32::MAX as usize
            && bytes.len() <= isize::MAX as usize - size_of::<hs_database_t>(),
    )?;
    let source;
    let (bytes, owner) = if bytes.starts_with(STREAM_TABLES) {
        source = db.serialize_source();
        (source.as_slice(), TABLE_OWNER)
    } else {
        (bytes, OWNER)
    };
    let stored = storage::pack(bytes, db.mode());
    let out = Kind::Database.allocate(db_size(stored.len()))?.cast();
    initialize(out, &stored, db.mode(), Some(db), owner);
    Ok(out)
}

pub(crate) unsafe fn make_database(
    patterns: Vec<Pattern>,
    ext: Vec<Ext>,
    mode: u32,
    literal: bool,
) -> Result<*mut hs_database_t, Error> {
    let db = CompiledDatabase::compile(patterns, ext, ScanMode::from_bits_retain(mode), literal)?;
    let bytes = db.serialize();
    Ok(allocate(db, &bytes)?)
}

pub(crate) unsafe fn header<'a>(db: *const hs_database_t) -> Result<&'a hs_database_t, i32> {
    check(!db.is_null() && (db as usize).is_multiple_of(8) && (*db).magic == MAGIC)?;
    let db = &*db;
    if db.version != VERSION {
        return Err(HS_DB_VERSION_ERROR);
    }
    if db.platform != 0 {
        return Err(HS_DB_PLATFORM_ERROR);
    }
    check(db.bytecode as usize == size_of::<hs_database_t>() - (db as *const _ as usize & 15))?;
    check(
        db.length == !db.reserved
            && db.length >= 28
            && db.length as usize <= isize::MAX as usize - size_of::<hs_database_t>(),
    )?;
    if !db.attached() {
        check(db.owned == 0 && db.compiled.is_null() && db.association != 0)?;
        check(db.bytes().ends_with(&db.checksum.to_le_bytes()))?;
    }
    Ok(db)
}
impl hs_database_t {
    // Reject a bytewise copy of an owning handle before dereferencing
    // or freeing its stale pointer. Mappings never own a program.
    fn attached(&self) -> bool {
        matches!(self.owned, OWNER | TABLE_OWNER)
            && !self.compiled.is_null()
            && self.association
                == (self as *const Self as usize ^ self.compiled as usize ^ self.owned as usize)
    }

    pub(crate) fn mapping(&self) -> Option<Mapping> {
        if self.owned != 0 {
            return None;
        }
        Some(Mapping {
            address: NonZeroUsize::new(self as *const _ as usize)?,
            generation: self.association,
            length: self.length,
            checksum: self.checksum,
        })
    }
    pub(crate) fn mode(&self) -> u32 {
        self.mode & 7
    }
    fn bytes(&self) -> &[u8] {
        unsafe {
            slice::from_raw_parts(
                (self as *const Self)
                    .cast::<u8>()
                    .add(self.bytecode as usize),
                self.length as usize,
            )
        }
    }
    pub(crate) fn resident(&self) -> Option<&CompiledDatabase> {
        // Header checks establish the ownership tag and nullability. Only
        // handles returned by this library can own a compiled allocation.
        unsafe { self.compiled.as_ref() }
    }
    pub(crate) fn program(&self) -> Result<CompiledDatabase, i32> {
        if let Some(db) = self.resident() {
            Ok(db.clone())
        } else {
            let bytes = self.payload()?;
            let program = MAPPINGS
                .bind(self.bytes(), &bytes, self.association)
                .map_err(|_| HS_INVALID)?;
            check(program.mode().bits() == self.mode)?;
            Ok(program)
        }
    }
    // Opening a stream on an already bound mapping needs only the
    // verified program. Scratch allocation and serialization still walk
    // and validate the complete archive, even for an existing mapping.
    pub(crate) fn stream_program(&self) -> Result<CompiledDatabase, i32> {
        if !self.attached() {
            if let Some(program) = MAPPINGS.reopen(self.bytes(), self.association) {
                check(program.mode().bits() == self.mode)?;
                return Ok(program);
            }
        }
        self.program()
    }
    fn payload(&self) -> Result<Cow<'_, [u8]>, i32> {
        let padding_len = self.bytecode as usize - (size_of::<Self>() - self.padding.len());
        check(self.padding[..padding_len].iter().all(|&b| b == 0))?;
        check(self.bytes().ends_with(&self.checksum.to_le_bytes()))?;
        let stored = self.bytes();
        if NativeDatabaseInfo::has_magic(stored) {
            // Restore the native framing and run the same checked decoder
            // as an owning import. Binding and serialization still see
            // exactly the portable archive used by that import.
            check(self.owned == 0)?;
            let used = stored.len().checked_sub(4).ok_or(HS_INVALID)?;
            let len = used.checked_add(NATIVE_TAIL).ok_or(HS_INVALID)?;
            check_archive_length(len)?;
            let mut native = Vec::new();
            native.try_reserve_exact(len).map_err(|_| HS_NOMEM)?;
            native.extend_from_slice(&stored[..used]);
            native.resize(len, 0);
            let db = CompiledDatabase::deserialize(&native).map_err(|_| HS_INVALID)?;
            let archive = db.serialize_source();
            check(archive.ends_with(&self.checksum.to_le_bytes()))?;
            return Ok(Cow::Owned(archive));
        }
        storage::unpack(stored, ScanMode::from_bits_retain(self.mode)).ok_or(HS_INVALID)
    }
    pub(crate) fn validate(&self) -> Result<Cow<'_, [u8]>, i32> {
        let bytes = self.payload()?;
        let mode = CompiledDatabase::serialized_mode(&bytes).map_err(|_| HS_INVALID)?;
        check(mode.bits() == self.mode)?;
        Ok(bytes)
    }
}

#[no_mangle]
pub unsafe extern "C" fn hs_free_database(db: *mut hs_database_t) -> i32 {
    status(|| {
        if db.is_null() {
            return Ok(());
        }
        check((db as usize).is_multiple_of(8) && (*db).magic == MAGIC && (*db).attached())?;
        (*db).magic = 0;
        drop(Box::from_raw((*db).compiled));
        Kind::Database.free(db.cast());
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn hs_database_size(db: *const hs_database_t, out: *mut usize) -> i32 {
    status(|| {
        check(!out.is_null())?;
        let db = header(db)?;
        // This reports the extent of this particular resident or mapped handle.
        *out = db_size(db.length as usize);
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn hs_serialize_database(
    db: *const hs_database_t,
    out: *mut *mut c_char,
    size: *mut usize,
) -> i32 {
    status(|| {
        check(!out.is_null() && !size.is_null())?;
        *out = ptr::null_mut();
        *size = 0;
        let db = header(db)?;
        let mut bytes = db.validate()?;
        if db.owned == TABLE_OWNER {
            let archive = db.resident().ok_or(HS_INVALID)?.serialize();
            check(archive.starts_with(STREAM_TABLES))?;
            bytes = Cow::Owned(archive);
        }
        let p = misc_alloc(bytes.len())?;
        ptr::copy_nonoverlapping(bytes.as_ptr(), p.cast(), bytes.len());
        *out = p.cast();
        *size = bytes.len();
        Ok(())
    })
}

fn check_archive_length(n: usize) -> Result<(), i32> {
    check(
        n <= u32::MAX as usize && n <= isize::MAX as usize - size_of::<hs_database_t>() && n >= 14,
    )
}

unsafe fn archive<'a>(p: *const c_char, n: usize) -> Result<&'a [u8], i32> {
    check(!p.is_null())?;
    check_archive_length(n)?;
    Ok(slice::from_raw_parts(p.cast(), n))
}

fn archive_error(error: Error) -> i32 {
    match error {
        Error::Hyperscan(_, code) => code,
        _ => HS_INVALID,
    }
}

fn inspect(bytes: &[u8]) -> Result<(ScanMode, Option<&'static str>), i32> {
    if NativeDatabaseInfo::has_magic(bytes) {
        let info = NativeDatabaseInfo::parse(bytes).map_err(archive_error)?;
        Ok((info.mode, Some(info.features)))
    } else {
        Ok((
            CompiledDatabase::serialized_mode(bytes).map_err(archive_error)?,
            None,
        ))
    }
}

// Re-encode imported programs so mapped and owned handles share the
// portable validation and binding paths. Never cache foreign offsets.
fn restore(bytes: &[u8]) -> Result<(CompiledDatabase, Cow<'_, [u8]>), i32> {
    let db = CompiledDatabase::deserialize(bytes).map_err(archive_error)?;
    let payload = if NativeDatabaseInfo::has_magic(bytes) {
        Cow::Owned(db.serialize_source())
    } else {
        Cow::Borrowed(bytes)
    };
    Ok((db, payload))
}

#[no_mangle]
pub unsafe extern "C" fn hs_deserialize_database(
    p: *const c_char,
    n: usize,
    out: *mut *mut hs_database_t,
) -> i32 {
    status(|| {
        check(!out.is_null())?;
        *out = ptr::null_mut();
        let (db, payload) = restore(archive(p, n)?)?;
        *out = allocate(db, &payload)?;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn hs_deserialize_database_at(
    p: *const c_char,
    n: usize,
    out: *mut hs_database_t,
) -> i32 {
    status(|| {
        check(!out.is_null())?;
        if !(out as usize).is_multiple_of(8) {
            return Err(HS_BAD_ALIGN);
        }
        let bytes = archive(p, n)?;
        let (db, payload) = restore(bytes)?;
        let stored = storage::pack(&payload, db.mode());
        if NativeDatabaseInfo::has_magic(bytes)
            && stored.len() > n.saturating_sub(size_of::<hs_database_t>())
        {
            // Expanding byte classes into a portable expression can take
            // more space than the original masks. Preserve the validated
            // native bytes instead of exceeding the reported mapping size.
            let used = n.checked_sub(NATIVE_TAIL).ok_or(HS_INVALID)?;
            let mut compact = Vec::new();
            compact.try_reserve_exact(used + 4).map_err(|_| HS_NOMEM)?;
            compact.extend_from_slice(&bytes[..used]);
            compact.extend_from_slice(&payload[payload.len() - 4..]);
            initialize(out, &compact, db.mode(), None, 0);
        } else {
            initialize(out, &stored, db.mode(), None, 0);
        }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn hs_serialized_database_size(
    p: *const c_char,
    n: usize,
    out: *mut usize,
) -> i32 {
    status(|| {
        check(!out.is_null())?;
        let bytes = archive(p, n)?;
        let (mode, features) = inspect(bytes)?;
        *out = if features.is_some() {
            n
        } else {
            db_size(storage::packed_len(bytes, mode))
        };
        Ok(())
    })
}

unsafe fn info(mode: u32, features: &str, out: *mut *mut c_char) -> Result<(), i32> {
    check(!out.is_null())?;
    *out = ptr::null_mut();
    let mode = match mode & 7 {
        HS_MODE_BLOCK => "BLOCK",
        HS_MODE_STREAM => "STREAM",
        HS_MODE_VECTORED => "VECTORED",
        _ => return Err(HS_INVALID),
    };
    let text = format!("Version: 5.4.13 Features: {features} Mode: {mode}\0");
    let p = misc_alloc(text.len())?;
    ptr::copy_nonoverlapping(text.as_ptr(), p.cast(), text.len());
    *out = p.cast();
    Ok(())
}

#[no_mangle]
pub unsafe extern "C" fn hs_database_info(db: *const hs_database_t, out: *mut *mut c_char) -> i32 {
    status(|| {
        check(!out.is_null())?;
        *out = ptr::null_mut();
        info(header(db)?.mode(), "Rust", out)
    })
}

#[no_mangle]
pub unsafe extern "C" fn hs_serialized_database_info(
    p: *const c_char,
    n: usize,
    out: *mut *mut c_char,
) -> i32 {
    status(|| {
        check(!out.is_null())?;
        *out = ptr::null_mut();
        let (mode, features) = inspect(archive(p, n)?)?;
        info(mode.bits(), features.unwrap_or("Rust"), out)
    })
}
