//! Chimera's block-only API. The callback ABI and allocator hooks follow
//! chimera/ch_{compile,runtime,common}.h and use the same error conventions
//! as the Vectorscan compiler.
use super::*;
use crate::alloc::Kind;
use std::{
    ffi::{c_ulong, CStr},
    mem::size_of,
    ptr, slice,
    sync::atomic::{AtomicBool, Ordering},
};
use vectorscan::{
    chimera::{Capture, Control, Database},
    Error, Flag, Pattern, Scan,
};
const MAGIC: u32 = 0xdededede;
const SCRATCH: u32 = 0x43485343;
pub const CH_MODE_GROUPS: u32 = 1 << 20;
pub const CH_FAIL_INTERNAL: i32 = -32;
pub type ch_match_event_handler =
    Option<unsafe extern "C" fn(u32, u64, u64, u32, u32, *const Capture, *mut c_void) -> i32>;
pub type ch_error_event_handler =
    Option<unsafe extern "C" fn(i32, u32, *mut c_void, *mut c_void) -> i32>;
pub type ch_compile_error_t = hs_compile_error_t;

#[repr(C)]
pub struct ch_database_t {
    magic: u32,
    version: u32,
    db: Database,
}
#[repr(C)]
pub struct ch_scratch_t {
    magic: u32,
    busy: AtomicBool,
    capacity: usize,
}
#[no_mangle]
pub extern "C" fn ch_version() -> *const c_char {
    hs_version()
}
macro_rules! allocator {
    ($name:ident,$hs:ident) => {
        #[no_mangle]
        pub unsafe extern "C" fn $name(alloc: hs_alloc_t, free: hs_free_t) -> i32 {
            $hs(alloc, free)
        }
    };
}
allocator!(ch_set_allocator, hs_set_allocator);
allocator!(ch_set_scratch_allocator, hs_set_scratch_allocator);
allocator!(ch_set_database_allocator, hs_set_database_allocator);
allocator!(ch_set_misc_allocator, hs_set_misc_allocator);

#[no_mangle]
pub unsafe extern "C" fn ch_compile(
    expr: *const c_char,
    flags: u32,
    mode: u32,
    platform: *const hs_platform_info_t,
    out: *mut *mut ch_database_t,
    error: *mut *mut ch_compile_error_t,
) -> i32 {
    ch_compile_multi(&expr, &flags, ptr::null(), 1, mode, platform, out, error)
}
#[no_mangle]
pub unsafe extern "C" fn ch_compile_multi(
    expr: *const *const c_char,
    flags: *const u32,
    ids: *const u32,
    count: u32,
    mode: u32,
    platform: *const hs_platform_info_t,
    out: *mut *mut ch_database_t,
    error: *mut *mut ch_compile_error_t,
) -> i32 {
    ch_compile_ext_multi(expr, flags, ids, count, mode, 0, 0, platform, out, error)
}
#[no_mangle]
pub unsafe extern "C" fn ch_compile_ext_multi(
    expr: *const *const c_char,
    flags: *const u32,
    ids: *const u32,
    count: u32,
    mode: u32,
    match_limit: c_ulong,
    recursion_limit: c_ulong,
    platform: *const hs_platform_info_t,
    out: *mut *mut ch_database_t,
    error: *mut *mut ch_compile_error_t,
) -> i32 {
    compile::output(out, error, "Invalid database pointer.", || {
        if mode != 0 && mode != CH_MODE_GROUPS {
            return Err(Error::HyperscanCompile(
                "Invalid mode flag supplied.".into(),
                -1,
            ));
        }
        compile::check_platform(platform)?;
        if expr.is_null() || count == 0 || count as usize > vectorscan::info::MAX_PATTERNS {
            return Err(Error::HyperscanCompile("Invalid expressions.".into(), -1));
        }
        let mut patterns = Vec::with_capacity(count as usize);
        for i in 0..count as usize {
            let p = *expr.add(i);
            if p.is_null() {
                return Err(Error::HyperscanCompile("Null expression.".into(), i as i32));
            }
            let flag = if flags.is_null() { 0 } else { *flags.add(i) };
            let id = if ids.is_null() { 0 } else { *ids.add(i) };
            patterns.push(Pattern::new(
                CStr::from_ptr(p).to_bytes().to_vec(),
                Flag::from_bits_retain(flag),
                Some(id),
            ));
        }
        let db = Database::compile_with_limits(
            patterns,
            mode == CH_MODE_GROUPS,
            match_limit as usize,
            recursion_limit as usize,
        )?;
        let p = Kind::Database
            .allocate(size_of::<ch_database_t>())?
            .cast::<ch_database_t>();
        p.write(ch_database_t {
            magic: MAGIC,
            version: HS_VERSION_32BIT,
            db,
        });
        Ok(p)
    })
}
#[no_mangle]
pub unsafe extern "C" fn ch_free_compile_error(error: *mut ch_compile_error_t) -> i32 {
    hs_free_compile_error(error)
}

unsafe fn database<'a>(p: *const ch_database_t) -> Result<&'a Database, i32> {
    check(!p.is_null() && (p as usize).is_multiple_of(8) && (*p).magic == MAGIC)?;
    if (*p).version != HS_VERSION_32BIT {
        return Err(HS_DB_VERSION_ERROR);
    }
    Ok(&(*p).db)
}
#[no_mangle]
pub unsafe extern "C" fn ch_free_database(db: *mut ch_database_t) -> i32 {
    status(|| {
        if !db.is_null() {
            check((db as usize).is_multiple_of(8) && (*db).magic == MAGIC)?;
            (*db).magic = 0;
            ptr::drop_in_place(db);
            Kind::Database.free(db.cast());
        }
        Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn ch_database_info(db: *const ch_database_t, out: *mut *mut c_char) -> i32 {
    status(|| {
        database(db)?;
        check(!out.is_null())?;
        *out = ptr::null_mut();
        let text = b"Chimera 5.4.13 Rust\0";
        let p = misc_alloc(text.len())?;
        ptr::copy_nonoverlapping(text.as_ptr(), p.cast(), text.len());
        *out = p.cast();
        Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn ch_database_size(db: *const ch_database_t, out: *mut usize) -> i32 {
    status(|| {
        database(db)?;
        check(!out.is_null())?;
        *out = size_of::<ch_database_t>();
        Ok(())
    })
}
unsafe fn scratch<'a>(s: *const ch_scratch_t) -> Result<&'a ch_scratch_t, i32> {
    check(!s.is_null() && (s as usize).is_multiple_of(8) && (*s).magic == SCRATCH)?;
    Ok(&*s)
}
unsafe fn blank(capacity: usize) -> Result<*mut ch_scratch_t, i32> {
    let p = Kind::Scratch
        .allocate(size_of::<ch_scratch_t>())?
        .cast::<ch_scratch_t>();
    p.write(ch_scratch_t {
        magic: SCRATCH,
        busy: AtomicBool::new(false),
        capacity,
    });
    Ok(p)
}
#[no_mangle]
pub unsafe extern "C" fn ch_alloc_scratch(
    db: *const ch_database_t,
    out: *mut *mut ch_scratch_t,
) -> i32 {
    status(|| {
        check(!out.is_null())?;
        let n = database(db)?.len();
        if !(*out).is_null() {
            let old = scratch(*out)?;
            if old.busy.load(Ordering::Acquire) {
                return Err(HS_SCRATCH_IN_USE);
            }
            if old.capacity >= n {
                return Ok(());
            }
        }
        let replacement = blank(n)?;
        Kind::Scratch.free((*out).cast());
        *out = replacement;
        Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn ch_clone_scratch(
    src: *const ch_scratch_t,
    out: *mut *mut ch_scratch_t,
) -> i32 {
    status(|| {
        check(!out.is_null())?;
        let s = scratch(src)?;
        if s.busy.load(Ordering::Acquire) {
            return Err(HS_SCRATCH_IN_USE);
        }
        *out = blank(s.capacity)?;
        Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn ch_scratch_size(src: *const ch_scratch_t, out: *mut usize) -> i32 {
    status(|| {
        check(!out.is_null())?;
        scratch(src)?;
        *out = size_of::<ch_scratch_t>();
        Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn ch_free_scratch(s: *mut ch_scratch_t) -> i32 {
    status(|| {
        if !s.is_null() {
            if scratch(s)?.busy.swap(true, Ordering::Acquire) {
                return Err(HS_SCRATCH_IN_USE);
            }
            (*s).magic = 0;
            Kind::Scratch.free(s.cast());
        }
        Ok(())
    })
}
struct Guard<'a>(&'a AtomicBool);
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
fn control(code: i32) -> Control {
    match code {
        0 => Control::Continue,
        2 => Control::SkipPattern,
        _ => Control::Terminate,
    }
}
#[no_mangle]
pub unsafe extern "C" fn ch_scan(
    db: *const ch_database_t,
    data: *const c_char,
    n: u32,
    _flags: u32,
    s: *mut ch_scratch_t,
    on_match: ch_match_event_handler,
    on_error: ch_error_event_handler,
    ctx: *mut c_void,
) -> i32 {
    status(|| {
        let db = database(db)?;
        check(!data.is_null() && n <= i32::MAX as u32)?;
        let s = scratch(s)?;
        check(s.capacity >= db.len())?;
        if s.busy.swap(true, Ordering::Acquire) {
            return Err(HS_SCRATCH_IN_USE);
        }
        let _guard = Guard(&s.busy);
        let input = slice::from_raw_parts(data.cast(), n as usize);
        let result = db
            .scan_checked(
                input,
                |id, from, to, groups| {
                    let captures = if groups.is_empty() {
                        ptr::null()
                    } else {
                        groups.as_ptr()
                    };
                    on_match.map_or(Control::Continue, |f| {
                        control(f(id, from, to, 0, groups.len() as u32, captures, ctx))
                    })
                },
                |id, error| {
                    on_error.map_or(Control::SkipPattern, |f| {
                        control(f(error as i32, id, ptr::null_mut(), ctx))
                    })
                },
            )
            .map_err(|_| CH_FAIL_INTERNAL)?;
        if matches!(result, Scan::Terminate) {
            Err(HS_SCAN_TERMINATED)
        } else {
            Ok(())
        }
    })
}
