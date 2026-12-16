//! Runtime handles, callbacks and scratch exclusion. The in-use flag must
//! be acquired before accessing the mutable scanner, including in callbacks.
use super::*;
use alloc::Kind;
use database::{header, Mapping};
use std::{
    cell::UnsafeCell,
    mem::size_of,
    ptr, slice,
    sync::atomic::{AtomicBool, Ordering},
};
use vectorscan::{CompiledDatabase, InlineStream, Scan, Scanner, StreamState};

const SCRATCH: u32 = 0x53524348;
const STREAM: u32 = 0x54524d;

#[repr(C)]
pub struct hs_scratch_t {
    magic: u32,
    busy: AtomicBool,
    owner: *const hs_scratch_t,
    capacity: usize,
    positions: usize,
    state: UnsafeCell<Worker>,
}

struct Worker {
    scanner: Scanner,
    mapped: Option<Mapping>,
    bound: bool,
}
impl Worker {
    fn new(scanner: Scanner, mapped: Option<Mapping>) -> Self {
        Self {
            scanner,
            mapped,
            bound: false,
        }
    }
}

struct Lock<'a>(&'a hs_scratch_t);
impl Drop for Lock<'_> {
    fn drop(&mut self) {
        self.0.busy.store(false, Ordering::Release);
    }
}

unsafe fn scratch_ref<'a>(s: *const hs_scratch_t) -> Result<&'a hs_scratch_t, i32> {
    check(
        !s.is_null() && (s as usize).is_multiple_of(8) && (*s).magic == SCRATCH && (*s).owner == s,
    )?;
    Ok(&*s)
}

unsafe fn acquire<'a>(s: *const hs_scratch_t, required: (usize, usize)) -> Result<Lock<'a>, i32> {
    let s = scratch_ref(s)?;
    if s.busy.swap(true, Ordering::Acquire) {
        return Err(HS_SCRATCH_IN_USE);
    }
    let lock = Lock(s);
    check(s.capacity >= required.0 && s.positions >= required.1)?;
    Ok(lock)
}

#[inline(always)]
unsafe fn create_scratch(
    worker: Worker,
    capacity: usize,
    positions: usize,
) -> Result<*mut hs_scratch_t, i32> {
    let s = Kind::Scratch
        .allocate(size_of::<hs_scratch_t>())?
        .cast::<hs_scratch_t>();
    s.write(hs_scratch_t {
        magic: SCRATCH,
        busy: AtomicBool::new(false),
        owner: s,
        capacity,
        positions,
        state: UnsafeCell::new(worker),
    });
    Ok(s)
}

unsafe fn destroy_scratch(s: *mut hs_scratch_t) {
    (*s).magic = 0;
    ptr::drop_in_place(s);
    Kind::Scratch.free(s.cast())
}

// scratch.c reserves temporary sizing storage even when the current
// allocation suffices. Preserve that callback and its failure semantics
// for custom allocators. The default allocator uses stack storage.
#[derive(Default)]
struct Limits {
    bytes: usize,
    positions: usize,
}

struct Prototype(*mut Limits);

impl Drop for Prototype {
    fn drop(&mut self) {
        // SAFETY: allocated by Kind::Scratch below and not transferred.
        unsafe { Kind::Scratch.free(self.0.cast()) }
    }
}

unsafe fn discard_scratch(lock: Option<Lock<'_>>, out: *mut *mut hs_scratch_t) {
    if let Some(guard) = lock {
        let old = guard.0.owner.cast_mut();
        std::mem::forget(guard);
        *out = ptr::null_mut();
        destroy_scratch(old);
    }
}

#[no_mangle]
pub unsafe extern "C" fn hs_alloc_scratch(
    db: *const hs_database_t,
    out: *mut *mut hs_scratch_t,
) -> i32 {
    status(|| {
        check(!out.is_null())?;
        let db = header(db)?;
        let loaded;
        let program = if let Some(resident) = db.resident() {
            db.validate()?;
            resident
        } else {
            // Binding checks the mapping, including when already in use.
            loaded = db.program()?;
            &loaded
        };
        let lock = if (*out).is_null() {
            None
        } else {
            Some(acquire(*out, (0, 0))?)
        };
        // The prototype needs only the two limits a worker must meet.
        // Engine tables live in the immutable database.
        let mut current = lock.as_ref().map_or_else(Limits::default, |guard| Limits {
            bytes: guard.0.capacity,
            positions: guard.0.positions,
        });
        let temp;
        let limits = if Kind::Scratch.custom() {
            match Kind::Scratch.allocate(size_of::<Limits>()) {
                Ok(p) => {
                    temp = Prototype(p.cast());
                    temp.0.write(current);
                    &mut *temp.0
                }
                Err(err) => {
                    discard_scratch(lock, out);
                    return Err(err);
                }
            }
        } else {
            &mut current
        };
        if let Some(guard) = &lock {
            // Every installed scanner already fits both capacity limits.
            let worker = &*guard.0.state.get();
            if worker.scanner.database().same_program(program) {
                return Ok(());
            }
        }
        let scanner = program.scanner();
        let required = scanner.size();
        let n = program.positions();
        if required <= limits.bytes && n <= limits.positions {
            return Ok(());
        }
        limits.bytes = required.max(limits.bytes);
        limits.positions = n.max(limits.positions);
        let mapped = db.mapping();
        // The old worker is retired before trying the larger allocation.
        discard_scratch(lock, out);
        *out = create_scratch(Worker::new(scanner, mapped), limits.bytes, limits.positions)?;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn hs_clone_scratch(
    src: *const hs_scratch_t,
    out: *mut *mut hs_scratch_t,
) -> i32 {
    status(|| {
        check(!out.is_null())?;
        let guard = acquire(src, (0, 0))?;
        *out = ptr::null_mut();
        let state = &*guard.0.state.get();
        let worker = Worker::new(state.scanner.database().scanner(), state.mapped);
        *out = create_scratch(worker, guard.0.capacity, guard.0.positions)?;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn hs_scratch_size(s: *const hs_scratch_t, out: *mut usize) -> i32 {
    status(|| {
        check(!out.is_null())?;
        scratch_ref(s)?;
        *out = size_of::<hs_scratch_t>();
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn hs_free_scratch(s: *mut hs_scratch_t) -> i32 {
    status(|| {
        if s.is_null() {
            return Ok(());
        }
        std::mem::forget(acquire(s, (0, 0))?);
        destroy_scratch(s);
        Ok(())
    })
}

fn callback(cb: match_event_handler, ctx: *mut c_void) -> impl FnMut(u32, u64, u64, u32) -> Scan {
    move |id, from, to, flags| {
        if cb.is_some_and(|f| unsafe { f(id, from, to, flags, ctx) != 0 }) {
            Scan::Terminate
        } else {
            Scan::Continue
        }
    }
}
fn scan_result(s: Scan) -> Result<(), i32> {
    match s {
        Scan::Continue => Ok(()),
        Scan::Terminate => Err(HS_SCAN_TERMINATED),
    }
}

unsafe fn data<'a>(p: *const c_char, n: u32) -> Result<&'a [u8], i32> {
    check(!p.is_null() && (n as usize) <= isize::MAX as usize)?;
    Ok(slice::from_raw_parts(p.cast(), n as usize))
}

unsafe fn with_scanner(
    s: *mut hs_scratch_t,
    db: *const hs_database_t,
    mode: u32,
    f: impl FnOnce(&mut Scanner) -> Result<(), i32>,
) -> Result<(), i32> {
    let db = header(db)?;
    if db.mode() != mode {
        return Err(HS_DB_MODE_ERROR);
    }
    let guard = acquire(s, (0, 0))?;
    let state = &mut *guard.0.state.get();
    let same = match db.resident() {
        Some(program) => state.scanner.database().same_program(program),
        None => {
            // Check the archive in full when this scratch first scans its
            // mapping, including after allocation or cloning. Later scans
            // rely on the database's documented immutability.
            let same = state.mapped == db.mapping();
            if same && !state.bound {
                db.validate()?;
            }
            same
        }
    };
    if !same {
        let program = db.program()?;
        let replacement = program.scanner();
        check(replacement.size() <= guard.0.capacity && program.positions() <= guard.0.positions)?;
        let mapped = db.mapping();
        *state = Worker::new(replacement, mapped);
    }
    state.bound = true;
    f(&mut state.scanner)
}

#[no_mangle]
pub unsafe extern "C" fn hs_scan(
    db: *const hs_database_t,
    p: *const c_char,
    n: u32,
    _flags: u32,
    s: *mut hs_scratch_t,
    cb: match_event_handler,
    ctx: *mut c_void,
) -> i32 {
    status(|| {
        let input = data(p, n)?;
        with_scanner(s, db, HS_MODE_BLOCK, |scanner| {
            scan_result(scanner.scan(input, callback(cb, ctx)))
        })
    })
}

#[no_mangle]
pub unsafe extern "C" fn hs_scan_vector(
    db: *const hs_database_t,
    buffers: *const *const c_char,
    lengths: *const u32,
    count: u32,
    _flags: u32,
    s: *mut hs_scratch_t,
    cb: match_event_handler,
    ctx: *mut c_void,
) -> i32 {
    status(|| {
        check(!buffers.is_null() && !lengths.is_null())?;
        with_scanner(s, db, HS_MODE_VECTORED, |scanner| {
            scanner.reset();
            for i in 0..count as usize {
                let input = data(*buffers.add(i), *lengths.add(i))?;
                if !input.is_empty() {
                    scan_result(scanner.scan(input, callback(cb, ctx)))?;
                }
            }
            scan_result(scanner.finish(callback(cb, ctx)))
        })
    })
}

// All layouts share the same aligned tag. InlineStream borrows the compiled
// program from an ordinary database, which the caller must keep alive as
// required by hs_open_stream. A mapped database has no resident Rust values
// so those streams always retain their own reference to the program.
const COMPACT: u32 = 0x535452;
const WINDOW: u32 = 0x535453;
const HISTORY: u32 = 0x485451;
const RESIDENT: u32 = 0x52544c;
const ORIGIN: u32 = 0x535456;

// Mix the handle address into the existing tag so ordinary shallow
// copies fail validation. Keep the three layout bits independent of the
// address. Owning streams also check the complete allocation address.
fn stream_magic(p: *const hs_stream_t, tag: u32) -> u32 {
    // Use every significant bit, including bit 2 on four-byte-aligned
    // ABIs. Leaving out bits 24..31 aliases allocations 16 MiB apart.
    let slot = (p as usize / std::mem::align_of::<u64>()) as u64;
    let high = ((slot >> 21) ^ (slot >> 42)) as u32;
    let folded = (slot as u32) ^ high.wrapping_mul(0x9e37_79b1);
    tag ^ ((folded & 0x001f_ffff) << 3)
}

#[repr(C)]
pub struct hs_stream_t {
    magic: [u8; 3],
}

#[repr(C)]
struct Handle<T> {
    header: hs_stream_t,
    body: T,
}

#[derive(Clone)]
struct General {
    owner: *const hs_stream_t,
    database: *const hs_database_t,
    state: StreamState,
}

// Full allocation identity for owning resident streams. StreamState
// keeps a strong reference to the program, which identifies the database.
#[repr(C)]
struct Resident {
    header: hs_stream_t,
    middle: u8,
    high: u32,
    state: StreamState,
}
type History<'a> = Handle<InlineStream<'a, 6>>;
type Short<'a> = Handle<InlineStream<'a, 1>>;
type Window<'a> = Handle<InlineStream<'a, 8>>;
type Origin<'a> = Handle<InlineStream<'a, 24>>;
type Long = Handle<General>;

impl<T> Handle<T> {
    unsafe fn create(magic: u32, body: T, out: *mut *mut hs_stream_t) -> Result<(), i32> {
        check(!out.is_null())?;
        let p = Kind::Stream.allocate(size_of::<Self>())?.cast::<Self>();
        p.write(Self {
            header: hs_stream_t {
                magic: stream_magic(p.cast(), magic).to_le_bytes()[..3]
                    .try_into()
                    .unwrap(),
            },
            body,
        });
        *out = p.cast();
        Ok(())
    }
}

fn resident_high(p: *const hs_stream_t) -> u32 {
    // Preserve bit two on ABIs with four-byte alignment.
    if usize::BITS == 32 {
        p as usize as u32
    } else {
        ((p as usize as u64) >> 32) as u32
    }
}

unsafe fn stream_tag(p: *const hs_stream_t) -> Result<u32, i32> {
    check(!p.is_null() && (p as usize).is_multiple_of(std::mem::align_of::<u64>()))?;
    let [a, b, c] = (*p).magic;
    let tag = stream_magic(p, u32::from_le_bytes([a, b, c, 0]));
    check(matches!(
        tag,
        STREAM | COMPACT | WINDOW | ORIGIN | RESIDENT | HISTORY
    ))?;
    if tag == RESIDENT {
        let handle = p.cast::<Resident>();
        check((*handle).middle == (p as usize >> 24) as u8 && (*handle).high == resident_high(p))?;
    }
    if tag == STREAM {
        check((*p.cast::<Long>()).body.owner == p)?;
    }
    Ok(tag)
}

// Read operations never acquire exclusive access to a copy source. The
// mutable projection below is used only on a validated destination.
enum View<'a> {
    History(InlineStream<'a, 6>),
    Resident(&'a StreamState),
    Short(InlineStream<'a, 1>),
    Window(InlineStream<'a, 8>),
    Origin(InlineStream<'a, 24>),
    Long(&'a General),
}
impl<'a> View<'a> {
    fn program(&self) -> &'a CompiledDatabase {
        match self {
            Self::History(s) => s.database(),
            Self::Resident(s) => s.database(),
            Self::Short(s) => s.database(),
            Self::Window(s) => s.database(),
            Self::Origin(s) => s.database(),
            Self::Long(s) => s.state.database(),
        }
    }
    fn terminated(&self) -> bool {
        match self {
            Self::History(s) => s.terminated(),
            Self::Resident(s) => s.terminated(),
            Self::Short(s) => s.terminated(),
            Self::Window(s) => s.terminated(),
            Self::Origin(s) => s.terminated(),
            Self::Long(s) => s.state.terminated(),
        }
    }
    fn load(&self, scanner: &mut Scanner) -> Result<(), i32> {
        match self {
            Self::History(s) => s.load(scanner),
            Self::Resident(s) => s.load(scanner),
            Self::Short(s) => s.load(scanner),
            Self::Window(s) => s.load(scanner),
            Self::Origin(s) => s.load(scanner),
            Self::Long(s) => s.state.load(scanner),
        }
        .map_err(|_| HS_INVALID)
    }
}

unsafe fn stream_ref<'a>(p: *const hs_stream_t) -> Result<View<'a>, i32> {
    Ok(match stream_tag(p)? {
        HISTORY => View::History((*p.cast::<History>()).body),
        RESIDENT => View::Resident(&(*p.cast::<Resident>()).state),
        COMPACT => View::Short((*p.cast::<Short>()).body),
        WINDOW => View::Window((*p.cast::<Window>()).body),
        ORIGIN => View::Origin((*p.cast::<Origin>()).body),
        _ => View::Long(&(*p.cast::<Long>()).body),
    })
}

unsafe fn save(p: *mut hs_stream_t, scanner: &mut Scanner) -> Result<(), i32> {
    match stream_tag(p)? {
        HISTORY => (*p.cast::<History>()).body.save(scanner),
        RESIDENT => (*p.cast::<Resident>()).state.save(scanner),
        COMPACT => (*p.cast::<Short>()).body.save(scanner),
        WINDOW => (*p.cast::<Window>()).body.save(scanner),
        ORIGIN => (*p.cast::<Origin>()).body.save(scanner),
        _ => (*p.cast::<Long>()).body.state.save(scanner),
    }
    .map_err(|_| HS_INVALID)
}

unsafe fn create_resident(out: *mut *mut hs_stream_t, state: StreamState) -> Result<(), i32> {
    check(!out.is_null())?;
    let p = Kind::Stream
        .allocate(size_of::<Resident>())?
        .cast::<Resident>();
    p.write(Resident {
        header: hs_stream_t {
            magic: stream_magic(p.cast(), RESIDENT).to_le_bytes()[..3]
                .try_into()
                .unwrap(),
        },
        middle: (p as usize >> 24) as u8,
        high: resident_high(p.cast()),
        state,
    });
    *out = p.cast();
    Ok(())
}

unsafe fn create_long(out: *mut *mut hs_stream_t, body: General) -> Result<(), i32> {
    Long::create(STREAM, body, out)?;
    (*(*out).cast::<Long>()).body.owner = *out;
    Ok(())
}

unsafe fn create_inline<const N: usize>(
    out: *mut *mut hs_stream_t,
    tag: u32,
    mut state: InlineStream<'_, N>,
    checkpoint: Option<(*const c_char, usize)>,
) -> Result<(), i32> {
    if let Some((data, len)) = checkpoint {
        let scanner = expand(state.database(), data, len)?;
        state.save(&scanner).map_err(|_| HS_INVALID)?;
    }
    Handle::create(tag, state, out)
}

unsafe fn create_stream(
    out: *mut *mut hs_stream_t,
    database: *const hs_database_t,
    checkpoint: Option<(*const c_char, usize)>,
) -> Result<(), i32> {
    check(!out.is_null())?;
    *out = ptr::null_mut();
    let db = header(database)?;
    if db.mode() != HS_MODE_STREAM {
        return Err(HS_DB_MODE_ERROR);
    }
    if let Some(program) = db.resident() {
        if let Some(state) = InlineStream::<1>::new(program) {
            return create_inline(out, COMPACT, state, checkpoint);
        }
        if let Some(state) = InlineStream::<6>::new(program) {
            return create_inline(out, HISTORY, state, checkpoint);
        }
        if let Some(state) = InlineStream::<8>::new(program) {
            return create_inline(out, WINDOW, state, checkpoint);
        }
        if let Some(state) = InlineStream::<24>::new(program) {
            return create_inline(out, ORIGIN, state, checkpoint);
        }
    }
    let program = db.stream_program()?;
    let mut state = StreamState::new(&program).map_err(|_| HS_DB_MODE_ERROR)?;
    if let Some((data, len)) = checkpoint {
        state
            .save(&mut expand(&program, data, len)?)
            .map_err(|_| HS_INVALID)?;
    }
    if db.resident().is_some() {
        return create_resident(out, state);
    }
    create_long(
        out,
        General {
            owner: ptr::null(),
            database,
            state,
        },
    )
}

#[no_mangle]
pub unsafe extern "C" fn hs_open_stream(
    db: *const hs_database_t,
    _flags: u32,
    out: *mut *mut hs_stream_t,
) -> i32 {
    status(|| create_stream(out, db, None))
}
#[no_mangle]
pub unsafe extern "C" fn hs_stream_size(db: *const hs_database_t, out: *mut usize) -> i32 {
    status(|| {
        check(!out.is_null())?;
        let db = header(db)?;
        if db.mode() != HS_MODE_STREAM {
            return Err(HS_DB_MODE_ERROR);
        }
        *out = match db.resident() {
            Some(program) if InlineStream::<1>::new(program).is_some() => size_of::<Short>(),
            Some(program) if InlineStream::<6>::new(program).is_some() => size_of::<History>(),
            Some(program) if InlineStream::<8>::new(program).is_some() => size_of::<Window>(),
            Some(program) if InlineStream::<24>::new(program).is_some() => size_of::<Origin>(),
            Some(_) => size_of::<Resident>(),
            None => size_of::<Long>(),
        };
        Ok(())
    })
}
// The active NFA, temporary tables and transition cache are scratch-owned.
// Stream handles hold only live positions, pending assertions and history.
// A stream may change workers between any two calls.
unsafe fn stream_worker(
    stream: *mut hs_stream_t,
    scratch: *mut hs_scratch_t,
    action: impl FnOnce(View<'_>, &mut Scanner) -> Result<(), i32>,
) -> Result<(), i32> {
    let state = stream_ref(stream)?;
    let lock = acquire(scratch, (0, 0))?;
    let worker = &mut *lock.0.state.get();
    let program = state.program();
    if !worker.scanner.database().same_program(program) {
        let scanner = program.scanner();
        check(scanner.size() <= lock.0.capacity && program.positions() <= lock.0.positions)?;
        *worker = Worker::new(scanner, None);
    }
    action(state, &mut worker.scanner)
}

#[no_mangle]
pub unsafe extern "C" fn hs_scan_stream(
    p: *mut hs_stream_t,
    input: *const c_char,
    n: u32,
    _flags: u32,
    s: *mut hs_scratch_t,
    cb: match_event_handler,
    ctx: *mut c_void,
) -> i32 {
    status(|| {
        let input = data(input, n)?;
        stream_worker(p, s, |state, scanner| {
            if state.terminated() {
                return Err(HS_SCAN_TERMINATED);
            }
            if input.is_empty() {
                return Ok(());
            }
            state.load(scanner)?;
            let result = scanner.scan(input, callback(cb, ctx));
            save(p, scanner)?;
            scan_result(result)
        })
    })
}

unsafe fn end(
    p: *mut hs_stream_t,
    s: *mut hs_scratch_t,
    cb: match_event_handler,
    ctx: *mut c_void,
) -> Result<(), i32> {
    stream_tag(p)?;
    if cb.is_some() {
        stream_worker(p, s, |state, scanner| {
            state.load(scanner)?;
            scanner.finish(callback(cb, ctx));
            Ok(())
        })?;
    }
    Ok(())
}
#[no_mangle]
pub unsafe extern "C" fn hs_close_stream(
    p: *mut hs_stream_t,
    s: *mut hs_scratch_t,
    cb: match_event_handler,
    ctx: *mut c_void,
) -> i32 {
    status(|| {
        end(p, s, cb, ctx)?;
        let tag = stream_tag(p)?;
        (*p).magic = [0; 3];
        if tag == RESIDENT {
            ptr::drop_in_place(p.cast::<Resident>());
        }
        if tag == STREAM {
            ptr::drop_in_place(p.cast::<Long>());
        }
        Kind::Stream.free(p.cast());
        Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn hs_reset_stream(
    p: *mut hs_stream_t,
    _flags: u32,
    s: *mut hs_scratch_t,
    cb: match_event_handler,
    ctx: *mut c_void,
) -> i32 {
    status(|| {
        end(p, s, cb, ctx)?;
        match stream_tag(p)? {
            HISTORY => (*p.cast::<History>()).body.reset(),
            RESIDENT => (*p.cast::<Resident>()).state.reset(),
            COMPACT => (*p.cast::<Short>()).body.reset(),
            WINDOW => (*p.cast::<Window>()).body.reset(),
            ORIGIN => (*p.cast::<Origin>()).body.reset(),
            _ => (*p.cast::<Long>()).body.state.reset(),
        }
        Ok(())
    })
}
#[no_mangle]
pub unsafe extern "C" fn hs_copy_stream(
    out: *mut *mut hs_stream_t,
    from: *const hs_stream_t,
) -> i32 {
    status(|| {
        check(!out.is_null())?;
        *out = ptr::null_mut();
        match stream_ref(from)? {
            View::History(s) => History::create(HISTORY, s, out),
            View::Resident(s) => create_resident(out, s.clone()),
            View::Short(s) => Short::create(COMPACT, s, out),
            View::Window(s) => Window::create(WINDOW, s, out),
            View::Origin(s) => Origin::create(ORIGIN, s, out),
            View::Long(s) => create_long(out, s.clone()),
        }
    })
}
#[no_mangle]
pub unsafe extern "C" fn hs_reset_and_copy_stream(
    p: *mut hs_stream_t,
    from: *const hs_stream_t,
    s: *mut hs_scratch_t,
    cb: match_event_handler,
    ctx: *mut c_void,
) -> i32 {
    status(|| {
        check(!ptr::eq(p, from))?;
        match (stream_ref(from)?, stream_ref(p)?) {
            (View::Resident(src), View::Resident(dst))
                if src.database().same_program(dst.database()) =>
            {
                let next = src.clone();
                end(p, s, cb, ctx)?;
                (*p.cast::<Resident>()).state = next;
            }
            (View::History(src), View::History(dst)) if ptr::eq(src.database(), dst.database()) => {
                end(p, s, cb, ctx)?;
                (*p.cast::<History>()).body = src;
            }
            (View::Short(src), View::Short(dst)) if ptr::eq(src.database(), dst.database()) => {
                end(p, s, cb, ctx)?;
                (*p.cast::<Short>()).body = src;
            }
            (View::Window(src), View::Window(dst)) if ptr::eq(src.database(), dst.database()) => {
                end(p, s, cb, ctx)?;
                (*p.cast::<Window>()).body = src;
            }
            (View::Origin(src), View::Origin(dst)) if ptr::eq(src.database(), dst.database()) => {
                end(p, s, cb, ctx)?;
                (*p.cast::<Origin>()).body = src;
            }
            (View::Long(src), View::Long(dst)) if ptr::eq(src.database, dst.database) => {
                let next = src.state.clone();
                end(p, s, cb, ctx)?;
                (*p.cast::<Long>()).body.state = next;
            }
            _ => return Err(HS_INVALID),
        }
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn hs_compress_stream(
    p: *const hs_stream_t,
    buf: *mut c_char,
    len: usize,
    used: *mut usize,
) -> i32 {
    status(|| {
        check(!used.is_null() && (len == 0 || !buf.is_null()))?;
        let state = stream_ref(p)?;
        let mut scanner = state.program().scanner();
        state.load(&mut scanner)?;
        let archive = scanner.compress().map_err(|_| HS_INVALID)?;
        *used = archive.len();
        if archive.len() > len {
            return Err(HS_INSUFFICIENT_SPACE);
        }
        ptr::copy_nonoverlapping(archive.as_ptr(), buf.cast(), archive.len());
        Ok(())
    })
}
unsafe fn expand(db: &CompiledDatabase, buf: *const c_char, len: usize) -> Result<Scanner, i32> {
    check(!buf.is_null() && len <= isize::MAX as usize)?;
    db.expand(slice::from_raw_parts(buf.cast(), len))
        .map_err(|_| HS_INVALID)
}
#[no_mangle]
pub unsafe extern "C" fn hs_expand_stream(
    db: *const hs_database_t,
    out: *mut *mut hs_stream_t,
    buf: *const c_char,
    len: usize,
) -> i32 {
    status(|| create_stream(out, db, Some((buf, len))))
}
#[no_mangle]
pub unsafe extern "C" fn hs_reset_and_expand_stream(
    p: *mut hs_stream_t,
    buf: *const c_char,
    len: usize,
    s: *mut hs_scratch_t,
    cb: match_event_handler,
    ctx: *mut c_void,
) -> i32 {
    status(|| {
        let mut next = expand(stream_ref(p)?.program(), buf, len)?;
        end(p, s, cb, ctx)?;
        save(p, &mut next)
    })
}

#[test]
fn stream_tags_fold_every_significant_address_bit() {
    // Only the address is inspected. These synthetic pointers are never
    // dereferenced. In particular, exercise equal offsets 16 MiB apart.
    let address = 0x1020usize;
    let tag = stream_magic(address as *const hs_stream_t, COMPACT);
    let first = std::mem::align_of::<u64>().trailing_zeros();
    for bit in first..usize::BITS {
        let copy = (address ^ (1usize << bit)) as *const hs_stream_t;
        let checked = stream_magic(copy, tag);
        assert_ne!(checked, COMPACT, "address bit {bit} ignored");
        assert_eq!(checked & 7, COMPACT & 7);
    }
}
