//! Isolate process-wide callback changes from other C ABI consumers.

use std::{
    ffi::{c_void, CString},
    mem::MaybeUninit,
    ptr::{self, null, null_mut},
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};
use vectorscan_capi::*;

static REQUEST: AtomicUsize = AtomicUsize::new(0);
static LIVE: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn allocate(n: usize) -> *mut c_void {
    REQUEST.store(n, Relaxed);
    // Exercise both valid alignments on machines where malloc returns
    // a 16-byte aligned pointer. The prefix belongs to the allocator.
    let p = libc::malloc(n + 8);
    if p.is_null() {
        return p;
    }
    LIVE.fetch_add(1, Relaxed);
    p.cast::<u8>().add(8).cast()
}

unsafe extern "C" fn release(p: *mut c_void) {
    if !p.is_null() {
        LIVE.fetch_sub(1, Relaxed);
        libc::free(p.cast::<u8>().sub(8).cast())
    }
}

unsafe extern "C" fn fail(_: usize) -> *mut c_void {
    null_mut()
}

unsafe extern "C" fn misaligned(n: usize) -> *mut c_void {
    let p = allocate(n + 4);
    if p.is_null() {
        p
    } else {
        p.cast::<u8>().add(4).cast()
    }
}

unsafe extern "C" fn release_misaligned(p: *mut c_void) {
    if !p.is_null() {
        release(p.cast::<u8>().sub(4).cast())
    }
}

// On 32-bit SysV, a bare u64 can be only four-byte aligned. The C
// entry points require eight bytes for every address passed to _at.
#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Word(u64);

// Keep the address modulo 16 unchanged. The copy can contain padding.
unsafe fn shallow_copy<T>(p: *mut T, n: usize) -> (Vec<MaybeUninit<Word>>, *mut T) {
    let mut copy = vec![MaybeUninit::<Word>::uninit(); n.div_ceil(8) + 1];
    let offset = usize::from(copy.as_ptr() as usize % 16 != p as usize % 16);
    let dest = copy.as_mut_ptr().add(offset).cast::<T>();
    ptr::copy_nonoverlapping(p.cast::<u8>(), dest.cast(), n);
    (copy, dest)
}

// Native scratch.c requests a temporary prototype on every bind, and
// a persistent allocation only when no existing worker fits.
static CALLS: AtomicUsize = AtomicUsize::new(0);
static FAIL_AT: AtomicUsize = AtomicUsize::new(0);
static BAD_AT: AtomicUsize = AtomicUsize::new(0);
static NULL_FREES: AtomicUsize = AtomicUsize::new(0);

fn schedule(fail: usize, bad: usize) {
    CALLS.store(0, Relaxed);
    FAIL_AT.store(fail, Relaxed);
    BAD_AT.store(bad, Relaxed);
    NULL_FREES.store(0, Relaxed);
}

unsafe extern "C" fn scratch_alloc(n: usize) -> *mut c_void {
    let call = CALLS.fetch_add(1, Relaxed) + 1;
    if call == FAIL_AT.load(Relaxed) {
        null_mut()
    } else if call == BAD_AT.load(Relaxed) {
        misaligned(n)
    } else {
        allocate(n)
    }
}

unsafe extern "C" fn scratch_free(p: *mut c_void) {
    if p.is_null() {
        NULL_FREES.fetch_add(1, Relaxed);
    } else if !(p as usize).is_multiple_of(8) {
        release_misaligned(p);
    } else {
        release(p);
    }
}

unsafe fn scratch_transitions() {
    let compile = |expr: &str| {
        let mut db = null_mut();
        let mut err = null_mut();
        let expr = CString::new(expr).unwrap();
        assert_eq!(
            hs_compile(expr.as_ptr(), 0, HS_MODE_BLOCK, null(), &mut db, &mut err),
            HS_SUCCESS
        );
        db
    };
    let small = compile("foo");
    let other = compile("bar");
    let large = compile("foo(?:ba[a-z]{4,120}|x+|q.*a)zzz");
    let base = LIVE.load(Relaxed);
    let mut s = null_mut();
    assert_eq!(
        hs_set_scratch_allocator(Some(scratch_alloc), Some(scratch_free)),
        HS_SUCCESS
    );
    for (fail, bad, err) in [
        (1, 0, HS_NOMEM),
        (2, 0, HS_NOMEM),
        (0, 1, HS_BAD_ALLOC),
        (0, 2, HS_BAD_ALLOC),
    ] {
        for resize in [false, true] {
            if resize {
                schedule(0, 0);
                assert_eq!(hs_alloc_scratch(small, &mut s), HS_SUCCESS);
            }
            schedule(fail, bad);
            assert_eq!(hs_alloc_scratch(large, &mut s), err);
            assert!(s.is_null());
            assert_eq!(CALLS.load(Relaxed), fail + bad);
            assert_eq!(NULL_FREES.load(Relaxed), usize::from(fail != 0));
            assert_eq!(LIVE.load(Relaxed), base);
        }
    }
    for (fail, bad, err) in [(1, 0, HS_NOMEM), (0, 1, HS_BAD_ALLOC)] {
        schedule(0, 0);
        assert_eq!(hs_alloc_scratch(small, &mut s), HS_SUCCESS);
        assert_eq!(CALLS.load(Relaxed), 2);
        let old = s;
        schedule(fail, bad);
        assert_eq!(hs_alloc_scratch(null(), &mut s), HS_INVALID);
        assert_eq!(s, old);
        assert_eq!(CALLS.load(Relaxed), 0);
        assert_eq!(hs_alloc_scratch(small, &mut s), err);
        assert!(s.is_null());
        assert_eq!(CALLS.load(Relaxed), 1);
        assert_eq!(LIVE.load(Relaxed), base);
    }
    schedule(0, 0);
    assert_eq!(hs_alloc_scratch(small, &mut s), HS_SUCCESS);
    let bytes = b"foobar";
    let scan = |db, worker| {
        hs_scan(
            db,
            bytes.as_ptr().cast(),
            bytes.len() as u32,
            0,
            worker,
            None,
            null_mut(),
        )
    };
    assert_eq!(scan(large, s), HS_INVALID);
    schedule(0, 0);
    assert_eq!(hs_alloc_scratch(large, &mut s), HS_SUCCESS);
    assert_eq!(CALLS.load(Relaxed), 2);
    let old = s;
    let mut retained = 0;
    assert_eq!(hs_scratch_size(s, &mut retained), HS_SUCCESS);
    assert_eq!(retained, REQUEST.load(Relaxed));
    for db in [large, small, other, large] {
        schedule(0, 0);
        assert_eq!(hs_alloc_scratch(db, &mut s), HS_SUCCESS);
        assert_eq!(CALLS.load(Relaxed), 1);
        assert_eq!(REQUEST.load(Relaxed), std::mem::size_of::<[usize; 2]>());
        assert_eq!(s, old);
        assert_eq!(LIVE.load(Relaxed), base + 1);
        assert_eq!(scan(db, s), HS_SUCCESS);
    }
    assert_eq!(hs_free_scratch(s), HS_SUCCESS);
    assert_eq!(
        hs_set_scratch_allocator(Some(allocate), Some(release)),
        HS_SUCCESS
    );
    for db in [large, small, other] {
        assert_eq!(hs_free_database(db), HS_SUCCESS);
    }
    assert_eq!(LIVE.load(Relaxed), 0);
}

unsafe fn round_trip(patterns: &[CString], mode: u32, tables: bool) {
    let names: Vec<_> = patterns.iter().map(|p| p.as_ptr()).collect();
    let ids: Vec<_> = (0..names.len() as u32).collect();
    let mut db = null_mut();
    let mut err = null_mut();
    assert_eq!(
        hs_compile_multi(
            names.as_ptr(),
            null(),
            ids.as_ptr(),
            ids.len() as u32,
            mode,
            null(),
            &mut db,
            &mut err
        ),
        HS_SUCCESS
    );
    let mut size = 0;
    assert_eq!(hs_database_size(db, &mut size), HS_SUCCESS);
    assert_eq!(size, REQUEST.load(Relaxed));

    // A resident handle contains an owning pointer. Copy the entire
    // advertised region and verify the stale association is rejected.
    let (_copy, stale) = shallow_copy(db, size);

    let (mut bytes, mut len) = (null_mut(), 0);
    assert_eq!(hs_serialize_database(db, &mut bytes, &mut len), HS_SUCCESS);
    assert_eq!(len, REQUEST.load(Relaxed));
    let expected = std::slice::from_raw_parts(bytes.cast::<u8>(), len).to_vec();
    let packed = patterns.len() > 1 && mode == HS_MODE_STREAM && !tables;
    if tables {
        assert_eq!(&expected[..8], b"VSRD\x03\0\0\0");
    } else if packed {
        assert_eq!(&expected[..8], b"VSRD\x01\0\0\0");
        assert!(size < len);
    } else if patterns.len() > 1 {
        assert_eq!(&expected[..8], b"VSRD\x02\0\0\0");
    }
    assert_eq!(hs_free_database(db), HS_SUCCESS);
    let mut required = 0;
    assert_eq!(hs_database_size(stale, &mut required), HS_INVALID);
    assert_eq!(hs_free_database(stale), HS_INVALID);
    assert_eq!(
        hs_serialized_database_size(bytes, len, &mut required),
        HS_SUCCESS
    );
    let resident = size;
    if tables {
        assert!(required < 64 + len);
        assert!(resident < required);
    } else {
        assert_eq!(resident, required);
    }

    // Leave a canary after the exact extent, including on 32-bit hosts.
    let mut mapping = vec![Word(u64::MAX); required.div_ceil(8) + 1];
    let mapped = mapping.as_mut_ptr().cast::<hs_database_t>();
    assert_eq!(hs_deserialize_database_at(bytes, len, mapped), HS_SUCCESS);
    assert_eq!(
        mapped
            .cast::<u8>()
            .add(required)
            .cast::<u64>()
            .read_unaligned(),
        u64::MAX
    );
    assert_eq!(hs_free_database(mapped), HS_INVALID);
    assert_eq!(
        hs_set_database_allocator(Some(misaligned), Some(release_misaligned)),
        HS_SUCCESS
    );
    assert_eq!(hs_deserialize_database(bytes, len, &mut db), HS_BAD_ALLOC);
    assert!(db.is_null());
    assert_eq!(
        hs_set_database_allocator(Some(allocate), Some(release)),
        HS_SUCCESS
    );
    assert_eq!(hs_deserialize_database(bytes, len, &mut db), HS_SUCCESS);
    assert_eq!(REQUEST.load(Relaxed), resident);
    release(bytes.cast());

    if patterns.len() > 1 && mode == HS_MODE_BLOCK {
        // Growing scratch releases the old allocation even when the
        // replacement cannot be allocated, as in scratch.c.
        let mut small = null_mut();
        let short = CString::new("ok").unwrap();
        assert_eq!(
            hs_compile(short.as_ptr(), 0, mode, null(), &mut small, &mut err),
            HS_SUCCESS
        );
        let mut old = null_mut();
        assert_eq!(hs_alloc_scratch(small, &mut old), HS_SUCCESS);
        assert_eq!(
            hs_set_scratch_allocator(Some(fail), Some(release)),
            HS_SUCCESS
        );
        assert_eq!(hs_alloc_scratch(db, &mut old), HS_NOMEM);
        assert!(old.is_null());
        assert_eq!(
            hs_set_scratch_allocator(Some(allocate), Some(release)),
            HS_SUCCESS
        );
        assert_eq!(hs_free_database(small), HS_SUCCESS);
    }

    for handle in [db, mapped] {
        assert_eq!(hs_database_size(handle, &mut size), HS_SUCCESS);
        assert_eq!(size, if handle == db { resident } else { required });
        let mut scratch = null_mut();
        let (mut wire, mut wire_len) = (null_mut(), 0);
        if packed || tables {
            // Corrupt the internal decoded length, including on a handle
            // whose payload overlaps the final eight padding bytes.
            let offset = 64 - (handle as usize & 15);
            let word = handle.cast::<u8>().add(offset + 4).cast::<u32>();
            let saved = word.read_unaligned();
            word.write_unaligned(u32::MAX);
            assert_eq!(hs_alloc_scratch(handle, &mut scratch), HS_INVALID);
            assert!(scratch.is_null());
            assert_eq!(
                hs_serialize_database(handle, &mut wire, &mut wire_len),
                HS_INVALID
            );
            assert!(wire.is_null() && wire_len == 0);
            word.write_unaligned(saved);
        }
        assert_eq!(
            hs_serialize_database(handle, &mut wire, &mut wire_len),
            HS_SUCCESS
        );
        assert_eq!(
            std::slice::from_raw_parts(wire.cast::<u8>(), wire_len),
            expected.as_slice()
        );
        release(wire.cast());
        assert_eq!(hs_alloc_scratch(handle, &mut scratch), HS_SUCCESS);
        assert_eq!(hs_scratch_size(scratch, &mut size), HS_SUCCESS);
        assert_eq!(size, REQUEST.load(Relaxed));
        let (_scratch_copy, stale) = shallow_copy(scratch, size);
        assert_eq!(hs_scratch_size(stale, &mut size), HS_INVALID);
        assert_eq!(
            hs_set_scratch_allocator(Some(fail), Some(release)),
            HS_SUCCESS
        );
        let mut cloned = scratch;
        assert_eq!(hs_clone_scratch(scratch, &mut cloned), HS_NOMEM);
        assert!(cloned.is_null());
        assert_eq!(
            hs_set_scratch_allocator(Some(allocate), Some(release)),
            HS_SUCCESS
        );

        let data = b" test117ok!";
        if mode == HS_MODE_BLOCK {
            assert_eq!(
                hs_scan(
                    handle,
                    data.as_ptr().cast(),
                    data.len() as u32,
                    0,
                    scratch,
                    None,
                    null_mut()
                ),
                HS_SUCCESS
            );
        } else {
            let mut stream = null_mut();
            assert_eq!(hs_open_stream(handle, 0, &mut stream), HS_SUCCESS);
            assert_eq!(hs_stream_size(handle, &mut size), HS_SUCCESS);
            assert_eq!(size, REQUEST.load(Relaxed));
            let (_stream_copy, stale) = shallow_copy(stream, size);
            let mut copy = stream;
            assert_eq!(hs_copy_stream(&mut copy, stale), HS_INVALID);
            assert!(copy.is_null());
            assert_eq!(
                hs_set_stream_allocator(Some(fail), Some(release)),
                HS_SUCCESS
            );
            copy = stream;
            assert_eq!(hs_copy_stream(&mut copy, stream), HS_NOMEM);
            assert!(copy.is_null());
            assert_eq!(
                hs_set_stream_allocator(Some(allocate), Some(release)),
                HS_SUCCESS
            );
            assert_eq!(
                hs_scan_stream(
                    stream,
                    data.as_ptr().cast(),
                    data.len() as u32,
                    0,
                    scratch,
                    if tables { Some(stop) } else { None },
                    null_mut()
                ),
                if tables {
                    HS_SCAN_TERMINATED
                } else {
                    HS_SUCCESS
                }
            );
            assert_eq!(
                hs_close_stream(stream, scratch, None, null_mut()),
                HS_SUCCESS
            );
        }
        assert_eq!(hs_free_scratch(scratch), HS_SUCCESS);
    }
    assert_eq!(hs_free_database(db), HS_SUCCESS);
    assert_eq!(LIVE.load(Relaxed), 0);
}

unsafe extern "C" fn stop(_: u32, _: u64, _: u64, _: u32, _: *mut c_void) -> i32 {
    1
}

// A mapping is relocatable and may be reinitialized in place. A scanner
// may outlive any single mapping and must never dereference its old address.
unsafe fn mapping_reuse() {
    unsafe fn wire(pattern: &str) -> Vec<u8> {
        let pattern = CString::new(pattern).unwrap();
        let (mut db, mut err) = (null_mut(), null_mut());
        assert_eq!(
            hs_compile(
                pattern.as_ptr(),
                0,
                HS_MODE_BLOCK,
                null(),
                &mut db,
                &mut err
            ),
            HS_SUCCESS
        );
        let (mut bytes, mut n) = (null_mut(), 0);
        assert_eq!(hs_serialize_database(db, &mut bytes, &mut n), HS_SUCCESS);
        let result = std::slice::from_raw_parts(bytes.cast::<u8>(), n).to_vec();
        release(bytes.cast());
        assert_eq!(hs_free_database(db), HS_SUCCESS);
        result
    }
    let (a, b) = (wire("abc"), wire("xyz"));
    let mut size = 0;
    assert_eq!(
        hs_serialized_database_size(a.as_ptr().cast(), a.len(), &mut size),
        HS_SUCCESS
    );
    let mut second = 0;
    assert_eq!(
        hs_serialized_database_size(b.as_ptr().cast(), b.len(), &mut second),
        HS_SUCCESS
    );
    assert_eq!(size, second);
    let mut mapping = vec![Word(0); size.div_ceil(8)];
    let db = mapping.as_mut_ptr().cast::<hs_database_t>();
    let load = |x: &[u8]| {
        assert_eq!(
            hs_deserialize_database_at(x.as_ptr().cast(), x.len(), db),
            HS_SUCCESS
        )
    };
    let scan = |handle, scratch| {
        hs_scan(
            handle,
            b"abc".as_ptr().cast(),
            3,
            0,
            scratch,
            Some(stop),
            null_mut(),
        )
    };
    load(&a);
    let mut scratch = null_mut();
    assert_eq!(hs_alloc_scratch(db, &mut scratch), HS_SUCCESS);
    // Alter the payload while leaving both copies of the CRC intact.
    let byte = db.cast::<u8>().add(size - 16);
    *byte ^= 1;
    assert_eq!(scan(db, scratch), HS_INVALID);
    let held = scratch;
    assert_eq!(hs_alloc_scratch(db, &mut scratch), HS_INVALID);
    assert_eq!(scratch, held);
    *byte ^= 1;
    assert_eq!(scan(db, scratch), HS_SCAN_TERMINATED);
    let mut clone = null_mut();
    assert_eq!(hs_clone_scratch(scratch, &mut clone), HS_SUCCESS);
    *byte ^= 1;
    assert_eq!(scan(db, clone), HS_INVALID);
    *byte ^= 1;
    let (_copy, relocated) = shallow_copy(db, size);
    load(&b);
    assert_eq!(scan(db, scratch), HS_SUCCESS);
    assert_eq!(scan(relocated, scratch), HS_SCAN_TERMINATED);
    assert_eq!(scan(db, scratch), HS_SUCCESS);
    assert_eq!(scan(db, clone), HS_SUCCESS);
    // A fresh generation invalidates a previously bound scanner even if
    // the same archive is reloaded at exactly the same address.
    load(&b);
    *byte ^= 1;
    assert_eq!(scan(db, scratch), HS_INVALID);
    let mut invalid = null_mut();
    assert_eq!(hs_alloc_scratch(db, &mut invalid), HS_INVALID);
    assert!(invalid.is_null());
    *byte ^= 1;
    assert_eq!(scan(db, scratch), HS_SUCCESS);
    assert_eq!(hs_free_scratch(scratch), HS_SUCCESS);
    assert_eq!(hs_free_scratch(clone), HS_SUCCESS);
    assert_eq!(LIVE.load(Relaxed), 0);
}

#[test]
fn callback_requests_cover_reported_sizes_and_only_owners_can_free() {
    let bank: Vec<_> = (0..160)
        .map(|i| CString::new(format!(r"test{i:03}[a-z]{{1,5}}(?:[!?]|q+)[;#]?")).unwrap())
        .collect();
    // SAFETY: this integration binary has one test. Every allocation is
    // released through its matching callback before the hooks are reset.
    unsafe {
        assert_eq!(hs_set_allocator(Some(allocate), Some(release)), HS_SUCCESS);
        mapping_reuse();
        scratch_transitions();
        // Length checks precede any slice or allocation. On 32-bit hosts
        // the handle must fit alongside the payload below isize::MAX.
        for n in [usize::MAX, isize::MAX as usize, isize::MAX as usize - 63] {
            let mut required = 0;
            let mut db = null_mut();
            let bytes = b"VSRD".as_ptr().cast();
            assert_eq!(
                hs_serialized_database_size(bytes, n, &mut required),
                HS_INVALID
            );
            assert_eq!(hs_deserialize_database(bytes, n, &mut db), HS_INVALID);
            assert!(db.is_null());
            let mut mapping = [Word(0); 8];
            assert_eq!(
                hs_deserialize_database_at(bytes, n, mapping.as_mut_ptr().cast()),
                HS_INVALID
            );
            assert_eq!(mapping, [Word(0); 8]);
        }
        round_trip(&[CString::new("ok").unwrap()], HS_MODE_BLOCK, false);
        round_trip(&bank, HS_MODE_BLOCK, false);
        let streams: Vec<_> = (0..320).map(|i| bank[i % 17].clone()).collect();
        round_trip(&streams, HS_MODE_STREAM, false);
        let mut grouped: Vec<_> = (0..240)
            .map(|i| CString::new(format!(r"test{i:03}[a-z]{{1,5}}(?:[!?]|q+)[;#]?")).unwrap())
            .collect();
        grouped[0] = CString::new(r"[0-9]{5,9}\b").unwrap();
        round_trip(&grouped, HS_MODE_STREAM, true);
        round_trip(&[CString::new("test").unwrap()], HS_MODE_STREAM, false);
        let numeric: Vec<_> = (0..512)
            .map(|i| CString::new(format!("{i:016}")).unwrap())
            .collect();
        round_trip(&numeric, HS_MODE_STREAM, false);
        let suffix: Vec<_> = (0..512)
            .map(|i| CString::new(format!("[a-z0-9]{{2,6}}(?:token{i:03}|name{i:03})")).unwrap())
            .collect();
        round_trip(&suffix, HS_MODE_STREAM, false);
        assert_eq!(hs_set_allocator(None, None), HS_SUCCESS);
    }
}
