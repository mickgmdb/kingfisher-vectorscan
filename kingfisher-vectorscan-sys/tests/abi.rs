//! Test the raw consumer's link, ownership and callback path on both backends.
use kingfisher_vectorscan_sys::*;
use std::{ffi::c_void, ptr};

unsafe extern "C" fn found(id: u32, _: u64, end: u64, _: u32, ctx: *mut c_void) -> i32 {
    *ctx.cast::<(u32, u64)>() = (id, end);
    0
}

#[cfg(not(feature = "native"))]
#[test]
fn version_matches_headers() {
    assert_eq!(HS_PATCH, 13);
    assert_eq!(HS_VERSION_32BIT, (5 << 24) | (4 << 16) | (13 << 8));
    let version = unsafe { std::ffi::CStr::from_ptr(hs_version()) };
    assert!(version.to_bytes().starts_with(b"5.4.13 Rust"));
}

#[test]
fn platform_info_and_compile_hints() {
    let mut platform = hs_platform_info_t {
        tune: u32::MAX,
        cpu_features: u64::MAX,
        reserved1: u64::MAX,
        reserved2: u64::MAX,
    };
    unsafe {
        assert_eq!(hs_valid_platform(), 0);
        assert_eq!(hs_populate_platform(ptr::null_mut()), HS_INVALID);
        assert_eq!(hs_populate_platform(&mut platform), 0);
        assert_eq!((platform.reserved1, platform.reserved2), (0, 0));
        assert!(platform.tune <= HS_TUNE_FAMILY_ICX);
        let known = HS_CPU_FEATURES_AVX2 | HS_CPU_FEATURES_AVX512 | HS_CPU_FEATURES_AVX512VBMI;
        assert_eq!(platform.cpu_features & !u64::from(known), 0);
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
        assert_eq!(
            (platform.tune, platform.cpu_features),
            (HS_TUNE_FAMILY_GENERIC, 0)
        );
        if platform.cpu_features & u64::from(HS_CPU_FEATURES_AVX512VBMI) != 0 {
            assert_ne!(platform.cpu_features & u64::from(HS_CPU_FEATURES_AVX512), 0);
        }

        // 5.4.13 complements a 32-bit mask before comparing it to the
        // 64-bit feature word. Check both sides of the word boundary.
        for (features, tune, expected) in [
            (platform.cpu_features, platform.tune, 0),
            (1 << 31, 0, HS_COMPILER_ERROR),
            (1 << 32, 0, 0),
            (1 << 63, HS_TUNE_FAMILY_ICX, 0),
            ((1 << 63) | 1, 0, HS_COMPILER_ERROR),
            (1 << 32, HS_TUNE_FAMILY_ICX + 1, HS_COMPILER_ERROR),
        ] {
            platform.tune = tune;
            platform.cpu_features = features;
            let mut db = ptr::null_mut();
            let mut error = ptr::null_mut();
            assert_eq!(
                hs_compile(
                    c"fox".as_ptr(),
                    0,
                    HS_MODE_BLOCK,
                    &platform,
                    &mut db,
                    &mut error
                ),
                expected,
                "features {features:#x}, tune {tune}"
            );
            assert_eq!(db.is_null(), expected != 0);
            assert_eq!(error.is_null(), expected == 0);
            assert_eq!(hs_free_compile_error(error), 0);
            assert_eq!(hs_free_database(db), 0);
        }
    }
}

#[test]
fn scan_through_bindgen() {
    unsafe {
        let mut db = ptr::null_mut();
        let mut error = ptr::null_mut();
        assert_eq!(
            hs_compile(
                c"fox".as_ptr(),
                0,
                HS_MODE_BLOCK,
                ptr::null(),
                &mut db,
                &mut error
            ),
            0
        );
        let mut scratch = ptr::null_mut();
        assert_eq!(hs_alloc_scratch(db, &mut scratch), 0);
        let mut event = (u32::MAX, 0u64);
        let data = b"a fox.";
        assert_eq!(
            hs_scan(
                db,
                data.as_ptr().cast(),
                data.len() as u32,
                0,
                scratch,
                Some(found),
                ptr::addr_of_mut!(event).cast()
            ),
            0
        );
        assert_eq!(event, (0, 5));
        assert_eq!(hs_free_scratch(scratch), 0);
        assert_eq!(hs_free_database(db), 0);
    }
}

/// Materialize a database exactly as a consumer using shared memory does.
/// The database must have no dependence on either original allocation.
unsafe fn mapped_database(mode: u32) -> Vec<u64> {
    let mut db = ptr::null_mut();
    let mut error = ptr::null_mut();
    assert_eq!(
        hs_compile(c"ab+c$".as_ptr(), 0, mode, ptr::null(), &mut db, &mut error),
        0
    );
    let mut bytes = ptr::null_mut();
    let (mut len, mut size) = (0, 0);
    assert_eq!(hs_serialize_database(db, &mut bytes, &mut len), 0);
    assert_eq!(hs_free_database(db), 0);
    assert_eq!(hs_serialized_database_size(bytes, len, &mut size), 0);
    let mut memory = vec![0u64; size.div_ceil(8)];
    assert_eq!(
        hs_deserialize_database_at(bytes, len, memory.as_mut_ptr().cast()),
        0
    );
    libc::free(bytes.cast());
    memory
}

#[test]
fn vectored_shared_database_resets_between_calls() {
    unsafe {
        let memory = mapped_database(HS_MODE_VECTORED);
        let db = memory.as_ptr().cast();
        let mut scratch = ptr::null_mut();
        assert_eq!(hs_alloc_scratch(db, &mut scratch), 0);
        let parts: &[&[u8]] = &[b"xab", b"", b"bc"];
        let buffers: Vec<_> = parts.iter().map(|s| s.as_ptr().cast()).collect();
        let lengths = [3, 0, 2];
        for _ in 0..2 {
            let mut event = (u32::MAX, 0u64);
            assert_eq!(
                hs_scan_vector(
                    db,
                    buffers.as_ptr(),
                    lengths.as_ptr(),
                    3,
                    0,
                    scratch,
                    Some(found),
                    ptr::addr_of_mut!(event).cast()
                ),
                0
            );
            assert_eq!(event, (0, 5));
        }
        assert_eq!(hs_free_scratch(scratch), 0);
    }
}

#[test]
fn compressed_and_copied_streams_continue_on_shared_database() {
    unsafe {
        let memory = mapped_database(HS_MODE_STREAM);
        let db = memory.as_ptr().cast();
        let (mut src, mut copy, mut restored, mut scratch) = (
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        );
        assert_eq!(hs_alloc_scratch(db, &mut scratch), 0);
        assert_eq!(hs_open_stream(db, 0, &mut src), 0);
        assert_eq!(hs_open_stream(db, 0, &mut copy), 0);
        assert_eq!(
            hs_scan_stream(
                src,
                b" ab".as_ptr().cast(),
                3,
                0,
                scratch,
                None,
                ptr::null_mut()
            ),
            0
        );
        assert_eq!(
            hs_reset_and_copy_stream(copy, src, scratch, None, ptr::null_mut()),
            0
        );
        let mut used = 0;
        assert_eq!(
            hs_compress_stream(src, ptr::null_mut(), 0, &mut used),
            HS_INSUFFICIENT_SPACE
        );
        let mut buffer = vec![0i8; used];
        let bytes = buffer.as_mut_ptr().cast();
        assert_eq!(hs_compress_stream(src, bytes, used, &mut used), 0);
        assert_eq!(hs_expand_stream(db, &mut restored, bytes, used), 0);
        assert_eq!(hs_reset_stream(src, 0, scratch, None, ptr::null_mut()), 0);
        assert_eq!(
            hs_reset_and_expand_stream(src, bytes, used, scratch, None, ptr::null_mut()),
            0
        );
        #[cfg(not(feature = "native"))]
        {
            // The Rust archive validates lengths and CRCs before replacing
            // a live stream. The native API requires trusted input.
            for len in 0..used {
                assert_eq!(
                    hs_reset_and_expand_stream(src, bytes, len, scratch, None, ptr::null_mut()),
                    HS_INVALID
                );
            }
            for idx in 0..used {
                *bytes.add(idx) ^= 1;
                assert_eq!(
                    hs_reset_and_expand_stream(src, bytes, used, scratch, None, ptr::null_mut()),
                    HS_INVALID
                );
                *bytes.add(idx) ^= 1;
            }
        }
        for stream in [src, copy, restored] {
            let mut event = (u32::MAX, 0u64);
            assert_eq!(
                hs_scan_stream(
                    stream,
                    b"bc".as_ptr().cast(),
                    2,
                    0,
                    scratch,
                    None,
                    ptr::null_mut()
                ),
                0
            );
            assert_eq!(
                hs_close_stream(
                    stream,
                    scratch,
                    Some(found),
                    ptr::addr_of_mut!(event).cast()
                ),
                0
            );
            assert_eq!(event, (0, 5));
        }
        assert_eq!(hs_free_scratch(scratch), 0);
    }
}

#[test]
fn short_stream_copy_reset_and_checkpoint() {
    unsafe {
        let mut db = ptr::null_mut();
        let mut error = ptr::null_mut();
        assert_eq!(
            hs_compile(
                c"ababa".as_ptr(),
                0,
                HS_MODE_STREAM,
                ptr::null(),
                &mut db,
                &mut error
            ),
            0
        );
        let mut size = 0;
        assert_eq!(hs_stream_size(db, &mut size), 0);
        assert!((1..=22).contains(&size));
        let (mut a, mut b, mut c, mut worker, mut other) = (
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        );
        assert_eq!(hs_alloc_scratch(db, &mut worker), 0);
        assert_eq!(hs_clone_scratch(worker, &mut other), 0);
        assert_eq!(hs_open_stream(db, 0, &mut a), 0);
        assert_eq!(
            hs_scan_stream(
                a,
                b"aba".as_ptr().cast(),
                3,
                0,
                worker,
                None,
                ptr::null_mut()
            ),
            0
        );
        assert_eq!(hs_copy_stream(&mut b, a), 0);
        let mut used = 0;
        assert_eq!(
            hs_compress_stream(a, ptr::null_mut(), 0, &mut used),
            HS_INSUFFICIENT_SPACE
        );
        let mut bytes = vec![0u8; used];
        let data = bytes.as_mut_ptr().cast();
        assert_eq!(hs_compress_stream(a, data, used, &mut used), 0);
        assert_eq!(hs_expand_stream(db, &mut c, data, used), 0);
        assert_eq!(hs_reset_stream(b, 0, other, None, ptr::null_mut()), 0);
        assert_eq!(
            hs_reset_and_copy_stream(b, c, worker, None, ptr::null_mut()),
            0
        );
        assert_eq!(
            hs_reset_and_expand_stream(a, data, used, other, None, ptr::null_mut()),
            0
        );
        for stream in [a, b, c] {
            for end in [5, 7] {
                let mut event = (u32::MAX, 0u64);
                assert_eq!(
                    hs_scan_stream(
                        stream,
                        b"ba".as_ptr().cast(),
                        2,
                        0,
                        if end == 5 { other } else { worker },
                        Some(found),
                        ptr::addr_of_mut!(event).cast()
                    ),
                    0
                );
                assert_eq!(event, (0, end));
            }
            assert_eq!(hs_close_stream(stream, worker, None, ptr::null_mut()), 0);
        }
        assert_eq!(hs_free_scratch(other), 0);
        assert_eq!(hs_free_scratch(worker), 0);
        assert_eq!(hs_free_database(db), 0);
    }
}

#[test]
fn rose_history_and_origin_survive_copy_reset_and_expansion() {
    use std::ffi::CString;
    type Match = (u32, u64, u64);

    unsafe extern "C" fn record(id: u32, from: u64, to: u64, _: u32, ctx: *mut c_void) -> i32 {
        // SAFETY: all callers supply a live, uniquely borrowed match vector.
        (*ctx.cast::<Vec<Match>>()).push((id, from, to));
        0
    }

    let shared: Vec<_> = (0..64)
        .map(|i| format!(r"apikey=[a-z0-9]{{6}}[\x{:02x}\x{:02x}]", i + 48, i + 112))
        .collect();
    for (exprs, prefix, suffix, expected, limit) in [
        (shared, "zzapikey=ab", "c123A!", (17, 2, 16), 30),
        (
            vec!["foo.*bar".into()],
            "!foo---foo-ba",
            "r!",
            (0, 1, 14),
            46,
        ),
        (vec!["abc[123]def".into()], "_ab", "c1def!", (0, 1, 8), 30),
    ] {
        let names: Vec<_> = exprs
            .iter()
            .map(|s| CString::new(s.as_str()).unwrap())
            .collect();
        let expressions: Vec<_> = names.iter().map(|s| s.as_ptr()).collect();
        let ids: Vec<u32> = (0..names.len() as u32).collect();
        let flags = vec![HS_FLAG_SOM_LEFTMOST; names.len()];
        // SAFETY: the expression buffers live through compilation. Each
        // scratch and stream handle is owned and subsequently freed here.
        unsafe {
            let mut db = ptr::null_mut();
            let mut err = ptr::null_mut();
            assert_eq!(
                hs_compile_multi(
                    expressions.as_ptr(),
                    flags.as_ptr(),
                    ids.as_ptr(),
                    ids.len() as u32,
                    HS_MODE_STREAM | HS_MODE_SOM_HORIZON_LARGE,
                    ptr::null(),
                    &mut db,
                    &mut err,
                ),
                0
            );
            let mut size = 0;
            assert_eq!(hs_stream_size(db, &mut size), 0);
            if !cfg!(feature = "native") {
                assert!((1..=limit).contains(&size), "{size} bytes for {exprs:?}");
            }
            let (mut src, mut copy, mut expanded) =
                (ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
            let (mut first, mut second) = (ptr::null_mut(), ptr::null_mut());
            assert_eq!(hs_alloc_scratch(db, &mut first), 0);
            assert_eq!(hs_clone_scratch(first, &mut second), 0);
            assert_eq!(hs_open_stream(db, 0, &mut src), 0);
            for b in prefix.as_bytes() {
                assert_eq!(
                    hs_scan_stream(
                        src,
                        (b as *const u8).cast(),
                        1,
                        0,
                        first,
                        None,
                        ptr::null_mut()
                    ),
                    0
                );
            }
            assert_eq!(hs_copy_stream(&mut copy, src), 0);
            let mut used = 0;
            assert_eq!(
                hs_compress_stream(copy, ptr::null_mut(), 0, &mut used),
                HS_INSUFFICIENT_SPACE
            );
            let mut buffer = vec![0u8; used];
            let bytes = buffer.as_mut_ptr().cast();
            assert_eq!(hs_compress_stream(copy, bytes, used, &mut used), 0);
            assert_eq!(hs_expand_stream(db, &mut expanded, bytes, used), 0);
            assert_eq!(hs_reset_stream(src, 0, first, None, ptr::null_mut()), 0);
            assert_eq!(
                hs_reset_and_copy_stream(src, expanded, second, None, ptr::null_mut()),
                0
            );
            assert_eq!(
                hs_reset_stream(expanded, 0, second, None, ptr::null_mut()),
                0
            );
            assert_eq!(
                hs_reset_and_expand_stream(expanded, bytes, used, first, None, ptr::null_mut()),
                0
            );
            for stream in [src, copy, expanded] {
                let mut hits: Vec<Match> = Vec::new();
                let ctx = ptr::addr_of_mut!(hits).cast();
                for b in suffix.as_bytes() {
                    assert_eq!(
                        hs_scan_stream(
                            stream,
                            (b as *const u8).cast(),
                            1,
                            0,
                            second,
                            Some(record),
                            ctx
                        ),
                        0
                    );
                }
                assert_eq!(hs_close_stream(stream, first, Some(record), ctx), 0);
                assert_eq!(hits, [expected]);
            }
            assert_eq!(hs_free_scratch(second), 0);
            assert_eq!(hs_free_scratch(first), 0);
            assert_eq!(hs_free_database(db), 0);
        }
    }
}

#[test]
fn compiled_bank_round_trip_owned_and_mapped() {
    let patterns: Vec<_> = (0..160)
        .map(|i| {
            let expression = if i == 0 {
                r"^[a-z]{10,22}test000[!#]$".to_owned()
            } else {
                format!(r"test{i:03}[a-z]{{1,5}}(?:[!?]|q+)[;#]?")
            };
            std::ffi::CString::new(expression).unwrap()
        })
        .collect();
    let names: Vec<_> = patterns.iter().map(|p| p.as_ptr()).collect();
    let ids: Vec<_> = (0..patterns.len() as u32).collect();
    // SAFETY: all arrays live through compilation. Both the shared
    // allocation and the resident handle outlive their scanners.
    unsafe {
        let (mut db, mut err) = (ptr::null_mut(), ptr::null_mut());
        assert_eq!(
            hs_compile_multi(
                names.as_ptr(),
                ptr::null(),
                ids.as_ptr(),
                ids.len() as u32,
                HS_MODE_BLOCK,
                ptr::null(),
                &mut db,
                &mut err
            ),
            0
        );
        let mut bytes = ptr::null_mut();
        let (mut len, mut size, mut needed) = (0, 0, 0);
        assert_eq!(hs_database_size(db, &mut size), 0);
        assert_eq!(hs_serialize_database(db, &mut bytes, &mut len), 0);
        assert_eq!(hs_free_database(db), 0);
        #[cfg(not(feature = "native"))]
        assert_eq!(
            std::slice::from_raw_parts(bytes.cast::<u8>(), 8),
            b"VSRD\x02\x00\x00\x00"
        );
        assert_eq!(hs_serialized_database_size(bytes, len, &mut needed), 0);
        assert_eq!(size, needed);
        let mut mapping = vec![0u64; needed.div_ceil(8)];
        let mapped = mapping.as_mut_ptr().cast();
        assert_eq!(hs_deserialize_database_at(bytes, len, mapped), 0);
        assert_eq!(hs_deserialize_database(bytes, len, &mut db), 0);
        libc::free(bytes.cast());
        for handle in [db, mapped] {
            let mut scratch = ptr::null_mut();
            assert_eq!(hs_database_size(handle, &mut size), 0);
            assert_eq!(size, needed);
            assert_eq!(hs_alloc_scratch(handle, &mut scratch), 0);
            let mut event = (u32::MAX, 0u64);
            let data = b" test117ok!";
            assert_eq!(
                hs_scan(
                    handle,
                    data.as_ptr().cast(),
                    data.len() as u32,
                    0,
                    scratch,
                    Some(found),
                    ptr::addr_of_mut!(event).cast()
                ),
                0
            );
            assert_eq!(event, (117, data.len() as u64));
            assert_eq!(hs_free_scratch(scratch), 0);
        }
        assert_eq!(hs_free_database(db), 0);
    }
}
