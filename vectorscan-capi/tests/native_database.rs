//! Import a reference database without linking any native engine.
use std::ffi::{c_void, CStr};
use std::ptr::null_mut;
use vectorscan_capi::*;

const ID: u32 = 0x1234_5678;
const CODE_LEN: usize = 896;
const HEADER: usize = 32;

// Nonzero words of hs_compile_lit_multi("abCd", flags=0, id=ID, BLOCK)
// on 5.4.13, identical on the baseline x86_64 and arm64 builds.
fn fixture() -> Vec<u8> {
    let mut bytes = vec![0; 104 + CODE_LEN];
    for (index, value) in [
        0xdbdb_dbdb,
        0x0504_0d00,
        CODE_LEN as u32,
        0x38000,
        0,
        0x774e_5a5c,
    ]
    .into_iter()
    .enumerate()
    {
        bytes[index * 4..index * 4 + 4].copy_from_slice(&value.to_le_bytes());
    }
    let code = &mut bytes[HEADER..];
    for (i, value) in [
        (0, 1),
        (4, 1),
        (12, 1),
        (48, 32),
        (60, 32),
        (96, 576),
        (112, u32::MAX),
        (116, 4),
        (120, u32::MAX),
        (128, u32::MAX),
        (132, 532),
        (136, 1),
        (160, 32),
        (172, 32),
        (200, 4),
        (204, 4),
        (208, u32::MAX),
        (220, u32::MAX),
        (228, 32),
        (232, 4),
        (240, 1),
        (248, 1),
        (256, CODE_LEN as u32),
        (264, 32),
        (272, 32),
        (284, 2),
        (288, 2),
        (296, 2),
        (304, 2),
        (312, 1),
        (320, 1),
        (328, 1),
        (332, 1),
        (336, 1),
        (340, 1),
        (344, 1),
        (368, 2),
        (372, 2),
        (388, 1),
        (408, u32::MAX),
        // FINAL_REPORT, report offset, HWLM type and Noodle table.
        (512, 38),
        (516, ID),
        (532, 512),
        (576, 16),
        (832, 512),
        (840, u32::MAX),
        (848, u32::from_le_bytes(*b"abCd")),
        (856, 0x0404),
        (860, 0x6261),
    ] {
        code[i..i + 4].copy_from_slice(&value.to_le_bytes());
    }
    assert_eq!(crc(&bytes), 0x774e_5a5c);
    bytes
}

fn crc(bytes: &[u8]) -> u32 {
    let mut sum = 0;
    for &byte in &bytes[HEADER..HEADER + bytes.len() - 104] {
        sum ^= u32::from(byte);
        for _ in 0..8 {
            sum = (sum >> 1) ^ ((sum & 1).wrapping_neg() & 0x82f6_3b78);
        }
    }
    sum
}

type Hit = (u32, u64, u64, u32);

unsafe extern "C" fn record(id: u32, from: u64, to: u64, flags: u32, ctx: *mut c_void) -> i32 {
    unsafe { (*ctx.cast::<Vec<Hit>>()).push((id, from, to, flags)) };
    0
}

unsafe fn verify(db: *const hs_database_t) {
    verify_input(db, b".abcd.abCdabCd", &[(ID, 0, 10, 0), (ID, 0, 14, 0)]);
}

unsafe fn verify_input(db: *const hs_database_t, data: &[u8], expected: &[Hit]) {
    let mut scratch = null_mut();
    let mut hits: Vec<Hit> = Vec::new();
    assert_eq!(hs_alloc_scratch(db, &mut scratch), HS_SUCCESS);
    assert_eq!(
        hs_scan(
            db,
            data.as_ptr().cast(),
            data.len() as u32,
            0,
            scratch,
            Some(record),
            (&mut hits as *mut Vec<Hit>).cast()
        ),
        HS_SUCCESS
    );
    assert_eq!(hs_free_scratch(scratch), HS_SUCCESS);
    assert_eq!(hits, expected);
    let mut out = null_mut();
    let mut len = 0;
    assert_eq!(hs_serialize_database(db, &mut out, &mut len), HS_SUCCESS);
    let portable = std::slice::from_raw_parts(out.cast::<u8>(), len);
    assert!(portable.starts_with(b"VSRD"));
    assert!(vectorscan::CompiledDatabase::deserialize(portable).is_ok());
    libc::free(out.cast());
}

#[test]
fn native_ownership_metadata_and_mapped_bounds() {
    check_handles(&fixture());
}

#[test]
fn imported_sheng_handles_retain_their_own_transition_tables() {
    // Vectorscan 5.4.13 on arm64. Serialized hs_compile_multi with one
    // expression "[A-Z][a-z]", flags 0, id 0x12345678 and HS_MODE_BLOCK.
    check_handles(include_bytes!("data/sheng-5.4.13.hs"));
}

#[test]
fn imported_mcclellan_handles_retain_their_own_transition_tables() {
    // Same pattern, id and mode as the Sheng fixture. To select the table
    // engine in 5.4.13 call ue2::hs_compile_multi_int with Grey::allowSheng,
    // allowMcSheng and allowWideStates all false.
    check_handles(include_bytes!("data/mcclellan8-5.4.13.hs"));
}

#[test]
fn imported_anchored_start_offset_survives_serialization_and_mapping() {
    // Vectorscan 5.4.13 on arm64. hs_compile_multi with "(?s)^.{4}abCd",
    // flags 0, ID and HS_MODE_BLOCK removes the first four arbitrary bytes.
    let bytes = include_bytes!("data/anchored-skip-5.4.13.hs");
    let p = bytes.as_ptr().cast();
    let n = bytes.len();
    let mut size = 0;
    let mut owned = null_mut();
    // SAFETY: the source remains live throughout, with aligned caller
    // storage for the mapping and the default allocator for owned handles.
    unsafe {
        assert_eq!(hs_serialized_database_size(p, n, &mut size), HS_SUCCESS);
        assert_eq!(size, n);
        assert_eq!(hs_deserialize_database(p, n, &mut owned), HS_SUCCESS);
        let mut area = vec![u64::MAX; size / 8 + 2];
        let mapped = area.as_mut_ptr().add(1).cast();
        assert_eq!(hs_deserialize_database_at(p, n, mapped), HS_SUCCESS);
        for db in [owned, mapped] {
            verify_input(db, b"abCd", &[]);
            verify_input(db, b"abCd.abCd", &[]);
            verify_input(db, b"\n\0\xff!abCd", &[(ID, 0, 8, 0)]);
            let mut long = [b'!'; 80];
            long[4..8].copy_from_slice(b"abCd");
            verify_input(db, &long, &[(ID, 0, 8, 0)]);
        }
        assert_eq!(area[0], u64::MAX);
        assert_eq!(area[1 + size / 8], u64::MAX);
        assert_eq!(hs_free_database(owned), HS_SUCCESS);

        // Mismatched small-write offset with a valid transport checksum.
        let mut bad = *bytes;
        let small = u32::from_le_bytes(bad[HEADER + 84..HEADER + 88].try_into().unwrap());
        bad[HEADER + small as usize + 4] ^= 1;
        let checksum = crc(&bad);
        bad[20..24].copy_from_slice(&checksum.to_le_bytes());
        assert!(vectorscan::CompiledDatabase::valid_archive(&bad));
        let corrupt = bad.as_ptr().cast();
        let mut rejected = null_mut();
        assert_eq!(
            hs_deserialize_database(corrupt, n, &mut rejected),
            HS_INVALID
        );
        assert!(rejected.is_null());
        area.fill(u64::MAX);
        let mapped = area.as_mut_ptr().add(1).cast();
        assert_eq!(hs_deserialize_database_at(corrupt, n, mapped), HS_INVALID);
        assert!(area.iter().all(|&v| v == u64::MAX));
    }
}

#[test]
fn imported_pruned_anchored_small_write_keeps_long_reports() {
    // Vectorscan 5.4.13 on arm64. hs_compile_multi with "^[a-z]{1,36}",
    // flags 0, ID and HS_MODE_BLOCK. The short DFA omits the 36th hit.
    let bytes = include_bytes!("data/anchored-trim-5.4.13.hs");
    let mut db = null_mut();
    let hits: Vec<Hit> = (1..=36).map(|end| (ID, 0, end, 0)).collect();
    // SAFETY: the fixture lives throughout import. The owning handle is
    // released after scanning and serializing all four inputs.
    unsafe {
        assert_eq!(
            hs_deserialize_database(bytes.as_ptr().cast(), bytes.len(), &mut db),
            HS_SUCCESS
        );
        for n in [34, 35, 36, 80] {
            verify_input(db, &[b'a'; 80][..n], &hits[..n.min(hits.len())]);
        }
        assert_eq!(hs_free_database(db), HS_SUCCESS);
    }
}

#[test]
fn imported_anchored_absolute_som_adjusts_the_final_lf() {
    // Vectorscan 5.4.13 arm64. hs_compile_multi with "^[a-z]{2,5}$",
    // HS_FLAG_SOM_LEFTMOST, ID and HS_MODE_BLOCK.
    let bytes = include_bytes!("data/anchored-som-5.4.13.hs");
    let mut db = null_mut();
    // SAFETY: the source lives throughout import and the owning handle
    // remains valid until all scans and serialization checks finish.
    unsafe {
        assert_eq!(
            hs_deserialize_database(bytes.as_ptr().cast(), bytes.len(), &mut db),
            HS_SUCCESS
        );
        verify_input(db, b"ab", &[(ID, 0, 2, 0)]);
        verify_input(db, b"abcde\n", &[(ID, 0, 5, 0)]);
        verify_input(db, b"abcdef", &[]);
        verify_input(db, b"abc\n!", &[]);
        assert_eq!(hs_free_database(db), HS_SUCCESS);
    }
}

#[test]
fn imported_anchored_mcclellan16_reports_past_state_255() {
    // Vectorscan 5.4.13 arm64. hs_compile_multi with "^.{1,39}abcdef",
    // HS_FLAG_SOM_LEFTMOST, ID and HS_MODE_BLOCK.
    let bytes = include_bytes!("data/anchored-mc16-5.4.13.hs");
    let mut db = null_mut();
    let mut data = vec![b'.'; 39];
    data.extend_from_slice(b"abcdef");
    // SAFETY: keep both the source and the handle live through the scans.
    unsafe {
        assert_eq!(
            hs_deserialize_database(bytes.as_ptr().cast(), bytes.len(), &mut db),
            HS_SUCCESS
        );
        verify_input(db, &data, &[(ID, 0, 45, 0)]);
        verify_input(db, &data[38..], &[(ID, 0, 7, 0)]);
        data.insert(0, b'.');
        verify_input(db, &data, &[]);
        assert_eq!(hs_free_database(db), HS_SUCCESS);
    }
}

#[test]
fn imported_fixed_som_outfix_reports_overlapping_windows() {
    // Vectorscan 5.4.13 arm64. hs_compile_multi with "[A-Z]{32}",
    // HS_FLAG_SOM_LEFTMOST, ID and HS_MODE_BLOCK.
    let bytes = include_bytes!("data/mpv-som-5.4.13.hs");
    let mut db = null_mut();
    let mut data = [b'A'; 35];
    data[1] = b'!';
    // SAFETY: both the source and owning handle live through all scans.
    unsafe {
        assert_eq!(
            hs_deserialize_database(bytes.as_ptr().cast(), bytes.len(), &mut db),
            HS_SUCCESS
        );
        verify_input(db, &data, &[(ID, 2, 34, 0), (ID, 3, 35, 0)]);
        verify_input(db, &data[..33], &[]);
        assert_eq!(hs_free_database(db), HS_SUCCESS);
    }
}

#[test]
fn imported_sheng64_som_tracks_overlaps_through_the_last_lane() {
    // Vectorscan 5.4.13 on x86_64 with AVX512VBMI. hs_compile_ext_multi
    // with "(?s:.{61})[^x]", HS_FLAG_SOM_LEFTMOST, ID u32::MAX, default
    // constraints and HS_MODE_BLOCK. The DFA has all 64 states.
    let bytes = include_bytes!("data/sheng64-som-5.4.13.hs");
    let mut db = null_mut();
    let mut data = [b'A'; 66];
    data[62..65].copy_from_slice(b"x\0\xff");
    // SAFETY: the archive and owning handle remain live through all scans.
    unsafe {
        assert_eq!(
            hs_deserialize_database(bytes.as_ptr().cast(), bytes.len(), &mut db),
            HS_SUCCESS
        );
        verify_input(db, &data[..61], &[]);
        verify_input(
            db,
            &data,
            &[
                (u32::MAX, 0, 62, 0),
                (u32::MAX, 2, 64, 0),
                (u32::MAX, 3, 65, 0),
                (u32::MAX, 4, 66, 0),
            ],
        );
        assert_eq!(hs_free_database(db), HS_SUCCESS);
    }
}

// Vectorscan 5.4.13 on x86_64 with AVX512VBMI. hs_compile_ext_multi
// with HS_FLAG_SOM_LEFTMOST, ID u32::MAX, default constraints and
// HS_MODE_BLOCK. The expressions are [\x00-\xbf][\x00-\xef]{4}
// and (?:[^0-9][0-9]){31}, respectively.
const MC8_SOM: &[u8] = include_bytes!("data/mc8-som-5.4.13.hs");
const MCSHENG8_SOM: &[u8] = include_bytes!("data/mcsheng8-som-5.4.13.hs");

#[test]
fn imported_byte_dfa_som_recovers_overlapping_class_sequences() {
    let pairs = b"x1".repeat(32);
    for (bytes, data, second_start) in [
        (MC8_SOM, b"\x00aBC\xefD\xff".as_slice(), 1),
        (MCSHENG8_SOM, pairs.as_slice(), 2),
    ] {
        let width = if second_start == 1 { 5 } else { 62 };
        let mut db = null_mut();
        // SAFETY: the static archive and owning handle remain live during the scans.
        unsafe {
            assert_eq!(
                hs_deserialize_database(bytes.as_ptr().cast(), bytes.len(), &mut db),
                HS_SUCCESS
            );
            verify_input(db, &data[..width - 1], &[]);
            verify_input(
                db,
                data,
                &[
                    (u32::MAX, 0, width as u64, 0),
                    (u32::MAX, second_start, width as u64 + second_start, 0),
                ],
            );
            assert_eq!(hs_free_database(db), HS_SUCCESS);
        }
    }
}

#[test]
fn imported_byte_dfa_som_rejects_inconsistent_tables() {
    for (bytes, header, report, accept, remap, shift) in [
        (MC8_SOM, 308, 292, 26, 36, 32),
        (MCSHENG8_SOM, 4400, 296, 30, 37, 34),
    ] {
        let word = |i: usize| u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap()) as usize;
        let nfa = HEADER + word(HEADER + word(HEADER + 236));
        let table = nfa + 64;
        let first = if header == 308 {
            0
        } else {
            word(table + 24) & 0xffff
        };
        let row = (word(table + accept) & 0xffff) - first;
        let column = usize::from(bytes[table + remap + usize::from(b'!')]);
        // Make a valid destination go dead on a byte immediately after
        // an accept. The rest of the table still has the right minimum width.
        let cell = table + header + (row << bytes[table + shift]) + column;
        for (at, value) in [
            (nfa + 20, 65),
            (nfa + 32, 0),
            (table + 10, 0), // floating start disagrees with anchored start
            (table + report + 1, 0),
            (cell, 0),
        ] {
            let mut changed = bytes.to_vec();
            assert_ne!(changed[at], value);
            changed[at] = value;
            let checksum = crc(&changed);
            changed[20..24].copy_from_slice(&checksum.to_le_bytes());
            assert!(vectorscan::CompiledDatabase::valid_archive(&changed));
            assert!(
                vectorscan::CompiledDatabase::deserialize(&changed).is_err(),
                "{at}"
            );
        }
    }
}

fn check_handles(bytes: &[u8]) {
    let p = bytes.as_ptr().cast();
    let n = bytes.len();
    let mut info = null_mut();
    let mut size = 0;
    let mut db = null_mut();
    // SAFETY: each handle is live through its last scan. The caller owns
    // both mapped buffers and uses the default allocator for misc output.
    unsafe {
        assert_eq!(hs_serialized_database_info(p, n, &mut info), HS_SUCCESS);
        assert_eq!(
            CStr::from_ptr(info).to_bytes(),
            b"Version: 5.4.13 Features:  Mode: BLOCK"
        );
        libc::free(info.cast());
        assert_eq!(hs_serialized_database_size(p, n, &mut size), HS_SUCCESS);
        assert_eq!(size, n);
        assert_eq!(hs_deserialize_database(p, n, &mut db), HS_SUCCESS);
        verify(db);
        assert_eq!(hs_free_database(db), HS_SUCCESS);
        for i in [1, 2] {
            let mut area = vec![u64::MAX; size / 8 + 3];
            let mapped = area.as_mut_ptr().add(i).cast();
            assert_eq!(hs_deserialize_database_at(p, n, mapped), HS_SUCCESS);
            assert_eq!(area[i - 1], u64::MAX);
            assert_eq!(area[i + size / 8], u64::MAX);
            verify(mapped);
            verify(mapped);
        }
    }
}

// Synthesize a CHECK_MASK or CHECK_MASK_32 before the fixture's
// Noodle literal. Relocate HWLM to keep it aligned after the guard.
fn mask_fixture(mask: &[u8]) -> Vec<u8> {
    let (opcode, operand, size, hwlm) = match mask.len() {
        8 => (9, 8, 40, 640),
        32 => (10, 1, 80, 704),
        _ => unreachable!(),
    };
    let len = CODE_LEN + hwlm - 576;
    let width = mask.len() as u32 + 4;
    let guard = 552;
    let report = guard + size;
    let mut bytes = fixture();
    bytes.resize(len + 104, 0);
    bytes[8..12].copy_from_slice(&(len as u32).to_le_bytes());
    let code = &mut bytes[HEADER..];
    code.copy_within(576..CODE_LEN, hwlm);
    code[536..hwlm].fill(0);
    for (i, word) in [
        (0, 0u32),
        (16, width - 1),
        (96, hwlm as u32),
        (116, width),
        (200, width),
        (204, width),
        (224, width - 4),
        (232, width),
        (256, len as u32),
        (536, 2), // CHECK_LIT_EARLY
        (540, width),
        (544, size as u32 + 32),
        (guard, opcode),
        (report - 8, width.wrapping_neg()),
        (report - 4, size as u32 + 16),
        (report, 38), // FINAL_REPORT
        (report + 4, ID),
        (hwlm + 256, 536), // Noodle program offset
    ] {
        code[i..i + 4].copy_from_slice(&word.to_le_bytes());
    }
    code[guard + operand..guard + operand + mask.len()].copy_from_slice(mask);
    let sum = crc(&bytes);
    bytes[20..24].copy_from_slice(&sum.to_le_bytes());
    bytes
}

#[test]
fn repeated_native_masks_fit_the_portable_expression_budget() {
    // Each even-byte class would use 514 bytes without a repetition.
    let bytes = mask_fixture(&[1; 32]);
    let db = vectorscan::CompiledDatabase::deserialize(&bytes).unwrap();
    assert!(db.serialize_source().len() < bytes.len());
    let mut data = vec![0; 32];
    data.extend_from_slice(b"abCd");
    data.extend_from_within(..);
    data[31] = 1;
    // SAFETY: keep the source alive until deserialization completes and
    // hold the owning handle through the scan and serialization checks.
    unsafe {
        let mut owned = null_mut();
        assert_eq!(
            hs_deserialize_database(bytes.as_ptr().cast(), bytes.len(), &mut owned),
            HS_SUCCESS
        );
        verify_input(owned, &data, &[(ID, 0, 72, 0)]);
        assert_eq!(hs_free_database(owned), HS_SUCCESS);
    }
}

#[test]
fn native_mask_expansion_fits_the_reported_mapping() {
    // Alternating masks need different byte classes even after folding
    // adjacent equal classes into a repeat.
    let bytes = mask_fixture(&[1, 3, 1, 3, 1, 3, 1, 3]);
    let n = bytes.len();
    let translated = vectorscan::CompiledDatabase::deserialize(&bytes).unwrap();
    assert!(translated.serialize_source().len() > n);
    let p = bytes.as_ptr().cast();
    let mut size = 0;
    let data = b"10448024abCd00448024abCd";
    // SAFETY: each mapping is 8-byte aligned, with canaries on both
    // sides. The source and the caller's memory have separate lifetimes.
    unsafe {
        assert_eq!(hs_serialized_database_size(p, n, &mut size), HS_SUCCESS);
        assert_eq!(size, n);
        for i in [1, 2] {
            let mut area = vec![u64::MAX; size / 8 + 3];
            let mapped = area.as_mut_ptr().add(i).cast();
            let image = bytes.clone();
            assert_eq!(
                hs_deserialize_database_at(image.as_ptr().cast(), n, mapped),
                HS_SUCCESS
            );
            drop(image);
            assert_eq!(area[i - 1], u64::MAX);
            assert_eq!(area[i + size / 8], u64::MAX);
            verify_input(mapped, data, &[(ID, 0, 24, 0)]);

            // With all workers released, simulate damage to the mapping.
            // On the second pass the replacement is itself a valid native
            // program with a different ID, but the source CRC is stale.
            let mut changed = bytes.clone();
            changed[HEADER + 516] ^= 1;
            changed[HEADER + 596] ^= 1;
            if i == 2 {
                let sum = crc(&changed);
                changed[20..24].copy_from_slice(&sum.to_le_bytes());
                assert!(vectorscan::CompiledDatabase::deserialize(&changed).is_ok());
            }
            let offset = std::mem::size_of::<hs_database_t>() - (mapped as usize & 15);
            let stored = std::slice::from_raw_parts_mut(mapped.cast::<u8>().add(offset), n - 72);
            assert_eq!(stored, &bytes[..n - 72]);
            stored.copy_from_slice(&changed[..n - 72]);
            let mut out = null_mut();
            let mut len = 0;
            assert_eq!(
                hs_serialize_database(mapped, &mut out, &mut len),
                HS_INVALID
            );
            assert!(out.is_null());
        }
    }
}

#[test]
fn native_platform_inspection_and_import_are_separate() {
    let mut bytes = fixture();
    // Rust translates supported bytecode to portable tables regardless
    // of which SIMD tier the originating compiler selected.
    for (missing, name) in [(28u64, ""), (24, "AVX2"), (16, "AVX512"), (0, "AVX512VBMI")] {
        bytes[12..20].copy_from_slice(&(missing << 13).to_le_bytes());
        let info = vectorscan::NativeDatabaseInfo::parse(&bytes).unwrap();
        assert_eq!(info.features, name);
        assert!(vectorscan::CompiledDatabase::deserialize(&bytes).is_ok());
    }

    // Reserved platform bits are outside the bytecode checksum. The
    // metadata calls still work, but neither loader can import the image.
    for bit in [0, 14, 18, 31, 32, 63] {
        let unknown = (28u64 << 13) | (1u64 << bit);
        bytes[12..20].copy_from_slice(&unknown.to_le_bytes());
        let p = bytes.as_ptr().cast();
        let n = bytes.len();
        let mut info = null_mut();
        let mut size = 0;
        let mut db = null_mut();
        let mut area = vec![u64::MAX; n / 8];
        unsafe {
            assert_eq!(hs_serialized_database_info(p, n, &mut info), HS_SUCCESS);
            assert_eq!(
                CStr::from_ptr(info).to_bytes(),
                b"Version: 5.4.13 Features:  Mode: BLOCK"
            );
            libc::free(info.cast());
            assert_eq!(hs_serialized_database_size(p, n, &mut size), HS_SUCCESS);
            assert_eq!(size, n);
            assert_eq!(hs_deserialize_database(p, n, &mut db), HS_DB_PLATFORM_ERROR);
            assert!(db.is_null());
            assert_eq!(
                hs_deserialize_database_at(p, n, area.as_mut_ptr().cast()),
                HS_DB_PLATFORM_ERROR
            );
        }
        assert!(area.iter().all(|&v| v == u64::MAX));
    }
}

#[test]
fn malformed_native_programs_never_initialize_a_mapping() {
    for (i, value) in [
        (96, u32::MAX),
        (96, 0),
        (96, 640),
        (116, 0),
        (200, 8),
        (388, 2),
        (832, 0),
        (832, 511),
        (832, 576),
        (832, u32::MAX),
        (840, 0xff),
        (856, 0),
        (856, 0x0504),
        (860, 0),
        (512, 0),
        (512, 53),
        (520, 1),
        (16, 1),
        (20, 1),
        (88, 512),
        (184, 512),
    ] {
        let mut bytes = fixture();
        bytes[HEADER + i..HEADER + i + 4].copy_from_slice(&value.to_le_bytes());
        let checksum = crc(&bytes);
        bytes[20..24].copy_from_slice(&checksum.to_le_bytes());
        assert!(vectorscan::CompiledDatabase::valid_archive(&bytes));
        let p = bytes.as_ptr().cast();
        let n = bytes.len();
        let mut db = null_mut();
        let mut area = vec![u64::MAX; n / 8];
        unsafe {
            assert_eq!(hs_deserialize_database(p, n, &mut db), HS_INVALID, "{i}");
            assert!(db.is_null());
            assert_eq!(
                hs_deserialize_database_at(p, n, area.as_mut_ptr().cast()),
                HS_INVALID,
                "{i}"
            );
        }
        assert!(area.iter().all(|&v| v == u64::MAX));
    }
    let mut bytes = fixture();
    bytes[4] ^= 1;
    let mut db = null_mut();
    unsafe {
        assert_eq!(
            hs_deserialize_database(bytes.as_ptr().cast(), bytes.len(), &mut db),
            HS_DB_VERSION_ERROR
        );
    }
}

// These are synthetic host-order equivalents of the 5.4.13 fixtures.
// Expected CRCs come from crc32c_sb8_64_bit with big-endian word loads.
// The fixed offsets below describe these particular reference images.
fn big_header(bytes: &mut [u8], sum: u32) -> &mut [u8] {
    bytes[4..8].reverse();
    bytes[8..12].reverse();
    bytes[12..20].reverse();
    bytes[20..24].copy_from_slice(&sum.to_be_bytes());
    let code = &mut bytes[HEADER..];
    for word in code[12..432].as_chunks_mut::<4>().0 {
        word.reverse();
    }
    // Two 64-bit group masks instead of four 32-bit words.
    code[240..248].rotate_left(4);
    code[248..256].rotate_left(4);
    code[516..520].reverse(); // FINAL_REPORT ID
    code[532..536].reverse(); // report program index
    code
}

#[test]
fn big_endian_native_literals_and_byte_dfas() {
    let mut literal = fixture();
    big_header(&mut literal, 0xb103_b6ae)[832..836].reverse();
    check_handles(&literal);

    for (mut bytes, info, sum) in [
        (
            include_bytes!("data/sheng-5.4.13.hs").to_vec(),
            4992,
            0x31d9_6f46,
        ),
        (
            include_bytes!("data/mcclellan8-5.4.13.hs").to_vec(),
            1152,
            0x3425_9b23,
        ),
    ] {
        let code = big_header(&mut bytes, sum);
        // NfaInfo, NFA flags and length, then queue and size fields.
        for range in [info..info + 16, 576..584, 592..620] {
            for word in code[range].as_chunks_mut::<4>().0 {
                word.reverse();
            }
        }
        if info == 4992 {
            // Sheng masks occupy 4096 bytes starting at 640.
            for range in [4736..4752, 4756..4760, 4768..4864] {
                for word in code[range].as_chunks_mut::<4>().0 {
                    word.reverse();
                }
            }
        } else {
            // McClellan has 16-bit state numbers and 32-bit offsets.
            for range in [640..642, 648..652, 664..672] {
                for half in code[range].as_chunks_mut::<2>().0 {
                    half.reverse();
                }
            }
            for range in [644..648, 652..664, 932..948, 1040..1056] {
                for word in code[range].as_chunks_mut::<4>().0 {
                    word.reverse();
                }
            }
            for state in code[976..1040].as_chunks_mut::<16>().0 {
                state[0..4].reverse();
                state[4..8].reverse();
                state[8..10].reverse();
                state[12..16].reverse();
            }
        }
        check_handles(&bytes);
    }
}

#[test]
fn big_endian_stream_with_start_of_match() {
    use vectorscan::{CompiledDatabase, Scan, ScanMode};

    // Same Noodle word and ID with SOM_LEFTMOST and a large horizon.
    let mut bytes = fixture();
    let code = big_header(&mut bytes, 0x58e0_4919);
    code[7] = 1;
    code[8] = 8;
    code[132..140].fill(0);
    code[512..576].fill(0);
    for (at, value) in [
        (12, 2),
        (16, 3),
        (288, 5),
        (296, 5),
        (304, 5),
        (368, 5),
        (372, 5),
        (524, ID),
        (532, 4),
        (540, u32::MAX),
        (548, 32),
        (556, ID),
        (832, 512),
    ] {
        code[at..at + 4].copy_from_slice(&value.to_be_bytes());
    }
    code[512] = 24; // SOM_FROM_REPORT
    code[520] = 1; // SOM_EXTERNAL_CALLBACK_REL
    code[536] = 29; // DEDUPE_SOM
    code[552] = 35; // REPORT_SOM
    let db = CompiledDatabase::deserialize(&bytes).unwrap();
    assert_eq!(db.mode(), ScanMode::STREAM | ScanMode::SOM_LARGE);
    let copy = CompiledDatabase::deserialize(&db.serialize()).unwrap();
    for program in [db, copy] {
        let mut hits = Vec::new();
        let mut report = |id, from, to, _| {
            hits.push((id, from, to));
            Scan::Continue
        };
        let mut scanner = program.scanner();
        scanner.scan(b"..ab", &mut report);
        scanner.scan(b"Cd", &mut report);
        scanner.finish(report);
        assert_eq!(hits, [(ID, 2, 6)]);
    }
}

#[test]
fn big_endian_metadata_uses_host_words_and_a_byte_tail() {
    // Minimal metadata, followed by a three-byte remainder for the CRC.
    let mut bytes = vec![0; 104 + 19];
    bytes[..4].fill(0xdb);
    bytes[4..8].copy_from_slice(&0x0504_0d00u32.to_be_bytes());
    bytes[8..12].copy_from_slice(&19u32.to_be_bytes());
    bytes[12..20].copy_from_slice(&(24u64 << 13).to_be_bytes());
    bytes[20..24].copy_from_slice(&0x5c7a_b193u32.to_be_bytes());
    bytes[HEADER..HEADER + 19]
        .copy_from_slice(b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\0\0\0\x04xyz");
    let info = vectorscan::NativeDatabaseInfo::parse(&bytes).unwrap();
    assert_eq!(info.mode, vectorscan::ScanMode::VECTORED);
    assert_eq!(info.features, "AVX2");
    let load = |image: &[u8]| {
        let mut db = null_mut();
        let status =
            unsafe { hs_deserialize_database(image.as_ptr().cast(), image.len(), &mut db) };
        assert!(db.is_null());
        status
    };
    assert_eq!(load(&bytes), HS_INVALID); // No program.
    bytes[12] = 1;
    assert_eq!(load(&bytes), HS_DB_PLATFORM_ERROR);
    bytes[12] = 0;
    bytes[HEADER + 18] ^= 1;
    assert!(vectorscan::NativeDatabaseInfo::parse(&bytes).is_err());
    bytes[HEADER + 18] ^= 1;
    bytes[8..12].reverse();
    assert!(vectorscan::NativeDatabaseInfo::parse(&bytes).is_err());
    bytes[4] ^= 1;
    assert_eq!(load(&bytes), HS_DB_VERSION_ERROR);
}
