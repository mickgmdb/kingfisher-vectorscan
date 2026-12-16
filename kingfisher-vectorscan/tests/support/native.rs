//! Shared native extended-pattern scanner for differential tests.
use kingfisher_vectorscan::{rust::Ext, Flag, ScanMode};
use kingfisher_vectorscan_sys as hs;
use std::{
    ffi::{c_void, CStr, CString},
    ptr::{null, null_mut},
};

type Hit = (u32, u64, u64, u32);
pub(super) type Rule<'a> = (&'a str, Flag, Ext);

/// Native ownership stays in the fixture. No Rust C ABI symbols are linked.
pub(super) struct Native {
    pub(super) db: *mut hs::hs_database_t,
    scratch: *mut hs::hs_scratch_t,
}

impl Drop for Native {
    fn drop(&mut self) {
        // SAFETY: hs_compile_ext_multi and hs_alloc_scratch transfer ownership.
        unsafe {
            hs::hs_free_scratch(self.scratch);
            hs::hs_free_database(self.db);
        }
    }
}

unsafe extern "C" fn record(id: u32, from: u64, to: u64, flags: u32, ctx: *mut c_void) -> i32 {
    // SAFETY: each synchronous scan passes a unique Vec<Hit> pointer.
    unsafe { (*ctx.cast::<Vec<Hit>>()).push((id, from, to, flags)) };
    0
}

pub(super) fn native_ext(ext: Ext) -> hs::hs_expr_ext_t {
    let mut flags = 0;
    for (enabled, flag) in [
        (ext.min_offset != 0, hs::HS_EXT_FLAG_MIN_OFFSET),
        (ext.max_offset.is_some(), hs::HS_EXT_FLAG_MAX_OFFSET),
        (ext.min_length != 0, hs::HS_EXT_FLAG_MIN_LENGTH),
        (ext.edit_distance != 0, hs::HS_EXT_FLAG_EDIT_DISTANCE),
        (ext.hamming_distance != 0, hs::HS_EXT_FLAG_HAMMING_DISTANCE),
    ] {
        if enabled {
            flags |= flag;
        }
    }
    hs::hs_expr_ext_t {
        flags: flags.into(),
        min_offset: ext.min_offset,
        max_offset: ext.max_offset.unwrap_or(u64::MAX),
        min_length: ext.min_length,
        edit_distance: ext.edit_distance,
        hamming_distance: ext.hamming_distance,
    }
}

impl Native {
    pub(super) fn compile(rules: &[Rule<'_>], mode: ScanMode) -> Result<Self, (String, i32)> {
        let ids: Vec<_> = (1..=rules.len() as u32).collect();
        Self::compile_ids(rules, &ids, mode)
    }

    pub(super) fn compile_ids(
        rules: &[Rule<'_>],
        ids: &[u32],
        mode: ScanMode,
    ) -> Result<Self, (String, i32)> {
        assert_eq!(rules.len(), ids.len());
        let strings: Vec<_> = rules.iter().map(|r| CString::new(r.0).unwrap()).collect();
        let names: Vec<_> = strings.iter().map(|s| s.as_ptr()).collect();
        let flags: Vec<_> = rules.iter().map(|r| r.1.bits()).collect();
        let ext: Vec<_> = rules.iter().map(|r| native_ext(r.2)).collect();
        let extras: Vec<_> = ext.iter().map(|e| e as *const _).collect();
        let (mut db, mut err) = (null_mut(), null_mut());
        // SAFETY: all parallel arrays and their backing stores live through
        // compilation. The error message is copied before freeing the error.
        unsafe {
            let rv = hs::hs_compile_ext_multi(
                names.as_ptr(),
                flags.as_ptr(),
                ids.as_ptr(),
                extras.as_ptr(),
                rules.len() as u32,
                mode.bits(),
                null(),
                &mut db,
                &mut err,
            );
            if rv != 0 {
                assert!(!err.is_null(), "native error {rv}");
                let e = (
                    CStr::from_ptr((*err).message)
                        .to_string_lossy()
                        .into_owned(),
                    (*err).expression,
                );
                hs::hs_free_compile_error(err);
                return Err(e);
            }
            Ok(Self::from_raw(db))
        }
    }

    /// Take ownership of a successful native compilation.
    pub(super) unsafe fn from_raw(db: *mut hs::hs_database_t) -> Self {
        let mut scratch = null_mut();
        unsafe { assert_eq!(hs::hs_alloc_scratch(db, &mut scratch), 0) };
        Self { db, scratch }
    }

    pub(super) fn scan(&mut self, chunks: &[&[u8]], mode: ScanMode) -> Vec<Hit> {
        let mut hits = self.scan_ordered(chunks, mode);
        hits.sort_unstable();
        hits
    }

    pub(super) fn scan_ordered(&mut self, chunks: &[&[u8]], mode: ScanMode) -> Vec<Hit> {
        let mut hits = Vec::new();
        let ctx = (&mut hits as *mut Vec<Hit>).cast();
        // SAFETY: the database's mode is fixed at compilation. Every buffer is
        // live until its scan returns, including the zero-length fragments.
        unsafe {
            if mode.contains(ScanMode::STREAM) {
                let mut stream = null_mut();
                assert_eq!(hs::hs_open_stream(self.db, 0, &mut stream), 0);
                for part in chunks {
                    assert_eq!(
                        hs::hs_scan_stream(
                            stream,
                            part.as_ptr().cast(),
                            part.len() as u32,
                            0,
                            self.scratch,
                            Some(record),
                            ctx
                        ),
                        0
                    );
                }
                assert_eq!(
                    hs::hs_close_stream(stream, self.scratch, Some(record), ctx),
                    0
                );
            } else if mode == ScanMode::VECTORED {
                let ptrs = chunks
                    .iter()
                    .map(|part| part.as_ptr().cast())
                    .collect::<Vec<_>>();
                let lens = chunks
                    .iter()
                    .map(|part| part.len() as u32)
                    .collect::<Vec<_>>();
                assert_eq!(
                    hs::hs_scan_vector(
                        self.db,
                        ptrs.as_ptr(),
                        lens.as_ptr(),
                        chunks.len() as u32,
                        0,
                        self.scratch,
                        Some(record),
                        ctx
                    ),
                    0
                );
            } else {
                let part = chunks[0];
                assert_eq!(
                    hs::hs_scan(
                        self.db,
                        part.as_ptr().cast(),
                        part.len() as u32,
                        0,
                        self.scratch,
                        Some(record),
                        ctx
                    ),
                    0
                );
            }
        }
        hits
    }
}
