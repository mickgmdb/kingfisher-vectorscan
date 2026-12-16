// Copyright (c) 2015-2021, Intel Corporation
// SPDX-License-Identifier: BSD-3-Clause. See LICENSE-VECTORSCAN.

//! Rust equivalents of the public compiler entry points in hs.cpp,
//! compiler/error.cpp and util/arch/x86/cpuid_flags.c. Foreign input
//! pointers are only borrowed for the duration of the call.

use crate::*;
use std::{
    mem::size_of,
    panic::{catch_unwind, AssertUnwindSafe},
    ptr::{self, addr_of_mut, null, null_mut},
    slice,
};
use vectorscan::{info, Error, Ext, Flag, Pattern, ScanMode};

// These three diagnostics must remain available when the allocator fails.
// The C API supplies a mutable pointer, but the shared fallbacks are read-only.
static mut NO_MEMORY: hs_compile_error_t = hs_compile_error_t {
    message: c"Unable to allocate memory.".as_ptr().cast_mut(),
    expression: 0,
};
static mut BAD_ALLOC: hs_compile_error_t = hs_compile_error_t {
    message: c"Allocator returned misaligned memory.".as_ptr().cast_mut(),
    expression: 0,
};
static mut INTERNAL: hs_compile_error_t = hs_compile_error_t {
    message: c"Internal error.".as_ptr().cast_mut(),
    expression: 0,
};

unsafe fn allocation_error(status: i32) -> *mut hs_compile_error_t {
    match status {
        HS_BAD_ALLOC => addr_of_mut!(BAD_ALLOC),
        HS_NOMEM => addr_of_mut!(NO_MEMORY),
        _ => addr_of_mut!(INTERNAL),
    }
}

unsafe fn diagnostic(message: &str, expression: i32) -> *mut hs_compile_error_t {
    let err = match misc_alloc(size_of::<hs_compile_error_t>()) {
        Ok(p) => p.cast::<hs_compile_error_t>(),
        Err(status) => return allocation_error(status),
    };
    let bytes = match misc_alloc(message.len() + 1) {
        Ok(p) => p.cast::<u8>(),
        Err(status) => {
            misc_free(err.cast());
            return allocation_error(status);
        }
    };
    ptr::copy_nonoverlapping(message.as_ptr(), bytes, message.len());
    bytes.add(message.len()).write(0);
    err.write(hs_compile_error_t {
        message: bytes.cast(),
        expression,
    });
    err
}

#[no_mangle]
pub unsafe extern "C" fn hs_free_compile_error(error: *mut hs_compile_error_t) -> i32 {
    if !error.is_null()
        && error != addr_of_mut!(NO_MEMORY)
        && error != addr_of_mut!(BAD_ALLOC)
        && error != addr_of_mut!(INTERNAL)
    {
        misc_free((*error).message.cast());
        misc_free(error.cast());
    }
    HS_SUCCESS
}

fn invalid(message: &str) -> Error {
    Error::HyperscanCompile(message.into(), -1)
}

// Both compilation and expression queries have the same ownership contract:
// one output is returned to the caller, the other is set to NULL.
pub(crate) unsafe fn output<T>(
    result: *mut *mut T,
    error: *mut *mut hs_compile_error_t,
    missing: &'static str,
    build: impl FnOnce() -> Result<*mut T, Error>,
) -> i32 {
    if !result.is_null() {
        result.write(null_mut());
    }
    if error.is_null() {
        return HS_COMPILER_ERROR;
    }
    if result.is_null() {
        error.write(diagnostic(missing, -1));
        return HS_COMPILER_ERROR;
    }
    error.write(null_mut());
    let err = match catch_unwind(AssertUnwindSafe(build)) {
        Ok(Ok(p)) => {
            result.write(p);
            return HS_SUCCESS;
        }
        Ok(Err(Error::HyperscanCompile(msg, index))) => diagnostic(&msg, index),
        Ok(Err(Error::Hyperscan(_, status))) => allocation_error(status),
        Ok(Err(Error::Nul(_))) | Err(_) => addr_of_mut!(INTERNAL),
    };
    error.write(err);
    HS_COMPILER_ERROR
}

pub(crate) unsafe fn check_platform(platform: *const hs_platform_info_t) -> Result<(), Error> {
    // checkPlatform in 5.4.13 complements a u32, then widens it.
    // Bits 32..63 of a compile hint are ignored.
    const ALL: u32 = HS_CPU_FEATURES_AVX2 | HS_CPU_FEATURES_AVX512 | HS_CPU_FEATURES_AVX512VBMI;
    if !platform.is_null() {
        if (*platform).cpu_features & u64::from(!ALL) != 0 {
            return Err(invalid(
                "Invalid cpu features specified in the platform information.",
            ));
        }
        if (*platform).tune > HS_TUNE_FAMILY_ICX {
            return Err(invalid(
                "Invalid tuning value specified in the platform information.",
            ));
        }
    }
    Ok(())
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn cpu_tune() -> u32 {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::__cpuid;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::__cpuid;
    // CPUID is available on the supported SSE2+ x86 targets.
    #[allow(unused_unsafe)]
    let eax = unsafe { __cpuid(1).eax };
    if (eax >> 8) & 0xf != 6 {
        return HS_TUNE_FAMILY_GENERIC;
    }
    match ((eax >> 4) & 0xf) | ((eax >> 12) & 0xf0) {
        0x37 | 0x4a | 0x4c | 0x4d | 0x5a | 0x5d => HS_TUNE_FAMILY_SLM,
        0x5c | 0x5f => HS_TUNE_FAMILY_GLM,
        0x3c | 0x45 | 0x46 | 0x3f => HS_TUNE_FAMILY_HSW,
        0x3e | 0x3a => HS_TUNE_FAMILY_IVB,
        0x2a | 0x2d => HS_TUNE_FAMILY_SNB,
        0x3d | 0x47 | 0x4f | 0x56 => HS_TUNE_FAMILY_BDW,
        0x4e | 0x5e | 0x8e | 0x9e => HS_TUNE_FAMILY_SKL,
        0x55 => HS_TUNE_FAMILY_SKX,
        0x7d | 0x7e => HS_TUNE_FAMILY_ICL,
        0x6a | 0x6c => HS_TUNE_FAMILY_ICX,
        _ => HS_TUNE_FAMILY_GENERIC,
    }
}

#[no_mangle]
pub unsafe extern "C" fn hs_populate_platform(platform: *mut hs_platform_info_t) -> i32 {
    if platform.is_null() {
        return HS_INVALID;
    }
    platform.write_bytes(0, 1);
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        (*platform).tune = cpu_tune();
        if std::is_x86_feature_detected!("avx2") {
            (*platform).cpu_features |= u64::from(HS_CPU_FEATURES_AVX2);
        }
        // Both checks in cpuid_inline.h require Foundation and BW.
        if std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512bw") {
            (*platform).cpu_features |= u64::from(HS_CPU_FEATURES_AVX512);
            if std::is_x86_feature_detected!("avx512vbmi") {
                (*platform).cpu_features |= u64::from(HS_CPU_FEATURES_AVX512VBMI);
            }
        }
    }
    HS_SUCCESS
}

// C callers can leave disabled fields uninitialized. Avoid dereferencing
// the entire structure, even as an intermediate value.
unsafe fn read_ext(p: *const hs_expr_ext_t) -> Result<hs_expr_ext_t, &'static str> {
    if p.is_null() {
        return Ok(hs_expr_ext_t::default());
    }
    let flags = (*p).flags;
    const KNOWN: u64 = (HS_EXT_FLAG_MIN_OFFSET
        | HS_EXT_FLAG_MAX_OFFSET
        | HS_EXT_FLAG_MIN_LENGTH
        | HS_EXT_FLAG_EDIT_DISTANCE
        | HS_EXT_FLAG_HAMMING_DISTANCE) as u64;
    if flags & !KNOWN != 0 {
        return Err("Invalid hs_expr_ext flag set.");
    }
    let has = |flag: u32| flags & u64::from(flag) != 0;
    let mut e = hs_expr_ext_t {
        flags,
        ..Default::default()
    };
    if has(HS_EXT_FLAG_MIN_OFFSET) {
        e.min_offset = (*p).min_offset;
    }
    if has(HS_EXT_FLAG_MAX_OFFSET) {
        e.max_offset = (*p).max_offset;
    }
    if has(HS_EXT_FLAG_MIN_LENGTH) {
        e.min_length = (*p).min_length;
    }
    if has(HS_EXT_FLAG_EDIT_DISTANCE) {
        e.edit_distance = (*p).edit_distance;
    }
    if has(HS_EXT_FLAG_HAMMING_DISTANCE) {
        e.hamming_distance = (*p).hamming_distance;
    }
    if has(HS_EXT_FLAG_MAX_OFFSET) && e.min_offset > e.max_offset {
        return Err("In hs_expr_ext, min_offset must be less than or equal to max_offset.");
    }
    if has(HS_EXT_FLAG_MAX_OFFSET) && e.min_length > e.max_offset {
        return Err("In hs_expr_ext, min_length must be less than or equal to max_offset.");
    }
    if has(HS_EXT_FLAG_EDIT_DISTANCE) && has(HS_EXT_FLAG_HAMMING_DISTANCE) {
        return Err("In hs_expr_ext, cannot have both edit distance and Hamming distance.");
    }
    Ok(e)
}

pub(crate) fn constraints(e: hs_expr_ext_t) -> Ext {
    let has = |flag: u32| e.flags & u64::from(flag) != 0;
    Ext {
        min_offset: if has(HS_EXT_FLAG_MIN_OFFSET) {
            e.min_offset
        } else {
            0
        },
        max_offset: has(HS_EXT_FLAG_MAX_OFFSET).then_some(e.max_offset),
        min_length: if has(HS_EXT_FLAG_MIN_LENGTH) {
            e.min_length
        } else {
            0
        },
        edit_distance: if has(HS_EXT_FLAG_EDIT_DISTANCE) {
            e.edit_distance
        } else {
            0
        },
        hamming_distance: if has(HS_EXT_FLAG_HAMMING_DISTANCE) {
            e.hamming_distance
        } else {
            0
        },
    }
}

unsafe fn expression_bytes<'a>(
    expr: *const c_char,
    len: Option<usize>,
) -> Result<&'a [u8], &'static str> {
    if expr.is_null() {
        return Err("Invalid parameter: expression is NULL");
    }
    let count = len.unwrap_or_else(|| libc::strnlen(expr, info::MAX_LENGTH + 1));
    if count > info::MAX_LENGTH {
        return Err("Pattern length exceeds limit.");
    }
    Ok(slice::from_raw_parts(expr.cast(), count))
}

#[no_mangle]
pub unsafe extern "C" fn hs_expression_info(
    expression: *const c_char,
    flags: u32,
    info: *mut *mut hs_expr_info_t,
    error: *mut *mut hs_compile_error_t,
) -> i32 {
    hs_expression_ext_info(expression, flags, null(), info, error)
}

#[no_mangle]
pub unsafe extern "C" fn hs_expression_ext_info(
    expression: *const c_char,
    flags: u32,
    ext: *const hs_expr_ext_t,
    info: *mut *mut hs_expr_info_t,
    error: *mut *mut hs_compile_error_t,
) -> i32 {
    output(info, error, "Invalid parameter: info is NULL", || {
        let bytes = expression_bytes(expression, None).map_err(invalid)?;
        if flags & HS_FLAG_COMBINATION != 0 {
            return Err(invalid(
                "Invalid parameter: unsupported logical combination expression",
            ));
        }
        let limits = constraints(read_ext(ext).map_err(invalid)?);
        let analysis = info::expression_info(bytes, Flag::from_bits_retain(flags), limits)?;
        let p = misc_alloc(size_of::<hs_expr_info_t>())?.cast::<hs_expr_info_t>();
        p.write(hs_expr_info_t {
            min_width: analysis.min_width,
            max_width: analysis.max_width,
            unordered_matches: analysis.unordered_matches as c_char,
            matches_at_eod: analysis.matches_at_eod as c_char,
            matches_only_at_eod: analysis.matches_only_at_eod as c_char,
        });
        Ok(p)
    })
}

struct Inputs {
    expressions: *const *const c_char,
    flags: *const u32,
    ids: *const u32,
    ext: *const *const hs_expr_ext_t,
    lens: Option<*const usize>,
    elements: u32,
}

impl Inputs {
    unsafe fn build(
        self,
        mode: u32,
        platform: *const hs_platform_info_t,
    ) -> Result<*mut hs_database_t, Error> {
        if self.expressions.is_null() {
            return Err(invalid("Invalid parameter: expressions is NULL"));
        }
        if self.lens.is_some_and(|p| p.is_null()) {
            return Err(invalid("Invalid parameter: len is NULL"));
        }
        if self.elements == 0 {
            return Err(invalid("Invalid parameter: elements is zero"));
        }
        let scan_mode = ScanMode::from_bits_retain(mode);
        info::validate_mode(scan_mode).map_err(invalid)?;
        check_platform(platform)?;
        let count = self.elements as usize;
        if count > info::MAX_PATTERNS {
            return Err(invalid("Number of patterns too large"));
        }
        let literal = self.lens.is_some();
        let mut patterns = Vec::with_capacity(count);
        let mut limits = Vec::new();
        if !self.ext.is_null() {
            limits.reserve(count);
        }
        for i in 0..count {
            let fail = |msg: &str| Error::HyperscanCompile(msg.to_owned(), i as i32);
            let expr = *self.expressions.add(i);
            if expr.is_null() && count == 1 {
                return Err(invalid("Invalid parameter: expression is NULL"));
            }
            let len = self.lens.map(|p| *p.add(i));
            let bytes = expression_bytes(expr, len).map_err(fail)?;
            let raw = if self.flags.is_null() {
                0
            } else {
                *self.flags.add(i)
            };
            let flags = Flag::from_bits_retain(raw);
            info::validate_flags(flags, scan_mode, literal, bytes.is_empty()).map_err(fail)?;
            let id = if self.ids.is_null() {
                0
            } else {
                *self.ids.add(i)
            };
            if !self.ext.is_null() {
                let combo = flags.contains(Flag::COMBINATION);
                let e = if combo && flags.contains(Flag::QUIET) {
                    hs_expr_ext_t::default()
                } else {
                    read_ext(*self.ext.add(i)).map_err(fail)?
                };
                if combo
                    && e.flags & !u64::from(HS_EXT_FLAG_MIN_OFFSET | HS_EXT_FLAG_MAX_OFFSET) != 0
                {
                    return Err(fail("only HS_EXT_FLAG_MIN_OFFSET and HS_EXT_FLAG_MAX_OFFSET extra flags are supported in combination with HS_FLAG_COMBINATION."));
                }
                let mut ext = constraints(e);
                if flags.contains(Flag::PREFILTER) {
                    ext.min_length = 0;
                }
                limits.push(ext);
            }
            patterns.push(Pattern::new(bytes.to_vec(), flags, Some(id)));
        }
        make_database(patterns, limits, mode, literal)
    }
}

#[no_mangle]
pub unsafe extern "C" fn hs_compile(
    expression: *const c_char,
    flags: u32,
    mode: u32,
    platform: *const hs_platform_info_t,
    db: *mut *mut hs_database_t,
    error: *mut *mut hs_compile_error_t,
) -> i32 {
    hs_compile_multi(&expression, &flags, null(), 1, mode, platform, db, error)
}

#[no_mangle]
pub unsafe extern "C" fn hs_compile_multi(
    expressions: *const *const c_char,
    flags: *const u32,
    ids: *const u32,
    elements: u32,
    mode: u32,
    platform: *const hs_platform_info_t,
    db: *mut *mut hs_database_t,
    error: *mut *mut hs_compile_error_t,
) -> i32 {
    hs_compile_ext_multi(
        expressions,
        flags,
        ids,
        null(),
        elements,
        mode,
        platform,
        db,
        error,
    )
}

#[no_mangle]
pub unsafe extern "C" fn hs_compile_ext_multi(
    expressions: *const *const c_char,
    flags: *const u32,
    ids: *const u32,
    ext: *const *const hs_expr_ext_t,
    elements: u32,
    mode: u32,
    platform: *const hs_platform_info_t,
    db: *mut *mut hs_database_t,
    error: *mut *mut hs_compile_error_t,
) -> i32 {
    let input = Inputs {
        expressions,
        flags,
        ids,
        ext,
        elements,
        lens: None,
    };
    output(db, error, "Invalid parameter: db is NULL", || {
        input.build(mode, platform)
    })
}

#[no_mangle]
pub unsafe extern "C" fn hs_compile_lit(
    expression: *const c_char,
    flags: u32,
    len: usize,
    mode: u32,
    platform: *const hs_platform_info_t,
    db: *mut *mut hs_database_t,
    error: *mut *mut hs_compile_error_t,
) -> i32 {
    hs_compile_lit_multi(
        &expression,
        &flags,
        null(),
        &len,
        1,
        mode,
        platform,
        db,
        error,
    )
}

#[no_mangle]
pub unsafe extern "C" fn hs_compile_lit_multi(
    expressions: *const *const c_char,
    flags: *const u32,
    ids: *const u32,
    lens: *const usize,
    elements: u32,
    mode: u32,
    platform: *const hs_platform_info_t,
    db: *mut *mut hs_database_t,
    error: *mut *mut hs_compile_error_t,
) -> i32 {
    let input = Inputs {
        expressions,
        flags,
        ids,
        ext: null(),
        elements,
        lens: Some(lens),
    };
    output(db, error, "Invalid parameter: db is NULL", || {
        input.build(mode, platform)
    })
}
