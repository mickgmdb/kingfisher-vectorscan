//! C interface to Vectorscan in Rust. See the public hs_common.h,
//! hs_compile.h and hs_runtime.h headers for each caller's obligations.
//!
//! # Safety
//! All pointers must be valid for the durations and sizes specified by
//! those headers. On callbacks the database must remain alive and no stream
//! may be concurrently mutated or freed. Callbacks must not unwind.
#![allow(non_camel_case_types, clippy::missing_safety_doc)]

mod alloc;
mod compile;
mod database;
mod runtime;
mod types;
pub use alloc::*;
use alloc::{misc_alloc, misc_free};
pub use compile::*;
use database::make_database;
pub use database::*;
pub use runtime::*;
use std::ffi::{c_char, c_void};
pub use types::*;

#[no_mangle]
pub extern "C" fn hs_version() -> *const c_char {
    c"5.4.13 Rust ".as_ptr()
}

#[no_mangle]
pub extern "C" fn hs_valid_platform() -> i32 {
    // All vector kernels have portable fallbacks.
    HS_SUCCESS
}

fn status(f: impl FnOnce() -> Result<(), i32>) -> i32 {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(Ok(())) => HS_SUCCESS,
        Ok(Err(err)) => err,
        Err(_) => HS_UNKNOWN_ERROR,
    }
}

fn check(ok: bool) -> Result<(), i32> {
    ok.then_some(()).ok_or(HS_INVALID)
}

#[cfg(feature = "chimera")]
mod chimera;
#[cfg(feature = "chimera")]
pub use chimera::*;
