//! C ABI for the original FDR bytecode relocation and group matching tests.
use std::ffi::c_void;
use vectorscan::table::{self, Entry, Table};

#[repr(C)]
struct Input {
    bytes: *const u8,
    mask: *const u8,
    cmp: *const u8,
    len: usize,
    mask_len: usize,
    groups: u64,
    id: u32,
    caseless: bool,
    no_runs: bool,
}

unsafe fn bytes<'a>(p: *const u8, n: usize) -> &'a [u8] {
    if n == 0 {
        &[]
    } else {
        std::slice::from_raw_parts(p, n)
    }
}

#[no_mangle]
extern "C" fn rust_fdr_supported(id: u32) -> bool {
    #[cfg(target_arch = "x86_64")]
    if (3..=10).contains(&id) {
        return std::arch::is_x86_feature_detected!("avx2");
    }
    matches!(id, 0 | 11..=18)
}

#[no_mangle]
unsafe extern "C" fn rust_fdr_compile(
    p: *const Input,
    n: usize,
    hint: u32,
    ctx: *mut c_void,
    save: extern "C" fn(*mut c_void, *const u64, usize),
) {
    let entries = std::slice::from_raw_parts(p, n)
        .iter()
        .map(|r| Entry {
            bytes: bytes(r.bytes, r.len),
            mask: bytes(r.mask, r.mask_len),
            compare: bytes(r.cmp, r.mask_len),
            groups: r.groups,
            id: r.id,
            caseless: r.caseless,
            no_runs: r.no_runs,
        })
        .collect::<Vec<_>>();
    if let Some(table) = table::compile(hint, &entries) {
        save(ctx, table.as_ptr(), table.len() * 8);
    }
}

#[no_mangle]
unsafe extern "C" fn rust_fdr_size(p: *const u64) -> usize {
    (*p as usize) * 8
}

type Callback = extern "C" fn(usize, u32, *mut c_void) -> u64;

#[no_mangle]
unsafe extern "C" fn fdrExec(
    p: *const u64,
    data: *const u8,
    n: usize,
    start: usize,
    cb: Callback,
    ctx: *mut c_void,
    groups: u64,
) -> i32 {
    fdrExecStreaming(p, std::ptr::null(), 0, data, n, start, cb, ctx, groups)
}

#[no_mangle]
unsafe extern "C" fn fdrExecStreaming(
    p: *const u64,
    history: *const u8,
    hlen: usize,
    data: *const u8,
    n: usize,
    start: usize,
    cb: Callback,
    ctx: *mut c_void,
    groups: u64,
) -> i32 {
    let words = std::slice::from_raw_parts(p, *p as usize);
    let Some(table) = Table::from_words(words) else {
        return 2;
    };
    table.scan(
        bytes(history, hlen),
        bytes(data, n),
        start,
        groups,
        |end, id| cb(end, id, ctx),
    ) as i32
}
