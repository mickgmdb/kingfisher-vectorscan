//! HWLM reports inclusive byte offsets and a zero callback result stops scanning.
use std::ffi::c_void;
use vectorscan::{Literal, Noodle};

struct Table {
    matcher: Noodle,
    id: u32,
}

type Callback = extern "C" fn(usize, u32, *mut c_void) -> u64;

#[no_mangle]
unsafe extern "C" fn rust_noodle_build(
    p: *const u8,
    n: usize,
    nocase: bool,
    id: u32,
) -> *mut Table {
    let literal = Literal::new(std::slice::from_raw_parts(p, n), nocase);
    let Some(matcher) = Noodle::new(&literal) else {
        return std::ptr::null_mut();
    };
    Box::into_raw(Box::new(Table { matcher, id }))
}
#[no_mangle]
unsafe extern "C" fn rust_noodle_drop(table: *mut Table) {
    drop(Box::from_raw(table));
}
#[no_mangle]
unsafe extern "C" fn noodExec(
    table: &Table,
    data: *const u8,
    n: usize,
    start: usize,
    cb: Callback,
    ctx: *mut c_void,
) -> i32 {
    let input = std::slice::from_raw_parts(data, n);
    table
        .matcher
        .scan(input, start, |end| cb(end - 1, table.id, ctx) == 0) as i32
}
#[no_mangle]
unsafe extern "C" fn noodExecStreaming(
    table: &Table,
    hist: *const u8,
    hlen: usize,
    data: *const u8,
    n: usize,
    cb: Callback,
    ctx: *mut c_void,
) -> i32 {
    let history = if hlen != 0 {
        std::slice::from_raw_parts(hist, hlen)
    } else {
        &[]
    };
    let input = if n != 0 {
        std::slice::from_raw_parts(data, n)
    } else {
        &[]
    };
    table
        .matcher
        .scan_stream(history, input, |end| cb(end - 1, table.id, ctx) == 0) as i32
}
