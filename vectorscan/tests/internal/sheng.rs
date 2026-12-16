//! Test-only C ABI for the original Sheng raw DFA and message queue.
use std::{ffi::c_void, ptr, slice};
use vectorscan::sheng::Sheng;

#[no_mangle]
unsafe extern "C" fn rust_sheng_build(
    remap: &[u8; 256],
    alpha: usize,
    rows: *const u8,
    reports: *const u32,
    count: usize,
    start: u8,
    width: u8,
    bytes: &mut u32,
    positions: &mut u32,
) -> *mut Sheng {
    let ids = slice::from_raw_parts(reports, count);
    let reports = ids
        .iter()
        .map(|&id| {
            if id == u32::MAX {
                Box::default()
            } else {
                vec![id].into_boxed_slice()
            }
        })
        .collect();
    let rows = slice::from_raw_parts(rows, count * alpha);
    let Some(dfa) = Sheng::from_raw(remap, alpha, rows, reports, start, width) else {
        return ptr::null_mut();
    };
    *bytes = dfa.bytes() as u32;
    *positions = dfa.states() as u32;
    Box::into_raw(Box::new(dfa))
}

#[no_mangle]
unsafe extern "C" fn rust_sheng_release(engine: *mut Sheng) {
    drop(Box::from_raw(engine));
}

#[no_mangle]
extern "C" fn rust_sheng_start(engine: &Sheng) -> u8 {
    engine.start()
}

type Callback = extern "C" fn(u64, u64, u32, *mut c_void) -> i32;

#[no_mangle]
unsafe extern "C" fn rust_sheng_run(
    engine: &Sheng,
    state: &mut u8,
    input: *const u8,
    len: usize,
    offset: u64,
    cb: Option<Callback>,
    context: *mut c_void,
    used: &mut usize,
) -> i8 {
    let (n, stop) = engine.run(state, slice::from_raw_parts(input, len), |id, pos| {
        cb.map_or(true, |report| {
            report(0, offset.wrapping_add(pos as u64), id, context) == 0
        })
    });
    *used = n;
    if !stop {
        1
    } else if cb.is_none() {
        2
    } else {
        0
    }
}
