// Test-only ABI. All layout and history logic lives in the engine.
#![allow(non_snake_case)]
use super::shufti;
#[allow(unused_imports)]
#[path = "../../src/rust/repeat.rs"]
mod engine;
#[path = "../../src/rust/multibit.rs"]
mod multibit;
use engine::{Control, Layout, Lbr, Match, Model};
use std::{ptr, slice};

#[no_mangle]
unsafe extern "C" fn rust_repeat_layout(
    out: *mut Layout,
    model: Model,
    min: u32,
    max: u32,
    period: u32,
    table: *mut u64,
) {
    let (layout, values) = Layout::build(model, min, max, period);
    out.write(layout);
    if !values.is_empty() {
        ptr::copy_nonoverlapping(values.as_ptr(), table, values.len());
    }
}

// SparseOptimalTest appends the recurrence table directly to its aligned
// RepeatInfo. Ordinary RepeatTest instances have no table.
unsafe fn view<'a>(raw: *const Layout) -> (&'a Layout, &'a [u64]) {
    let layout = &*raw;
    let values = if layout.model == Model::SparseOptimal {
        slice::from_raw_parts(raw.add(1).cast(), layout.patch_size as usize + 1)
    } else {
        &[]
    };
    (layout, values)
}

#[no_mangle]
unsafe extern "C" fn repeatStore(
    layout: *const Layout,
    ctrl: *mut Control,
    buf: *mut u8,
    top: u64,
    alive: i8,
) {
    let (layout, table) = view(layout);
    let len = layout.state_size as usize;
    if alive == 0 {
        ctrl.write(Control::default());
        buf.write_bytes(0, len);
    }
    layout.store(
        &mut *ctrl,
        slice::from_raw_parts_mut(buf, len),
        table,
        top,
        alive != 0,
    );
}

#[no_mangle]
unsafe extern "C" fn repeatLastTop(layout: *const Layout, ctrl: &Control, buf: *const u8) -> u64 {
    let (layout, table) = view(layout);
    layout.last(
        ctrl,
        slice::from_raw_parts(buf, layout.state_size as usize),
        table,
    )
}

#[no_mangle]
unsafe extern "C" fn repeatNextMatch(
    layout: *const Layout,
    ctrl: &Control,
    buf: *const u8,
    offset: u64,
) -> u64 {
    let (layout, table) = view(layout);
    offset
        .checked_add(1)
        .and_then(|query| {
            layout.next_at(
                ctrl,
                slice::from_raw_parts(buf, layout.state_size as usize),
                table,
                query,
            )
        })
        .unwrap_or(0)
}

#[no_mangle]
unsafe extern "C" fn repeatHasMatch(
    layout: *const Layout,
    ctrl: &Control,
    buf: *const u8,
    offset: u64,
) -> Match {
    let (layout, table) = view(layout);
    layout.check(
        ctrl,
        slice::from_raw_parts(buf, layout.state_size as usize),
        table,
        offset,
    )
}

#[no_mangle]
unsafe extern "C" fn processTugTrigger(
    layout: *const Layout,
    ctrl: &Control,
    buf: *const u8,
    offset: u64,
) -> u32 {
    match repeatHasMatch(layout, ctrl, buf, offset) {
        Match::Match if matches!((*layout).model, Model::First | Model::Always) => 3,
        result => result as u32,
    }
}

#[no_mangle]
unsafe extern "C" fn repeatPack(dst: *mut u8, layout: &Layout, ctrl: &Control, offset: u64) {
    let len = layout.packed_size as usize;
    dst.write_bytes(0, len);
    layout.pack(ctrl, offset, slice::from_raw_parts_mut(dst, len));
}

#[no_mangle]
unsafe extern "C" fn repeatUnpack(
    src: *const u8,
    layout: &Layout,
    offset: u64,
    ctrl: *mut Control,
) {
    ctrl.write(layout.unpack(
        offset,
        slice::from_raw_parts(src, layout.packed_size as usize),
    ));
}

// Pull hs_populate_platform into the static test binary.
extern crate vectorscan_capi;
use std::ffi::{c_char, c_void, CStr};

#[no_mangle]
unsafe extern "C" fn rust_lbr_parse(expr: *const c_char) -> *mut Lbr {
    let Ok(pattern) = CStr::from_ptr(expr).to_str() else {
        return ptr::null_mut();
    };
    let Ok(hir) = regex_syntax::ParserBuilder::new()
        .utf8(false)
        .unicode(false)
        .build()
        .parse(pattern)
    else {
        return ptr::null_mut();
    };
    Lbr::from_hir(&hir, 1).map_or(ptr::null_mut(), |lbr| Box::into_raw(Box::new(lbr)))
}
#[no_mangle]
unsafe extern "C" fn rust_lbr_free(engine: *mut Lbr) {
    drop(Box::from_raw(engine))
}
#[no_mangle]
extern "C" fn rust_lbr_stream_size(engine: &Lbr) -> usize {
    engine.stream_size()
}
#[no_mangle]
extern "C" fn rust_lbr_reset(engine: &mut Lbr, offset: u64) {
    engine.reset(offset)
}
#[no_mangle]
unsafe extern "C" fn rust_lbr_init(engine: &Lbr, offset: u64, stream: *mut u8) -> i8 {
    let mut fresh = engine.clone();
    fresh.reset(offset);
    let size = fresh.stream_size();
    stream.write_bytes(0, size);
    (fresh.trigger() && fresh.compress(slice::from_raw_parts_mut(stream, size))) as i8
}

type Callback = unsafe extern "C" fn(u64, u64, u32, *mut c_void) -> i32;
#[repr(C)]
struct Item {
    kind: u32,
    location: i64,
    som: u64,
}
#[no_mangle]
unsafe extern "C" fn rust_lbr_exec(
    engine: &mut Lbr,
    items: *const Item,
    cur: &mut u32,
    count: u32,
    buffer: *const u8,
    length: usize,
    base: u64,
    end: u64,
    callback: Callback,
    report: u32,
    context: *mut c_void,
    pause: bool,
) -> i8 {
    let items = slice::from_raw_parts(items, count as usize);
    let data = slice::from_raw_parts(buffer, length);
    while let Some(item) = items.get(*cur as usize) {
        let from = (engine.offset() - base) as usize;
        let Ok(location) = u64::try_from(item.location) else {
            return 0;
        };
        let to = location.min(end) as usize;
        if to > from
            && engine.scan(&data[from..to], |at| {
                pause || callback(0, at, report, context) == 0
            })
        {
            return if pause { 2 } else { 0 };
        }
        if location > end {
            break;
        }
        *cur += 1;
        match item.kind {
            0 => (),                     // MQE_START
            1 => break,                  // MQE_END
            2 if engine.trigger() => (), // MQE_TOP
            _ => return 0,
        }
    }
    1
}
#[no_mangle]
extern "C" fn rust_lbr_accept(engine: &Lbr, report: u32, id: u32) -> i8 {
    (report == id && engine.accepts()) as i8
}
#[no_mangle]
unsafe extern "C" fn rust_lbr_report(
    engine: &Lbr,
    callback: Callback,
    report: u32,
    context: *mut c_void,
) -> i8 {
    if engine.accepts() {
        callback(0, engine.offset(), report, context) as i8
    } else {
        0
    }
}
