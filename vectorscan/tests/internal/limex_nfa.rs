//! Test-only ABI for unit/internal/limex_nfa.cpp. Keep graph operations,
//! model-dependent state and execution in the Rust engine.
use std::{
    ffi::{c_char, c_void, CStr},
    ptr, slice,
};
use vectorscan::{
    graph::{build, Nfa},
    limex_queue::{reverse_prefix, QueueProgram},
    Flag,
};

type Callback = extern "C" fn(u64, u64, u32, *mut c_void) -> i32;

#[no_mangle]
unsafe extern "C" fn rust_lx_graph(source: *const c_char, flags: u32) -> *mut Nfa {
    let Ok(text) = CStr::from_ptr(source).to_str() else {
        return ptr::null_mut();
    };
    let Ok(graph) = build::build(text, Flag::from_bits_retain(flags)) else {
        return ptr::null_mut();
    };
    Box::into_raw(Box::new(graph))
}

#[no_mangle]
unsafe extern "C" fn rust_lx_graph_free(g: *mut Nfa) {
    drop(Box::from_raw(g));
}

#[no_mangle]
extern "C" fn rust_lx_reverse(g: &Nfa) -> *mut Nfa {
    reverse_prefix(g).map_or(ptr::null_mut(), |rev| Box::into_raw(Box::new(rev)))
}

#[no_mangle]
extern "C" fn rust_lx_clear(g: &mut Nfa) {
    let ids = g.vertices().collect::<Vec<_>>();
    for id in ids {
        g.vertex_mut(id).unwrap().reports.clear();
    }
}

#[no_mangle]
extern "C" fn rust_lx_insert(g: &mut Nfa, pos: usize, id: u32) {
    g.vertex_mut(pos).unwrap().reports.insert(id);
}

#[no_mangle]
extern "C" fn rust_lx_predecessors(
    g: &Nfa,
    pos: usize,
    out: *mut c_void,
    emit: extern "C" fn(*mut c_void, usize),
) {
    for p in g.predecessors(pos) {
        emit(out, p);
    }
}

struct Program {
    nfa: QueueProgram,
    report: u32,
}

#[no_mangle]
extern "C" fn rust_lx_compile(
    graph: &Nfa,
    model: usize,
    report: u32,
    scratch: &mut u32,
    stream: &mut u32,
    positions: &mut u32,
    zombie: &mut bool,
    eod: &mut bool,
) -> *mut Program {
    let Some(nfa) = QueueProgram::compile(graph, model) else {
        return ptr::null_mut();
    };
    *scratch = nfa.scratch_size() as u32;
    *stream = nfa.stream_size() as u32;
    *positions = graph.vertex_count() as u32 - 2;
    *zombie = nfa.has_zombies();
    *eod = nfa.has_eod();
    Box::into_raw(Box::new(Program { nfa, report }))
}

#[no_mangle]
unsafe extern "C" fn rust_lx_free(p: *mut Program) {
    drop(Box::from_raw(p));
}

#[no_mangle]
unsafe extern "C" fn rust_lx_init(
    p: &Program,
    state: *mut u8,
    offset: u64,
    compressed: bool,
) -> i8 {
    let n = if compressed {
        p.nfa.stream_size()
    } else {
        p.nfa.scratch_size()
    };
    let out = slice::from_raw_parts_mut(state, n);
    if compressed {
        p.nfa.initialize(out, offset);
    } else {
        out.fill(0);
    }
    1
}

#[no_mangle]
unsafe extern "C" fn rust_lx_pack(p: &Program, src: *const u8, dest: *mut u8) {
    p.nfa.compress(
        slice::from_raw_parts(src, p.nfa.scratch_size()),
        slice::from_raw_parts_mut(dest, p.nfa.stream_size()),
    );
}

#[no_mangle]
unsafe extern "C" fn rust_lx_expand(p: &Program, src: *const u8, dest: *mut u8) {
    p.nfa.expand(
        slice::from_raw_parts(src, p.nfa.stream_size()),
        slice::from_raw_parts_mut(dest, p.nfa.scratch_size()),
    );
}

#[no_mangle]
unsafe extern "C" fn rust_lx_zombie(p: &Program, src: *const u8) -> bool {
    p.nfa
        .zombie(slice::from_raw_parts(src, p.nfa.scratch_size()))
}

#[no_mangle]
unsafe extern "C" fn rust_lx_accept(p: &Program, state: *const u8, id: u32) -> bool {
    p.nfa.current(
        slice::from_raw_parts(state, p.nfa.scratch_size()),
        false,
        |r| r + p.report == id,
    )
}

#[no_mangle]
unsafe extern "C" fn rust_lx_report(
    p: &Program,
    state: *const u8,
    eod: bool,
    offset: u64,
    cb: Callback,
    context: *mut c_void,
) -> i8 {
    let stop = p.nfa.current(
        slice::from_raw_parts(state, p.nfa.scratch_size()),
        eod,
        |id| cb(0, offset, p.report + id, context) == 0,
    );
    i8::from(!stop)
}

#[repr(C)]
struct Item {
    kind: u32,
    location: i64,
    som: u64,
}

#[no_mangle]
unsafe extern "C" fn rust_lx_exec(
    p: &Program,
    state: *mut u8,
    items: *mut Item,
    cur: &mut u32,
    count: u32,
    data: *const u8,
    len: usize,
    base: u64,
    end: usize,
    callback: Option<Callback>,
    context: *mut c_void,
    pause: bool,
    rose_id: u32,
) -> i8 {
    let pending = 2;
    let nfa = &p.nfa;
    let state = slice::from_raw_parts_mut(state, nfa.scratch_size());
    let data = slice::from_raw_parts(data, len);
    let events = slice::from_raw_parts_mut(items, count as usize);
    while *cur + 1 < count {
        let i = *cur as usize;
        let start = events[i].location as usize;
        if events[i].kind >= 2 {
            nfa.top(state);
        }
        let goal = events[i + 1].location as usize;
        let stop = goal.min(end).min(len);
        if start > stop {
            return 0;
        }
        let (n, halted) = nfa.run(state, data[start..stop].iter().copied(), |r, off| {
            pause
                || callback.is_some_and(|cb| {
                    cb(0, base + (start + off) as u64, p.report + r, context) == 0
                })
        });
        if halted || stop < goal {
            events[i].kind = 0;
            events[i].location = (start + n) as i64;
            return if halted {
                if pause {
                    pending
                } else {
                    0
                }
            } else {
                1
            };
        }
        *cur += 1;
    }
    *cur = count;
    if callback.is_none() && nfa.current(state, false, |id| p.report + id == rose_id) {
        pending
    } else {
        1
    }
}

#[no_mangle]
unsafe extern "C" fn rust_lx_backward(
    p: &Program,
    base: u64,
    buf: *const u8,
    len: usize,
    history: *const u8,
    hlen: usize,
    cb: Callback,
    context: *mut c_void,
) -> i8 {
    let data = slice::from_raw_parts(buf, len);
    let hist = if hlen == 0 {
        &[]
    } else {
        slice::from_raw_parts(history, hlen)
    };
    let mut state = vec![0; p.nfa.scratch_size()];
    p.nfa.initialize(&mut state, 0);
    let (_, stop) = p.nfa.run(
        &mut state,
        data.iter().rev().chain(hist.iter().rev()).copied(),
        |id, n| {
            cb(
                0,
                (base + len as u64).wrapping_sub(n as u64),
                p.report + id,
                context,
            ) == 0
        },
    );
    i8::from(!stop)
}
