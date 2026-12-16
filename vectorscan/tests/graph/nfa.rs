use super::{ABSENT, G};
use std::collections::BTreeSet;
use std::ffi::{c_char, CStr};
use vectorscan::graph::{self, Nfa, State};
type Output = extern "C" fn(*mut std::ffi::c_void, usize, usize, *const u64, *const u32, usize);
type Context = *mut std::ffi::c_void;

fn send(
    g: &Nfa,
    out: Context,
    emit: Output,
    ids: Option<&std::collections::BTreeMap<usize, usize>>,
) {
    let mut old = vec![0; g.vertex_count()];
    if let Some(map) = ids {
        for (&a, &b) in map {
            old[b] = a;
        }
    }
    for (i, v) in g.vertices().enumerate() {
        let state = g.vertex(v).unwrap();
        let reports = state.reports.iter().copied().collect::<Vec<_>>();
        emit(
            out,
            if ids.is_some() { old[i] } else { v },
            ABSENT,
            state.reach.as_ptr(),
            reports.as_ptr(),
            reports.len(),
        );
    }
    for e in g.edges() {
        let (s, t) = g.endpoints(e).unwrap();
        let id = |v| if ids.is_some() { old[v] } else { v };
        emit(out, id(s), id(t), std::ptr::null(), std::ptr::null(), 0);
    }
}
#[no_mangle]
pub unsafe extern "C" fn rn_build(
    expr: *const c_char,
    flags: u32,
    ctx: Context,
    emit: Output,
) -> bool {
    let s = CStr::from_ptr(expr).to_str().unwrap();
    let Ok(graph) = graph::build::build(s, vectorscan::Flag::from_bits_retain(flags)) else {
        return false;
    };
    send(&graph, ctx, emit, None);
    true
}
#[no_mangle]
pub extern "C" fn rn_copy(src: &G) -> *mut Nfa {
    let mut graph = Nfa::default();
    for _ in src.vertices() {
        graph.add_vertex(State::default());
    }
    for e in src.edges() {
        let (a, b) = src.endpoints(e).unwrap();
        graph.add_edge(a, b, ());
    }
    Box::into_raw(Box::new(graph))
}
#[no_mangle]
pub unsafe extern "C" fn rn_state(
    g: &mut Nfa,
    id: usize,
    reach: *const [u64; 4],
    reports: *const u32,
    n: usize,
) {
    let state = g.vertex_mut(id).unwrap();
    state.reach = *reach;
    if n > 0 {
        state.reports.extend(std::slice::from_raw_parts(reports, n));
    }
}
#[no_mangle]
pub unsafe extern "C" fn rn_reduce(g: *mut Nfa, kind: u32, ctx: Context, emit: Output) -> bool {
    let mut g = Box::from_raw(g);
    let ret = match kind {
        0 => g.reduce_equivalences(),
        1 => g.merge_dot_stars(),
        2 => {
            g.remove_redundancy();
            true
        }
        3 => {
            g.remove_edge_redundancy();
            true
        }
        _ => unreachable!(),
    };
    send(&g, ctx, emit, None);
    ret
}
#[no_mangle]
pub unsafe extern "C" fn rn_components(
    g: *mut Nfa,
    ctx: Context,
    emit: Output,
    begin: extern "C" fn(Context) -> Context,
) {
    for sub in Box::from_raw(g).components() {
        send(&sub, begin(ctx), emit, None);
    }
}
#[no_mangle]
pub unsafe extern "C" fn rn_split(
    g: *mut Nfa,
    pivots: *const usize,
    n: usize,
    lhs: Context,
    rhs: Context,
    emit: Output,
) {
    let pivots = std::slice::from_raw_parts(pivots, n)
        .iter()
        .copied()
        .collect();
    let parts = Box::from_raw(g).split(&pivots);
    for (ctx, (g, ids)) in [lhs, rhs].into_iter().zip(parts) {
        send(&g, ctx, emit, Some(&ids));
    }
}
#[no_mangle]
pub unsafe extern "C" fn rn_compress(
    lits: *const *const c_char,
    n: usize,
    ctx: Context,
    emit: extern "C" fn(Context, *const u8, usize),
) {
    let mut set = std::slice::from_raw_parts(lits, n)
        .iter()
        .map(|&s| CStr::from_ptr(s).to_bytes().to_vec())
        .collect::<BTreeSet<_>>();
    graph::compress_literals(&mut set);
    for s in set {
        emit(ctx, s.as_ptr(), s.len());
    }
}
