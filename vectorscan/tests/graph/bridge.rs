//! Test-only entry points. The fixture adapter owns C++ property objects.
//! Rust owns vertices, edges, adjacency, traversal and graph algorithms.
#![allow(dead_code)]
mod nfa;
use vectorscan::graph::{Depth, Graph};
type G = Graph<(), ()>;
const ABSENT: usize = usize::MAX;

#[no_mangle]
pub extern "C" fn rg_new() -> *mut G {
    Box::into_raw(Box::<G>::default())
}
#[no_mangle]
pub unsafe extern "C" fn rg_free(g: *mut G) {
    drop(Box::from_raw(g))
}
#[no_mangle]
pub extern "C" fn rg_vertex(g: &mut G) -> usize {
    g.add_vertex(())
}
#[no_mangle]
pub extern "C" fn rg_edge(g: &mut G, s: usize, t: usize) -> usize {
    g.add_edge(s, t, ()).unwrap()
}
#[no_mangle]
pub extern "C" fn rg_remove(g: &mut G, kind: u32, id: usize) {
    match kind {
        0 => {
            g.remove_vertex(id);
        }
        1 => {
            g.remove_edge(id);
        }
        2 => g.clear_out(id),
        3 => g.clear_in(id),
        _ => unreachable!(),
    }
}
#[no_mangle]
pub extern "C" fn rg_find(g: &G, u: usize, v: usize) -> usize {
    g.find_edge(u, v).unwrap_or(ABSENT)
}
#[no_mangle]
pub extern "C" fn rg_get(g: &G, kind: u32, id: usize) -> usize {
    match kind {
        0 => g.vertex_count(),
        1 => g.edge_count(),
        2 => g.outgoing(id).len(),
        3 => g.incoming(id).len(),
        4 => g.endpoints(id).unwrap().0,
        5 => g.endpoints(id).unwrap().1,
        6 => g.has_parallel_edge() as usize,
        7 => g.cyclic_vertices(id != 0).is_empty() as usize,
        8 => g.successors(id).filter(|&t| t != id).count(),
        9 => g.predecessors(id).filter(|&s| s != id).count(),
        _ => unreachable!(),
    }
}
#[no_mangle]
pub unsafe extern "C" fn rg_ids(g: &G, kind: u32, v: usize, dest: *mut usize) -> usize {
    let mut n = 0;
    let mut emit = |i| {
        dest.add(n).write(i);
        n += 1;
    };
    match kind {
        0 => g.vertices().for_each(&mut emit),
        1 => g.edges().for_each(&mut emit),
        2 => g.outgoing(v).iter().copied().for_each(&mut emit),
        3 => g.incoming(v).iter().copied().for_each(&mut emit),
        4 => g.successors(v).for_each(&mut emit),
        5 => g.predecessors(v).for_each(&mut emit),
        6 => g.undirected_edges().for_each(&mut emit),
        7 => g.cyclic_vertices(false).into_iter().for_each(&mut emit),
        _ => unreachable!(),
    }
    n
}

fn decode(v: u32) -> Depth {
    match v {
        n if n == Depth::MAX + 1 => Depth::INFINITY,
        n if n == Depth::MAX + 2 => Depth::UNREACHABLE,
        n => Depth::new(n).unwrap(),
    }
}
#[no_mangle]
pub extern "C" fn rd_op(kind: u32, x: u32, y: i64) -> u32 {
    let result = match kind {
        0 => Depth::new(x),
        1 => decode(x).checked_add(decode(y as u32)),
        2 => decode(x).checked_sub(decode(y as u32)),
        3 => decode(x).shift(y),
        4 => return decode(x).finite().unwrap_or(u32::MAX),
        _ => unreachable!(),
    };
    match result {
        None => u32::MAX,
        Some(Depth::INFINITY) => Depth::MAX + 1,
        Some(Depth::UNREACHABLE) => Depth::MAX + 2,
        Some(n) => n.finite().unwrap(),
    }
}
