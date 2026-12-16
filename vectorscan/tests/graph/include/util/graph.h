#pragma once
#include "bridge.h"
#include "util/graph_range.h"
#include "util/container.h"
#include <boost/graph/graph_concepts.hpp>
#include <set>
namespace ue2 {
// graph_util supplies a Boost adjacency_list. Import the complete graph into
// Rust before asking each query, including loops and parallel edges.
template<class G> RustGraph snapshot(const G &g) {
    RustGraph r;
    for (auto v : vertices_range(g)) { (void)v; rg_vertex(r.handle()); }
    for (auto e : edges_range(g)) rg_edge(r.handle(),source(e,g),target(e,g));
    return r;
}
template<class G> bool has_parallel_edge(const G &g){ return rg_get(snapshot(g).handle(),6,0); }
template<class G> bool is_dag(const G &g,bool ignore=false){return rg_get(snapshot(g).handle(),7,ignore);}
template<class V,class G> bool hasSelfLoop(V v,const G &g){return rg_find(snapshot(g).handle(),v,v)!=SIZE_MAX;}
template<class G,class I> bool anySelfLoop(const G &g,I b,I e){
    for(;b!=e;++b) if (hasSelfLoop(*b,g)) return true;
    return false;
}
template<class V,class G> size_t proper_out_degree(V v,const G &g){return rg_get(snapshot(g).handle(),8,v);}
template<class V,class G> size_t proper_in_degree(V v,const G &g){return rg_get(snapshot(g).handle(),9,v);}
template<class V,class G> bool has_successor(V v,const G &g){return rg_get(snapshot(g).handle(),2,v);}
template<class V,class G> bool has_proper_successor(V v,const G &g){return proper_out_degree(v,g)!=0;}
template<class V,class G> bool isLeafNode(V v,const G &g){return !has_successor(v,g);}
}
