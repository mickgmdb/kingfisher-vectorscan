#pragma once
#include "bridge.h"
#include <boost/graph/properties.hpp>
#include <map>
namespace ue2 {
// View the original Boost property objects through the Rust undirected graph.
template<class G> struct Undirected {
    using V = typename G::vertex_descriptor;
    using E = typename G::edge_descriptor;
    G &original;
    RustGraph graph;
    std::vector<V> vertices;
    std::map<V,size_t> indices;
    std::vector<E> edges;
    std::vector<std::vector<V>> adjacent;
    explicit Undirected(G &g) : original(g) {
        RustGraph src;
        for(auto v:vertices_range(g)){
            indices[v]=rg_vertex(src.handle());
            rg_vertex(graph.handle());
            vertices.push_back(v);
        }
        std::vector<E> props;
        for(auto e:edges_range(g)){
            rg_edge(src.handle(),indices.at(source(e,g)),indices.at(target(e,g)));
            props.push_back(e);
        }
        for(auto i:src.ids(6)){
            size_t a=rg_get(src.handle(),4,i), b=rg_get(src.handle(),5,i);
            rg_edge(graph.handle(),a,b);
            edges.push_back(props[i]);
            if(a!=b) {
                rg_edge(graph.handle(),b,a);
                edges.push_back(props[i]);
            }
        }
        adjacent.resize(vertices.size());
        for(size_t i=0;i<vertices.size();++i){
            for(auto v:graph.ids(4,i)) adjacent[i].push_back(vertices[v]);
        }
    }
    template<class K> decltype(auto) operator[](K k) const {return original[k];}
    template<class P,class K> friend decltype(auto) get(P p,Undirected &g,K k){
        return get(p,g.original,k);
    }
    template<class P,class K,class T> friend void put(P p,Undirected &g,K k,T v){
        put(p,g.original,k,v);
    }
    friend size_t num_vertices(const Undirected &g){return rg_get(g.graph.handle(),0,0);}
    friend size_t num_edges(const Undirected &g){return g.graph.ids(6).size();}
    friend size_t out_degree(V v,const Undirected &g){return rg_get(g.graph.handle(),2,g.indices.at(v));}
    friend size_t in_degree(V v,const Undirected &g){return rg_get(g.graph.handle(),3,g.indices.at(v));}
    friend const std::vector<V> &adjacent_vertices_range(V v,const Undirected &g){return g.adjacent[g.indices.at(v)];}
    friend const std::vector<V> &inv_adjacent_vertices_range(V v,const Undirected &g){return g.adjacent[g.indices.at(v)];}
    friend std::pair<E,bool> edge(V v,V w,const Undirected &g){
        auto i=rg_find(g.graph.handle(),g.indices.at(v),g.indices.at(w));
        return {i==SIZE_MAX ? E() : g.edges[i],i!=SIZE_MAX};
    }
};
template<class G> auto make_undirected_graph(G &g){return Undirected<G>(g);}
}
