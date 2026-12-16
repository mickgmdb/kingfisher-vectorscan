#pragma once
#include "util/graph.h"
#include "util/ue2_graph.h"
#include "hs.h"
#include <deque>
#include <string>
#include <unordered_map>
#include <cstdint>
#include <set>
#include <map>
#include <cstring>
#include <array>
#include <memory>
#include <vector>
extern "C" {
using Emit = void (*)(void *,size_t,size_t,const uint64_t *,const uint32_t *,size_t);
bool rn_build(const char *,unsigned,void *,Emit);
void *rn_copy(void *);
void rn_state(void *,size_t,const uint64_t *,const uint32_t *,size_t);
bool rn_reduce(void *,unsigned,void *,Emit);
void rn_split(void *,const size_t *,size_t,void *,void *,Emit);
void rn_components(void *,void *,Emit,void *(*)(void *));
void rn_compress(const char *const *,size_t,void *,void (*)(void *,const unsigned char *,size_t));
}

namespace ue2 {
constexpr size_t N_SPECIALS=4;
enum {NFA_SUFFIX,NFA_PREFIX,SOM_NONE};
struct Grey { bool calcComponents=false; };
inline int get_current_target(){return 0;}
struct CompileContext {
    Grey grey;
    CompileContext(bool,bool,int,Grey gr):grey(gr){}
};
struct ReportManager {explicit ReportManager(const Grey &){}};
struct ParsedExpression {
    const char *expr;
    unsigned flags;
    ParsedExpression(int,const char *s,unsigned f,int):expr(s),flags(f){}
};
struct CharReach {
    std::array<uint64_t,4> words{};
    CharReach()=default;
    explicit CharReach(unsigned c){words.at(c/64)|=uint64_t(1)<<(c%64);}
    unsigned count() const {
        unsigned n=0;
        for(auto w:words)n+=__builtin_popcountll(w);
        return n;
    }
    bool all() const{return count()==256;}
    bool test(unsigned c) const{return words.at(c/64)&(uint64_t(1)<<(c%64));}
    unsigned find_first() const{
        for(unsigned c=0;c<256;++c) if(test(c)) return c;
        return 256;
    }
};
struct VertexProps {
    size_t index;
    CharReach char_reach;
    std::set<uint32_t> reports;
};
struct NGHolder : ue2_graph<NGHolder,VertexProps> {
    int kind;
    vertex_descriptor start,startDs,accept,acceptEod;
    explicit NGHolder(int k=0):kind(k){
        start=add_vertex(*this);
        startDs=add_vertex(*this);
        accept=add_vertex(*this);
        acceptEod=add_vertex(*this);
        add_edge(start,startDs,*this);
        add_edge(startDs,startDs,*this);
        add_edge(accept,acceptEod,*this);
    }
};
using NFAVertex=NGHolder::vertex_descriptor;
template<class T> using flat_set=std::set<T>;
using VertexMap=std::unordered_map<NFAVertex,NFAVertex>;
inline bool is_special(NFAVertex v,const NGHolder &g){return g.id(v)<N_SPECIALS;}
inline size_t proper_out_degree(NFAVertex v,const NGHolder &g){return rg_get(g.handle(),8,g.id(v));}
inline flat_set<NFAVertex> find_vertices_in_cycles(const NGHolder &g){
    flat_set<NFAVertex> result;
    for(auto i:g.data.ids(7))result.insert(g.vertex_by_id(i));
    return result;
}

// Serialize C++ property bundles onto a copy of the Rust topology. The
// compiler passes return fresh topology and an old-to-new vertex map.
inline void *copy_graph(const NGHolder &g){
    void *out=rn_copy(g.handle());
    size_t i=0;
    for(auto v:vertices_range(g)){
        auto &props=g[v];
        std::vector<uint32_t> reports(props.reports.begin(),props.reports.end());
        rn_state(out,i++,props.char_reach.words.data(),reports.data(),reports.size());
    }
    return out;
}
struct Output {
    NGHolder *g;
    std::map<size_t,NFAVertex> ids;
    explicit Output(NGHolder *t):g(t){
        for(auto v:vertices_range(*g)){
            clear_vertex(v,*g);
            if(!is_special(v,*g))remove_vertex(v,*g);
        }
    }
    void map(const NGHolder &old,VertexMap *m){
        if(m)for(auto [i,v]:ids)(*m)[old.vertex_by_id(i)]=v;
    }
};
inline void emit(void *ctx,size_t a,size_t b,const uint64_t *reach,const uint32_t *reports,size_t n){
    auto &out=*static_cast<Output *>(ctx);
    auto &g=*out.g;
    if(b==SIZE_MAX) {
        auto v=a<N_SPECIALS ? g.vertex_by_id(a):add_vertex(g);
        out.ids.emplace(a,v);
        std::copy_n(reach,4,g[v].char_reach.words.data());
        g[v].reports={reports,reports+n};
    }else{
        add_edge(out.ids.at(a),out.ids.at(b),g);
    }
}
struct Built {std::unique_ptr<NGHolder> g;};
inline Built buildGraph(ReportManager &,const CompileContext &,const ParsedExpression &expr){
    Built x{std::make_unique<NGHolder>()};
    Output o(x.g.get());
    if(!rn_build(expr.expr,expr.flags,&o,emit)) x.g.reset();
    return x;
}
inline bool reduce(NGHolder &g,unsigned op){
    auto copy=copy_graph(g);
    Output out(&g);
    return rn_reduce(copy,op,&out,emit);
}
inline bool reduceGraphEquivalences(NGHolder &g,const CompileContext &){return reduce(g,0);}
inline bool mergeCyclicDotStars(NGHolder &g){return reduce(g,1);}
inline void removeRedundancy(NGHolder &g,int){reduce(g,2);}
inline void removeEdgeRedundancy(NGHolder &g,int,const CompileContext &){reduce(g,3);}
inline void splitGraph(const NGHolder &src,const std::vector<NFAVertex> &pivots,NGHolder *lhs,VertexMap *lm,NGHolder *rhs,VertexMap *rm){
    Output l(lhs),r(rhs);
    std::vector<size_t> ids;
    for(auto v:pivots)ids.push_back(src.id(v));
    rn_split(copy_graph(src),ids.data(),ids.size(),&l,&r,emit);
    l.map(src,lm);r.map(src,rm);
}
inline void splitGraph(const NGHolder &src,NFAVertex v,NGHolder *l,VertexMap *lm,NGHolder *r,VertexMap *rm){
    splitGraph(src,std::vector<NFAVertex>{v},l,lm,r,rm);
}
using Components=std::deque<std::unique_ptr<NGHolder>>;
inline Components calcComponents(std::unique_ptr<NGHolder> graph,const Grey &){
    struct Collect { Components parts; std::deque<Output> outputs; } data;
    rn_components(copy_graph(*graph),&data,emit,[](void *ctx)->void *{
        auto &d=*static_cast<Collect *>(ctx);
        d.parts.push_back(std::make_unique<NGHolder>());
        d.outputs.emplace_back(d.parts.back().get());
        return &d.outputs.back();
    });
    return std::move(data.parts);
}
inline void recalcComponents(Components &parts,const Grey &grey){
    Components old;
    parts.swap(old);
    for(auto &g:old) for(auto &p:calcComponents(std::move(g),grey))parts.push_back(std::move(p));
}
struct ue2_literal : std::string {
    ue2_literal(const std::string &s,bool):std::string(s){}
    const std::string &get_string() const{return *this;}
};
inline void compressAndScore(std::set<ue2_literal> &s){
    std::vector<const char *> ptrs;
    for(const auto &x:s)ptrs.push_back(x.c_str());
    std::set<ue2_literal> result;
    rn_compress(ptrs.data(),ptrs.size(),&result,[](void *ctx,const unsigned char *p,size_t n){
        static_cast<std::set<ue2_literal> *>(ctx)->emplace(std::string(reinterpret_cast<const char *>(p),n),false);
    });
    s.swap(result);
}
}
