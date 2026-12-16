// ABI adapter for the existing LimEx model, reverse and zombie tests.
#pragma once
#define GREY_H
#define COMPILER_H
#define LIMEX_INTERNAL_H
#define NFA_API_H
#define NG_H
#define NG_LIMEX_H
#define NG_UTIL_H
#define UTIL_BYTECODE_PTR_H
#define TARGET_INFO_H
#include "hs_compile.h"
#include "nfa/nfa_api_util.h"
#include "nfa/nfa_internal.h"
#include "util/charreach.h"
#include <array>
#include <map>
#include <memory>
#include <vector>

#define MO_ALIVE 1
#define MO_MATCHES_PENDING 2
enum nfa_zombie_status { NFA_ZOMBIE_NO, NFA_ZOMBIE_ALWAYS_YES };

extern "C" {
void *rust_lx_graph(const char *, unsigned);
void rust_lx_graph_free(void *);
void *rust_lx_reverse(const void *);
void rust_lx_clear(void *);
void rust_lx_insert(void *, size_t, u32);
void rust_lx_predecessors(const void *, size_t, void *, void(*)(void *, size_t));
void *rust_lx_compile(const void *, size_t, u32, u32 *, u32 *, u32 *, bool *, bool *);
void rust_lx_free(void *);
char rust_lx_init(const void *, char *, u64a, bool);
void rust_lx_pack(const void *, const char *, char *);
void rust_lx_expand(const void *, const char *, char *);
bool rust_lx_zombie(const void *, const char *);
bool rust_lx_accept(const void *, const char *, ReportID);
char rust_lx_report(const void *, const char *, bool, u64a, NfaCallback, void *);
char rust_lx_exec(const void *, char *, mq_item *, u32 *, u32, const u8 *, size_t,
                  u64a, size_t, NfaCallback, void *, bool, ReportID);
char rust_lx_backward(const void *, u64a, const u8 *, size_t, const u8 *, size_t,
                      NfaCallback, void *);
}

namespace ue2 {
namespace rust_lx {
struct Grey {};
struct target_t { explicit target_t(const hs_platform_info &) {} target_t() = default; };
inline target_t get_current_target() { return {}; }
struct CompileContext {
    CompileContext(bool, bool, const target_t &, const Grey &g) : grey(g) {}
    Grey grey;
};
struct ReportManager {
    explicit ReportManager(const Grey &) {}
    void setProgramOffset(u32 index, ReportID id) { offsets.at(index) = id; }
    std::array<ReportID, 1> offsets{};
};
struct ParsedExpression {
    ParsedExpression(u32, const char *pat, unsigned flags, u32) : pattern(pat), flags(flags) {}
    std::string pattern;
    unsigned flags;
};
enum { NFA_REV_PREFIX };
using NFAVertex = size_t;
struct NGHolder {
    explicit NGHolder(int) {}
    explicit NGHolder(void *handle): graph(handle,rust_lx_graph_free) {}
    std::shared_ptr<void> graph;
    static constexpr size_t accept = 2;
    struct Reports {
        void *graph;
        size_t vertex;
        void insert(u32 id) { rust_lx_insert(graph, vertex, id); }
    };
    struct Vertex { Reports reports; };
    Vertex operator[](size_t id) { return {{graph.get(), id}}; }
};
struct BuiltExpr { std::unique_ptr<NGHolder> g; };
inline BuiltExpr buildGraph(ReportManager &, const CompileContext &, const ParsedExpression &p) {
    auto *graph = rust_lx_graph(p.pattern.c_str(), p.flags);
    if (!graph) { return {}; }
    return {std::unique_ptr<NGHolder>(new NGHolder(graph))};
}
inline void clearReports(NGHolder &g) { rust_lx_clear(g.graph.get()); }
inline void reverseHolder(const NGHolder &g, NGHolder &rev) {
    rev.graph.reset(rust_lx_reverse(g.graph.get()), rust_lx_graph_free);
}
inline std::vector<NFAVertex> inv_adjacent_vertices_range(size_t v, const NGHolder &g) {
    std::vector<NFAVertex> out;
    rust_lx_predecessors(g.graph.get(), v, &out, [](void *p, size_t id) {
        static_cast<std::vector<NFAVertex> *>(p)->push_back(id);
    });
    return out;
}
template<class T> using bytecode_ptr = std::shared_ptr<T>;
template<class T> bytecode_ptr<T> make_bytecode_ptr(size_t size, size_t align = alignof(T)) {
    auto a = std::align_val_t(std::max(align, alignof(std::max_align_t)));
    auto *ptr = static_cast<T *>(::operator new(size, a));
    return {ptr, [a](T *p) { ::operator delete(p, a); }};
}
struct Program {
    NFA header{};
    void *handle = nullptr;
    ~Program() { if (handle) { rust_lx_free(handle); } }
};
inline bytecode_ptr<NFA> compile(const NGHolder &g, int type, u32 report) {
    constexpr size_t widths[] = {32, 64, 128, 256, 384, 512};
    if (type < LIMEX_NFA_32 || type > LIMEX_NFA_512 || !g.graph) { return {}; }
    auto owner = std::make_shared<Program>();
    auto &nfa = owner->header;
    nfa.type = type;
    bool zombie = false, eod = false;
    owner->handle = rust_lx_compile(g.graph.get(), widths[type - LIMEX_NFA_32], report,
                                    &nfa.scratchStateSize, &nfa.streamStateSize, &nfa.nPositions,
                                    &zombie, &eod);
    if (!owner->handle) { return {}; }
    if (zombie) { nfa.flags |= NFA_ZOMBIE; }
    if (eod) { nfa.flags |= NFA_ACCEPTS_EOD; }
    return {owner, &nfa};
}
inline bytecode_ptr<NFA> constructNFA(const NGHolder &g, const ReportManager *rm,
                                      const std::map<u32,u32> &tops,
                                      const std::map<u32,std::vector<std::vector<CharReach>>> &triggers,
                                      bool, bool, int type, const CompileContext &) {
    if (!tops.empty() || !triggers.empty()) { return {}; }
    return compile(g,type,rm->offsets.at(0));
}
inline bytecode_ptr<NFA> constructReversedNFA(const NGHolder &g, int type, const CompileContext &) {
    return compile(g,type,0);
}
} // namespace rust_lx
using namespace rust_lx;
} // namespace ue2

static inline void *lx_program(const NFA *nfa) {
    return reinterpret_cast<const ue2::rust_lx::Program *>(nfa)->handle;
}
static inline char nfaQueueInitState(const NFA *nfa, mq *q) {
    return rust_lx_init(lx_program(nfa), q->state, q->offset, false);
}
static inline char nfaInitCompressedState(const NFA *nfa, u64a off, char *dest, u8) {
    return rust_lx_init(lx_program(nfa), dest, off, true);
}
static inline char nfaQueueCompressState(const NFA *nfa, const mq *q, s64a) {
    rust_lx_pack(lx_program(nfa), q->state, q->streamState);
    return MO_ALIVE;
}
static inline char nfaExpandState(const NFA *nfa, char *dest, const char *src, u64a, u8) {
    rust_lx_expand(lx_program(nfa), src, dest);
    return MO_ALIVE;
}
static inline char nfaQueueExec(const NFA *nfa, mq *q, s64a end, bool pause = false) {
    return rust_lx_exec(lx_program(nfa), q->state, q->items, &q->cur, q->end,
                        q->buffer, q->length, q->offset, end, q->cb, q->context, pause, 0);
}
static inline char nfaQueueExecToMatch(const NFA *nfa, mq *q, s64a end) {
    return nfaQueueExec(nfa,q,end,true);
}
static inline char nfaQueueExecRose(const NFA *nfa, mq *q, ReportID id) {
    return rust_lx_exec(lx_program(nfa), q->state, q->items, &q->cur, q->end,
                        q->buffer, q->length, q->offset, q->length, nullptr, nullptr, false, id);
}
static inline char nfaInAcceptState(const NFA *nfa, ReportID id, const mq *q) {
    return rust_lx_accept(lx_program(nfa), q->state, id);
}
static inline char nfaReportCurrentMatches(const NFA *nfa, mq *q) {
    return rust_lx_report(lx_program(nfa), q->state, false, q->offset + q->items[q->cur].location,
                          q->cb, q->context);
}
static inline char nfaCheckFinalState(const NFA *nfa, const char *full, const char *,
                                      u64a end, NfaCallback cb, void *ctxt) {
    return rust_lx_report(lx_program(nfa), full, true, end, cb, ctxt);
}
static inline char nfaBlockExecReverse(const NFA *nfa, u64a offset, const u8 *data, size_t len,
                                       const u8 *hist, size_t hlen, NfaCallback cb, void *context) {
    return rust_lx_backward(lx_program(nfa),offset,data,len,hist,hlen,cb,context);
}
static inline nfa_zombie_status nfaGetZombieStatus(const NFA *nfa, const mq *q, s64a) {
    return rust_lx_zombie(lx_program(nfa), q->state) ? NFA_ZOMBIE_ALWAYS_YES : NFA_ZOMBIE_NO;
}
