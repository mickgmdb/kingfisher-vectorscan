// Type adapter for unit/internal/lbr.cpp. The fixture constructs an anchored
// class expression, supplies a single external report and drives the engine
// with a real mq queue. The test executable links only Rust engine code.
#pragma once
#define GREY_H
#define COMPILER_H
#define LBR_H
#define NFA_API_H
#define NFA_API_UTIL_H
#define NFA_INTERNAL_H
#define NG_H
#define NG_LBR_H
#define NG_UTIL_H
#define UTIL_BYTECODE_PTR_H
#define COMPILE_CONTEXT_H
#define TARGET_INFO_H

#include "hs_compile.h"
#include "nfa/nfa_api_queue.h"
#include "util/charreach.h"
#include <array>
#include <iomanip>
#include <memory>
#include <string>
#include <vector>

#define MO_MATCHES_PENDING 2

extern "C" {
void *rust_lbr_parse(const char *);
void rust_lbr_free(void *);
size_t rust_lbr_stream_size(const void *);
void rust_lbr_reset(void *, u64a);
char rust_lbr_init(const void *, u64a, char *);
char rust_lbr_exec(void *, const mq_item *, u32 *, u32, const u8 *, size_t, u64a,
                   u64a, NfaCallback, ReportID, void *, bool);
char rust_lbr_accept(const void *, ReportID, ReportID);
char rust_lbr_report(const void *, NfaCallback, ReportID, void *);
}

struct NFA {
    std::shared_ptr<void> engine;
    ReportID report;
    size_t scratchStateSize;
    size_t streamStateSize;
};

namespace ue2 {
inline void CharReach::set(const std::string &bytes) {
    for (unsigned char c : bytes) { set(c); }
}
struct Grey {};
struct target_t {
    explicit target_t(const hs_platform_info &p) : platform(p) {}
    hs_platform_info platform;
};
struct CompileContext {
    CompileContext(bool, bool, const target_t &, const Grey &g) : grey(g) {}
    const Grey &grey;
};
struct ReportManager {
    explicit ReportManager(const Grey &) {}
    void setProgramOffset(u32 index, ReportID id) { offsets.at(index) = id; }
    std::array<ReportID, 1> offsets{};
};
struct ParsedExpression {
    ParsedExpression(u32, const char *pattern, u32, ReportID id)
        : source(pattern), report(id) {}
    std::string source;
    ReportID report;
};
// An LBR has one accept. Transfer ownership of the Rust program from
// buildGraph to constructLBR when the fixture resolves its report.
struct Graph {
    std::shared_ptr<void> program;
    std::vector<ReportID> reports;
};
struct BuiltExpr { std::unique_ptr<Graph> g; };
inline BuiltExpr buildGraph(ReportManager &, const CompileContext &, const ParsedExpression &p) {
    auto *program = rust_lbr_parse(p.source.c_str());
    if (!program) { return {}; }
    return {std::unique_ptr<Graph>(new Graph{{program, rust_lbr_free}, {p.report}})};
}
inline void clearReports(Graph &g) { g.reports.clear(); }
template<typename T> using bytecode_ptr = std::shared_ptr<T>;
template<typename T> bytecode_ptr<T> make_bytecode_ptr(size_t size, size_t = alignof(T)) {
    return bytecode_ptr<T>(new T[size](), std::default_delete<T[]>());
}
inline bytecode_ptr<NFA> constructLBR(const Graph &g,
                                     const std::vector<std::vector<CharReach>> &triggers,
                                     const CompileContext &, const ReportManager &rm) {
    if (!g.program || triggers.empty() || !g.reports.empty()) { return {}; }
    return bytecode_ptr<NFA>(new NFA{g.program, rm.offsets.at(0), sizeof(void *),
                                     rust_lbr_stream_size(g.program.get())});
}
}

inline void nfaQueueInitState(const NFA *nfa, mq *q) {
    rust_lbr_reset(nfa->engine.get(), q->offset);
}
inline char nfaInitCompressedState(const NFA *nfa, u64a offset, char *stream, char) {
    return rust_lbr_init(nfa->engine.get(), offset, stream);
}
inline char nfaQueueExec(const NFA *nfa, mq *q, u64a end, bool pause = false) {
    return rust_lbr_exec(nfa->engine.get(), q->items, &q->cur, q->end, q->buffer,
                         q->length, q->offset, end, q->cb, nfa->report, q->context, pause);
}
inline char nfaQueueExecToMatch(const NFA *nfa, mq *q, u64a end) {
    return nfaQueueExec(nfa, q, end, true);
}
inline char nfaInAcceptState(const NFA *nfa, ReportID id, const mq *) {
    return rust_lbr_accept(nfa->engine.get(), nfa->report, id);
}
inline char nfaReportCurrentMatches(const NFA *nfa, mq *q) {
    return rust_lbr_report(nfa->engine.get(), q->cb, nfa->report, q->context);
}
