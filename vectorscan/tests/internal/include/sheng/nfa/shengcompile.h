// Test-only ABI for unit/internal/sheng.cpp. The fixture supplies a raw DFA,
// an alphabet remap and queue operations. The executor and shuffle tables
// live in vectorscan::sheng.
#pragma once
#define SHENGCOMPILE_H
#define RDFA_H
#define UTIL_BYTECODE_PTR_H
#define COMPILE_CONTEXT_H
#define REPORT_MANAGER_H
#define NFA_API_H
#define NFA_API_UTIL_H
#define SHENG_H_
#include "hs_compile.h"
#include "nfa/nfa_internal.h"
#include "nfa/nfa_api_queue.h"
#include <array>
#include <memory>
#include <set>
#include <vector>

#define MO_ALIVE 1
#define MO_MATCHES_PENDING 2

extern "C" {
void *rust_sheng_build(const u8 *, size_t, const u8 *, const u32 *, size_t,
                       u8, u8, u32 *, u32 *);
void rust_sheng_release(void *);
u8 rust_sheng_start(const void *);
char rust_sheng_run(const void *, u8 *, const u8 *, size_t, u64a,
                    NfaCallback, void *, size_t *);
}

namespace ue2 {
namespace rust_sheng {
struct Grey {};
struct target_t { explicit target_t(const hs_platform_info &) {} };
struct CompileContext {
    CompileContext(bool, bool, const target_t &, const Grey &) {}
};
enum { EXTERNAL_CALLBACK, NFA_OUTFIX };
struct Report {
    Report(int, ReportID id) : id(id) {}
    ReportID id;
};
struct ReportManager {
    explicit ReportManager(const Grey &) {}
    ReportID getInternalId(const Report &r) { return r.id; }
    void setProgramOffset(unsigned id, ReportID offset) { offsets.at(id) = offset; }
    std::array<ReportID, 1> offsets{};
};
template<typename T> using flat_set = std::set<T>;
using dstate_id_t = u8;
constexpr int ALPHABET_SIZE = 256;
struct dstate {
    explicit dstate(size_t size) : next(size) {}
    std::vector<dstate_id_t> next;
    u32 daddy, impl_id;
    flat_set<ReportID> reports, reports_eod;
};
struct raw_dfa {
    explicit raw_dfa(int) {}
    dstate_id_t start_anchored, start_floating;
    size_t alpha_size;
    std::vector<dstate> states;
    std::array<u8, ALPHABET_SIZE + 1> alpha_remap{};
};

// The unmodified fixture calls release() without freeing the result. Own
// these instances until test shutdown so that the Rust allocations are freed.
struct Program {
    NFA header{};
    void *handle = nullptr;
    ~Program() { if (handle) { rust_sheng_release(handle); } }
};
template<typename T> struct bytecode_ptr {
    T *pointer;
    T *release() { auto *p = pointer; pointer = nullptr; return p; }
};
inline bytecode_ptr<NFA> compile(raw_dfa &dfa, const ReportManager &manager, u8 width) {
    std::vector<u8> rows;
    std::vector<ReportID> reports;
    for (const auto &s : dfa.states) {
        if (s.next.size() != dfa.alpha_size || s.reports.size() > 1 ||
            !s.reports_eod.empty()) {
            return {};
        }
        rows.insert(rows.end(), s.next.begin(), s.next.end());
        reports.push_back(s.reports.empty() ? ~0U : manager.offsets.at(*s.reports.begin()));
    }
    static std::vector<std::unique_ptr<Program>> engines;
    std::unique_ptr<Program> program(new Program());
    auto &header = program->header;
    program->handle = rust_sheng_build(dfa.alpha_remap.data(), dfa.alpha_size,
                                       rows.data(), reports.data(), reports.size(),
                                       dfa.start_anchored, width, &header.length, &header.nPositions);
    if (!program->handle) { return {}; }
    header.length += sizeof(header);
    header.type = width == 16 ? SHENG_NFA : SHENG_NFA_32;
    header.scratchStateSize = sizeof(u8);
    header.streamStateSize = sizeof(u8);
    engines.push_back(std::move(program));
    return {&header};
}
inline bytecode_ptr<NFA> shengCompile(raw_dfa &dfa, const CompileContext &,
                                      const ReportManager &manager, bool,
                                      std::set<dstate_id_t> * = nullptr) {
    return compile(dfa, manager, 16);
}
inline bytecode_ptr<NFA> sheng32Compile(raw_dfa &dfa, const CompileContext &,
                                        const ReportManager &manager, bool,
                                        std::set<dstate_id_t> * = nullptr) {
    return compile(dfa, manager, 32);
}
} // namespace rust_sheng
using namespace rust_sheng;
} // namespace ue2

static inline const void *sheng_program(const NFA *nfa) {
    return reinterpret_cast<const ue2::rust_sheng::Program *>(nfa)->handle;
}
static inline void nfaQueueInitState(const NFA *nfa, mq *q) {
    *q->state = rust_sheng_start(sheng_program(nfa));
}
static inline void pushQueueAt(mq *q, u32 index, u32 type, s64a loc) {
    q->items[index] = {type, loc, 0};
    q->end = index + 1;
}
static inline char nfaExecSheng_B(const NFA *nfa, u64a offset, const u8 *data,
                                  s64a length, NfaCallback cb, void *ctxt) {
    size_t used;
    auto state = rust_sheng_start(sheng_program(nfa));
    return rust_sheng_run(sheng_program(nfa), &state, data, length, offset, cb, ctxt, &used);
}
static inline char sheng_queue(const NFA *nfa, mq *q, s64a stop, NfaCallback cb) {
    auto &pos = q->items[q->cur].location;
    stop = std::min(stop, q->items[q->end - 1].location);
    while (pos < stop) {
        const auto *input = pos < 0 ? q->history + q->hlength + pos : q->buffer + pos;
        const auto end = pos < 0 ? std::min<s64a>(stop, 0) : stop;
        size_t used;
        const char result = rust_sheng_run(sheng_program(nfa), reinterpret_cast<u8 *>(q->state),
                                           input, end - pos, q->offset + pos, cb, q->context, &used);
        pos += used;
        if (result != MO_ALIVE) { return result; }
    }
    return MO_ALIVE;
}
static inline char nfaExecSheng_Q(const NFA *nfa, mq *q, s64a end) {
    return sheng_queue(nfa, q, end, q->cb);
}
static inline char nfaExecSheng_Q2(const NFA *nfa, mq *q, s64a end) {
    return sheng_queue(nfa, q, end, nullptr);
}
// Both widths use the same one-byte cursor ABI. The program handle
// determines which Rust shuffle implementation runs.
#define nfaExecSheng32_B nfaExecSheng_B
#define nfaExecSheng32_Q nfaExecSheng_Q
#define nfaExecSheng32_Q2 nfaExecSheng_Q2
