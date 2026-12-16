// Test-only adapter for the original Debug HWLM literal fixtures.
#pragma once
#define GREY_H
#define TARGET_INFO_H
#define FDR_COMPILE_H
#define FDR_COMPILE_INTERNAL_H
#define FDR_ENGINE_DESCRIPTION_H
#define TEDDY_COMPILE_H
#define TEDDY_ENGINE_DESCRIPTION_H
#define HWLM_LITERAL_H

#include "ue2common.h"
#include "hwlm/hwlm.h"
#include "util/bytecode_ptr.h"
#include <cstring>
#include <map>
#include <string>
#include <vector>

struct FDR;
struct RustEntry {
    const char *s;
    const u8 *mask, *compare;
    size_t len, mlen;
    u64a groups;
    u32 id;
    bool caseless, no_runs;
};
extern "C" {
void rust_fdr_compile(const RustEntry *, size_t, u32, void *,
                      void (*)(void *, const u64a *, size_t));
bool rust_fdr_supported(u32);
size_t rust_fdr_size(const FDR *);
}

namespace ue2 {
namespace rust_fdr {
struct Grey {};
struct target_t {};
inline target_t get_current_target() { return {}; }
struct Description {
    u32 id;
    bool isValidOnTarget(const target_t &) const { return rust_fdr_supported(id); }
    u32 getID() const { return id; }
};
using FDREngineDescription = Description;
using TeddyEngineDescription = Description;
inline void getFdrDescriptions(std::vector<Description> *descs) {
    descs->assign({{0}});
}
inline void getTeddyDescriptions(std::vector<Description> *descs) {
    descs->clear();
    for (u32 id = 3; id <= 18; ++id) descs->push_back({id});
}
inline bool getTeddyDescription(u32 id) { return id >= 3 && id <= 18; }

struct hwlmLiteral {
    std::string s;
    bool nocase, noruns;
    u32 id;
    u64a groups;
    std::vector<u8> msk, cmp;
    hwlmLiteral(const std::string &s, bool nocase, bool noruns, u32 id,
                 u64a groups, const std::vector<u8> &msk, const std::vector<u8> &cmp)
        : s(s), nocase(nocase), noruns(noruns), id(id), groups(groups), msk(msk), cmp(cmp) {}
    hwlmLiteral(const std::string &s, bool nocase, u32 id)
        : hwlmLiteral(s, nocase, false, id, HWLM_ALL_GROUPS, {}, {}) {}
};

struct Prototype {
    const std::vector<hwlmLiteral> &lits;
    u32 hint;
};
inline std::unique_ptr<Prototype>
fdrBuildProtoHinted(u32, const std::vector<hwlmLiteral> &lits, bool, u32 hint,
                    const target_t &, const Grey &) {
    return std::unique_ptr<Prototype>(new Prototype{lits, hint});
}
inline std::unique_ptr<Prototype>
fdrBuildProto(u32 type, const std::vector<hwlmLiteral> &lits, bool small,
              const target_t &target, const Grey &grey) {
    return fdrBuildProtoHinted(type, lits, small, 0, target, grey);
}
inline size_t fdrSize(const FDR *p) { return rust_fdr_size(p); }
inline bytecode_ptr<FDR> fdrBuildTable(const Prototype &proto, const Grey &) {
    std::vector<RustEntry> entries;
    for (const auto &lit : proto.lits) {
        entries.push_back({lit.s.data(), lit.msk.data(), lit.cmp.data(),
                           lit.s.size(), lit.msk.size(), lit.groups,
                           lit.id, lit.nocase, lit.noruns});
    }
    bytecode_ptr<FDR> result(nullptr);
    rust_fdr_compile(entries.data(), entries.size(), proto.hint, &result,
        [](void *ctx, const u64a *words, size_t bytes) {
            auto &table = *static_cast<bytecode_ptr<FDR> *>(ctx);
            table = make_bytecode_ptr<FDR>(bytes, 64);
            std::memcpy(table.get(), words, bytes);
        });
    return result;
}
}
using namespace rust_fdr;
}
