// Keep ownership of a Rust Noodle table in the original GoogleTest fixture.
#pragma once
#define HWLM_LITERAL_H
#include "ue2common.h"
#include <memory>
#include <string>

struct noodTable;
extern "C" {
noodTable *rust_noodle_build(const char *, size_t, bool, u32);
void rust_noodle_drop(noodTable *);
}

namespace ue2 {
struct RustNoodleInput {
    const std::string s;
    bool nocase;
    u32 id;
    RustNoodleInput(const std::string &s, bool nc, u32 id)
        : s(s), nocase(nc), id(id) {}
};
using hwlmLiteral = RustNoodleInput;
inline auto noodBuildTable(const hwlmLiteral &lit) {
    return std::unique_ptr<noodTable, decltype(&rust_noodle_drop)>(
        rust_noodle_build(lit.s.data(), lit.s.size(), lit.nocase, lit.id),
        rust_noodle_drop);
}
}
