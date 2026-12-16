// Exercise the original masked byte sets on any architecture. These feature
// defines select fixture bodies only, after the host headers have been read.
#pragma once
#include "config.h"
#include "util/arch.h"
#include "util/simd_utils.h"
#include "nfa/vermicelli.hpp"
#include "nfa/vermicellicompile.h"
#include "nfa/trufflecompile.h"
#include <vector>
#include <array>
#ifndef HAVE_SVE
#define HAVE_SVE 1
#endif
#ifndef HAVE_SVE2
#define HAVE_SVE2 1
#endif
#undef CAN_USE_WIDE_TRUFFLE
#define CAN_USE_WIDE_TRUFFLE 1
#include "nfa/truffle.h"

extern "C" {
bool rust_wide_build(const u8 *, u8 *, bool);
void rust_wide_decode(const u8 *, u8 *);
bool rust_wide_pairs(const u8 *, size_t, u8 *, u8 *);
bool rust_wide_mask(u8, u8, u8, u8, u8 *);
const u8 *rust_wide_scan(const void *, const u8 *, const u8 *, bool, bool, bool);
const u8 *rust_wide_double(const m128 *, const u64a *, u8, u8, const u8 *, const u8 *);
}

namespace ue2 {
inline std::array<u8,256> wide_input(const CharReach &chars) {
    std::array<u8,256> out{};
    for (auto i=chars.find_first(); i!=CharReach::npos; i=chars.find_next(i)) out[i]=1;
    return out;
}
inline void truffleBuildMasksWide(const CharReach &chars, u8 *out) {
    rust_wide_build(wide_input(chars).data(), out, true);
}
inline CharReach truffle2crWide(const u8 *mask) {
    std::array<u8,256> data{};
    rust_wide_decode(mask, data.data());
    CharReach chars;
    for (size_t i=0; i<data.size(); ++i) if (data[i]) chars.set(i);
    return chars;
}
inline bool vermicelli16Build(const CharReach &chars, u8 *out) {
    return rust_wide_build(wide_input(chars).data(), out, false);
}
inline bool vermicelliDouble16Build(const flat_set<std::pair<u8,u8>> &pairs,
                                    u8 *chars, u8 *firsts) {
    std::vector<u8> bytes;
    for (const auto &p : pairs) {
        bytes.push_back(p.first);
        bytes.push_back(p.second);
    }
    return rust_wide_pairs(bytes.data(), pairs.size(), chars, firsts);
}
inline bool vermicelliDoubleMasked16Build(char a, char b, char x, char y, u8 *out) {
    return rust_wide_mask(a,b,x,y,out);
}
}
inline const u8 *truffleExecWide(m256 mask, const u8 *p, const u8 *end) {
    return rust_wide_scan(&mask,p,end,true,false,false);
}
inline const u8 *rtruffleExecWide(m256 mask, const u8 *p, const u8 *end) {
    return rust_wide_scan(&mask,p,end,true,true,false);
}
inline const u8 *vermicelli16Exec(m128 m, const u8 *p, const u8 *end) {
    return rust_wide_scan(&m,p,end,false,false,false);
}
inline const u8 *nvermicelli16Exec(m128 m, const u8 *p, const u8 *end) {
    return rust_wide_scan(&m,p,end,false,false,true);
}
inline const u8 *rvermicelli16Exec(m128 m, const u8 *p, const u8 *end) {
    return rust_wide_scan(&m,p,end,false,true,false);
}
inline const u8 *rnvermicelli16Exec(m128 m, const u8 *p, const u8 *end) {
    return rust_wide_scan(&m,p,end,false,true,true);
}
inline const u8 *vermicelliDouble16Exec(m128 m, u64a firsts, const u8 *p, const u8 *end) {
    return rust_wide_double(&m,&firsts,0,0,p,end);
}
inline const u8 *vermicelliDoubleMasked16Exec(m128 m, u8 a, u8 x, const u8 *p, const u8 *end) {
    return rust_wide_double(&m,nullptr,a,x,p,end);
}
