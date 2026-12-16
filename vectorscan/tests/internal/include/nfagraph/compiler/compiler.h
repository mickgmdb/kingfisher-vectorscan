// Test-only type adapter for Vectorscan's original width, pure-repeat
// and findMatches fixtures. All expression operations execute in Rust.
#pragma once
#define COMPILER_H
#define GREY_H
#define NG_H
#define NG_BUILDER_H
#define NG_ASSERTS_H
#define NG_WIDTH_H
#define NG_REPEAT_H
#define NG_UTIL_H
#define NG_FIND_MATCHES_H
#define TARGET_INFO_H
#include "hs_compile.h"
#include "util/depth.h"
#include <memory>
#include <set>
#include <string>

extern "C" {
bool rust_graph_width(const char *, unsigned, u32 *, u32 *);
bool rust_graph_repeat(const char *, unsigned, u32 *, u32 *);
bool rust_graph_matches(const char *, unsigned, const char *, size_t, unsigned,
                        unsigned, bool, void *, void (*)(void *, size_t, size_t));
}

namespace ue2 {
namespace rust_limex {
struct Grey {};
struct ReportManager {
    explicit ReportManager(const Grey &) {}
};
struct Target {};
inline Target get_current_target() { return {}; }
struct CompileContext {
    CompileContext(bool, bool, Target, const Grey &grey) : grey(grey) {}
    Grey grey;
};
struct ParsedExpression {
    ParsedExpression(unsigned, const char *text, unsigned flags, unsigned)
        : source(text), flags(flags) {}
    std::string source;
    unsigned flags;
};
struct NGHolder {
    ParsedExpression expr;
    u32 minWidth, maxWidth;
    bool reports;
};
struct BuiltExpr {
    std::unique_ptr<NGHolder> g;
};
inline BuiltExpr buildGraph(ReportManager &, const CompileContext &,
                            const ParsedExpression &expr) {
    u32 min, max;
    if (!rust_graph_width(expr.source.c_str(), expr.flags, &min, &max)) {
        return {};
    }
    return {std::unique_ptr<NGHolder>(new NGHolder{expr, min, max, true})};
}
inline depth toDepth(u32 n) {
    return n == ~0U ? depth::infinity() : depth(n);
}
inline depth findMinWidth(const NGHolder &g) { return toDepth(g.minWidth); }
inline depth findMaxWidth(const NGHolder &g) { return toDepth(g.maxWidth); }
inline void clearReports(NGHolder &g) { g.reports = false; }
struct PureRepeat {
    struct {
        depth min, max;
    } bounds;
};
inline bool isPureRepeat(const NGHolder &g, PureRepeat &out) {
    u32 min, max;
    if (g.reports || !rust_graph_repeat(g.expr.source.c_str(), g.expr.flags, &min, &max)) {
        return false;
    }
    out.bounds.min = toDepth(min);
    out.bounds.max = toDepth(max);
    return true;
}
using Pairs = std::set<std::pair<size_t, size_t>>;
inline bool findMatches(const NGHolder &g, const ReportManager &, const std::string &input,
                        Pairs &matches, unsigned edit, unsigned hamming, bool notEod, bool utf8) {
    if (utf8 != bool(g.expr.flags & HS_FLAG_UTF8)) {
        return false;
    }
    return rust_graph_matches(g.expr.source.c_str(), g.expr.flags, input.data(), input.size(),
                              edit, hamming, notEod, &matches,
                              [](void *out, size_t from, size_t to) {
                                  static_cast<Pairs *>(out)->emplace(from, to);
                              });
}
} // namespace rust_limex
using namespace rust_limex;
} // namespace ue2
