// Test-only ownership and iterator adapters for the Rust Literal.
#pragma once
#include "util/charreach.h"
#include <memory>
#include <utility>

struct Lit;
struct Cases;
extern "C" {
Lit *lit_new(const char *, size_t, bool);
Lit *lit_copy(const Lit *);
void lit_drop(Lit *);
void lit_append(Lit *, const Lit *);
void lit_push(Lit *, unsigned char, bool);
void lit_reverse(Lit *);
void lit_erase(Lit *, size_t, size_t);
size_t lit_length(const Lit *);
bool lit_equal(const Lit *, const Lit *);
size_t lit_overlap(const Lit *);
bool lit_contains(const Lit *, const Field *);
Cases *lit_cases(const Lit *);
void lit_cases_drop(Cases *);
bool lit_cases_next(Cases *, char *);
}

namespace ue2 {
struct RustLiteral {
    Lit *ptr;
    using const_iterator = size_t;
    RustLiteral() : ptr(lit_new(nullptr, 0, false)) {}
    RustLiteral(const std::string &s, bool nc) : ptr(lit_new(s.data(), s.size(), nc)) {}
    RustLiteral(const RustLiteral &s) : ptr(lit_copy(s.ptr)) {}
    RustLiteral &operator=(RustLiteral s) {
        std::swap(ptr, s.ptr);
        return *this;
    }
    ~RustLiteral() { lit_drop(ptr); }
    void push_back(char c, bool nc) { lit_push(ptr, c, nc); }
    void erase(size_t i, size_t n = std::string::npos) { lit_erase(ptr, i, n); }
    const_iterator begin() const { return 0; }
    const_iterator end() const { return lit_length(ptr); }
    bool operator==(const RustLiteral &other) const { return lit_equal(ptr, other.ptr); }
    bool operator!=(const RustLiteral &other) const { return !(*this == other); }
    friend RustLiteral operator+(RustLiteral a, const RustLiteral &b) {
        lit_append(a.ptr, b.ptr);
        return a;
    }
};
using ue2_literal = RustLiteral;

inline RustLiteral reverse_literal(RustLiteral s) {
    lit_reverse(s.ptr);
    return s;
}

inline size_t maxStringSelfOverlap(const std::string &s, bool nc) {
    return lit_overlap(RustLiteral(s, nc).ptr);
}

inline bool contains(const RustLiteral &s, const CharReach &reach) {
    return lit_contains(s.ptr, reach.raw());
}

struct RustCaseIter {
    std::unique_ptr<Cases, decltype(&lit_cases_drop)> cases;
    std::string text;
    explicit RustCaseIter(const RustLiteral &s)
        : cases(lit_cases(s.ptr), lit_cases_drop), text(s.end(), '\0') { ++*this; }
    const std::string &operator*() const { return text; }
    bool operator!=(const RustCaseIter &other) const { return text != other.text; }
    RustCaseIter &operator++() {
        if (!lit_cases_next(cases.get(), text.data())) text.clear();
        return *this;
    }
};
using case_iter = RustCaseIter;
inline case_iter caseIterateBegin(const RustLiteral &s) { return case_iter(s); }
inline case_iter caseIterateEnd() { return case_iter(RustLiteral()); }
inline std::string dumpString(const RustLiteral &s) { return *caseIterateBegin(s); }
}
