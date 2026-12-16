// Bind the original bitfield template API to an opaque Rust allocation.
#pragma once
#include "ue2common.h"
#include <functional>
#include <utility>

struct Field;
extern "C" {
Field *field_new(size_t);
Field *field_copy(const Field *);
void field_drop(Field *);
void field_set(Field *, size_t, bool);
void field_range(Field *, size_t, size_t);
void field_flip(Field *);
void field_clear(Field *);
size_t field_count(const Field *);
bool field_test(const Field *, size_t);
size_t field_next(const Field *, size_t);
size_t field_last(const Field *);
size_t field_nth(const Field *, size_t);
size_t field_hash(const Field *);
int field_compare(const Field *, const Field *);
void field_op(Field *, const Field *, unsigned char);
}

namespace ue2 {
template<size_t N>
class RustField {
protected:
    Field *ptr;
public:
    static constexpr size_t npos = N;
    static constexpr size_t size() { return N; }
    RustField() : ptr(field_new(N)) {}
    RustField(const RustField &other) : ptr(field_copy(other.ptr)) {}
    RustField &operator=(RustField other) {
        std::swap(ptr, other.ptr);
        return *this;
    }
    ~RustField() { field_drop(ptr); }
    void set() { setall(); }
    void set(size_t i) { field_set(ptr, i, true); }
    void set_range(size_t i, size_t j) { field_range(ptr, i, j); }
    void setall() { set_range(0, N-1); }
    void clear() { field_clear(ptr); }
    void clear(size_t i) { field_set(ptr, i, false); }
    void flip() { field_flip(ptr); }
    void flip(size_t i) { field_set(ptr, i, !test(i)); }
    size_t count() const { return field_count(ptr); }
    bool none() const { return count() == 0; }
    bool all() const { return count() == N; }
    bool test(size_t i) const { return field_test(ptr, i); }
    size_t find_first() const { return field_next(ptr, 0); }
    size_t find_next(size_t i) const { return field_next(ptr, i+1); }
    size_t find_last() const { return field_last(ptr); }
    size_t find_nth(size_t i) const { return field_nth(ptr, i); }
    size_t hash() const { return field_hash(ptr); }
    bool operator==(const RustField &b) const { return field_compare(ptr,b.ptr) == 0; }
    bool operator!=(const RustField &b) const { return !(*this == b); }
    bool operator<(const RustField &b) const { return field_compare(ptr,b.ptr) < 0; }
    RustField operator~() const { RustField t(*this); t.flip(); return t; }
    RustField &operator&=(const RustField &b) {
        if (this != &b) field_op(ptr,b.ptr,'&');
        return *this;
    }
    RustField &operator|=(const RustField &b) {
        if (this != &b) field_op(ptr,b.ptr,'|');
        return *this;
    }
    RustField &operator^=(const RustField &b) {
        if (this == &b) clear(); else field_op(ptr,b.ptr,'^');
        return *this;
    }
    friend RustField operator&(RustField a,const RustField &b) { a &= b; return a; }
    friend RustField operator|(RustField a,const RustField &b) { a |= b; return a; }
    friend RustField operator^(RustField a,const RustField &b) { a ^= b; return a; }
};

template<size_t N> using bitfield = RustField<N>;
} // namespace ue2

namespace std {
template<size_t N> struct hash<ue2::RustField<N>> {
    size_t operator()(const ue2::RustField<N> &f) const { return f.hash(); }
};
}
