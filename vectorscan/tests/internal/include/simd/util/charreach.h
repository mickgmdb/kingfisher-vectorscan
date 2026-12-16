#pragma once
#include "util/bitfield.h"
#include <string>
extern "C" {
bool field_alpha(const Field *);
bool field_pair(const Field *);
bool field_bit5(const Field *);
void field_string(const Field *, char *);
}

namespace ue2 {
class RustReach : public RustField<256> {
public:
    RustReach() = default;
    const Field *raw() const { return ptr; }
    explicit RustReach(unsigned char c) { set(c); }
    explicit RustReach(const std::string &s) { for (unsigned char c : s) set(c); }
    RustReach(unsigned char lo, unsigned char hi) { set_range(lo,hi); }
    static RustReach dot() { RustReach r; r.setall(); return r; }
    void set(unsigned char c) { RustField<256>::set(c); }
    void setRange(unsigned char start,unsigned char end) { set_range(start,end); }
    bool isAlpha() const { return field_alpha(ptr); }
    bool isCaselessChar() const { return field_pair(ptr); }
    bool isBit5Insensitive() const { return field_bit5(ptr); }
    std::string to_string() const {
        std::string s(count(), '\0');
        field_string(ptr, s.data());
        return s;
    }
};
using CharReach = RustReach;
}
