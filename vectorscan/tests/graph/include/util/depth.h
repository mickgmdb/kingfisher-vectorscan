#pragma once
#include "ue2common.h"
#include <functional>
extern "C" u32 rd_op(u32,u32,int64_t);
namespace ue2 {
struct DepthOverflowError {};
class depth {
    u32 x = 1u<<31;
    static depth decoded(u32 x) {
        if (x == UINT32_MAX) throw DepthOverflowError();
        depth d;
        d.x=x;
        return d;
    }
public:
    depth() = default;
    explicit depth(u32 n) { *this=decoded(rd_op(0,n,0)); }
    static constexpr u32 max_value() { return (1u<<31)-2; }
    static depth infinity() { return decoded(max_value()+1); }
    static depth unreachable() { return depth(); }
    bool is_finite() const { return rd_op(4,x,0)!=UINT32_MAX; }
    bool is_infinite() const { return x==infinity().x; }
    bool is_unreachable() const { return x==unreachable().x; }
    bool is_reachable() const { return !is_unreachable(); }
    operator u32() const {return decoded(rd_op(4,x,0)).x;}
    depth operator+(depth y) const {return decoded(rd_op(1,x,y.x));}
    depth operator-(depth y) const {return decoded(rd_op(2,x,y.x));}
    depth operator+(s32 y) const {return decoded(rd_op(3,x,y));}
    depth operator-(s32 y) const {return decoded(rd_op(3,x,-int64_t(y)));}
    size_t hash() const { return x; }
#define DEPTH_COMPARE(op) \
    bool operator op(depth y) const {return x op y.x;} \
    bool operator op(u64a y) const {return is_finite()? x op y: 1u op 0u;}
    DEPTH_COMPARE(==) DEPTH_COMPARE(!=) DEPTH_COMPARE(<) DEPTH_COMPARE(>)
    DEPTH_COMPARE(<=) DEPTH_COMPARE(>=)
#undef DEPTH_COMPARE
};
}
namespace std {
template<> struct hash<ue2::depth> {
    size_t operator()(ue2::depth d) const {return d.hash();}
};
}
