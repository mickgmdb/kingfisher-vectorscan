// The fixture sees the original platform ABI types. Operations that would
// normally be inline in this header are forwarded to Rust.
#pragma once
#include "util/simd_types.h"
#include <cstdint>

enum class Op : uint8_t {
    Load, Store, Fill, And, Or, Xor, Not, AndNot, Diff, Diff32, Diff64,
    Test, Set, Clear, ShiftBytes, Shift32, Shift64, Max, Min, AddSat, Sub,
    Mask, Equal, Shuffle, Align, Nonzero, Low64, Fill32, Shift128, Fill128,
};
extern "C" uint64_t rust_vector(size_t n, Op op, const void *a = nullptr,
                                const void *b = nullptr, void *out = nullptr,
                                int32_t arg = 0);

template<typename V>
inline V vector_result(Op op, const void *a = nullptr, const void *b = nullptr, int arg = 0) {
    V result;
    rust_vector(sizeof(V), op, a, b, &result, arg);
    return result;
}

#define VEC_IMPL(B, V) \
inline V zeroes##B() { return vector_result<V>(Op::Fill); } \
inline V ones##B() { return vector_result<V>(Op::Fill, nullptr, nullptr, 255); } \
inline V and##B(V a,V b) { return vector_result<V>(Op::And,&a,&b); } \
inline V or##B(V a,V b) { return vector_result<V>(Op::Or,&a,&b); } \
inline V xor##B(V a,V b) { return vector_result<V>(Op::Xor,&a,&b); } \
inline V not##B(V a) { return vector_result<V>(Op::Not,&a); } \
inline V andnot##B(V a,V b) { return vector_result<V>(Op::AndNot,&a,&b); } \
inline u32 diff##B(V a,V b) { return rust_vector(sizeof(V),Op::Diff,&a,&b); } \
inline u32 diffrich##B(V a,V b) { return rust_vector(sizeof(V),Op::Diff32,&a,&b); } \
inline u32 diffrich64_##B(V a,V b) { return rust_vector(sizeof(V),Op::Diff64,&a,&b); } \
inline bool isnonzero##B(V a) { return rust_vector(sizeof(V),Op::Nonzero,&a); } \
inline bool testbit##B(V a,unsigned i) { return rust_vector(sizeof(V),Op::Test,&a,nullptr,nullptr,i); } \
inline void setbit##B(V *a,unsigned i) { rust_vector(sizeof(V),Op::Set,a,nullptr,a,i); } \
inline void clearbit##B(V *a,unsigned i) { rust_vector(sizeof(V),Op::Clear,a,nullptr,a,i); } \
inline V loadbytes##B(const void *p, int n) { return vector_result<V>(Op::Load,p,nullptr,n); } \
inline V load##B(const void *p) { return loadbytes##B(p,sizeof(V)); } \
inline V loadu##B(const void *p) { return load##B(p); } \
inline void storebytes##B(void *p,V a,int n) { rust_vector(sizeof(V),Op::Store,&a,nullptr,p,n); } \
inline void store##B(void *p,V a) { storebytes##B(p,a,sizeof(V)); } \
inline void storeu##B(void *p,V a) { store##B(p,a); } \
inline V lshift64_m##B(V a,int n) { return vector_result<V>(Op::Shift64,&a,nullptr,n); }

VEC_IMPL(128, m128)
VEC_IMPL(256, m256)
VEC_IMPL(384, m384)
VEC_IMPL(512, m512)
#undef VEC_IMPL

inline u64a movq(m128 a) { return rust_vector(16,Op::Low64,&a); }
inline u16 movemask128(m128 a) { return rust_vector(16,Op::Mask,&a); }
inline m128 set1_16x8(int x) { return vector_result<m128>(Op::Fill,nullptr,nullptr,x); }
inline m128 set1_4x32(int x) { return vector_result<m128>(Op::Fill32,nullptr,nullptr,x); }
inline m256 set1_32x8(int x) { return vector_result<m256>(Op::Fill,nullptr,nullptr,x); }
inline m256 set1_2x128(m128 x) { return vector_result<m256>(Op::Fill128, &x); }
inline m128 set2x64(u64a hi, u64a lo) { u64a pair[] = {lo,hi}; return loadu128(pair); }
inline m128 load_m128_from_u64a(const u64a *p) { return loadbytes128(p,8); }
inline m128 variable_byte_shift_m128(m128 a,int n) { return vector_result<m128>(Op::ShiftBytes,&a,nullptr,n); }
inline m128 lshiftbyte_m128(m128 a,int n) { return variable_byte_shift_m128(a,n); }
inline m128 rshiftbyte_m128(m128 a,int n) { return variable_byte_shift_m128(a,-n); }
inline m128 max_u8_m128(m128 a,m128 b) { return vector_result<m128>(Op::Max,&a,&b); }
inline m128 min_u8_m128(m128 a,m128 b) { return vector_result<m128>(Op::Min,&a,&b); }
inline m128 sadd_u8_m128(m128 a,m128 b) { return vector_result<m128>(Op::AddSat,&a,&b); }
inline m128 sub_u8_m128(m128 a,m128 b) { return vector_result<m128>(Op::Sub,&a,&b); }
inline m128 pshufb_m128(m128 a,m128 b) { return vector_result<m128>(Op::Shuffle,&a,&b); }
inline m128 palignr(m128 a,m128 b,int n) { return vector_result<m128>(Op::Align,&b,&a,n); }
