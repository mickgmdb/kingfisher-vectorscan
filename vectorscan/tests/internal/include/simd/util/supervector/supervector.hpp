// Preserve the SuperVector call surface while routing lane operations to Rust.
#pragma once
#include "util/simd_utils.h"
#include <type_traits>

template<size_t N>
struct SuperVector {
    SuperVector() = default;
    template<class T> explicit SuperVector(const T &x) { *this = load(&x); }
    union {
        m128 v128[N/16];
        std::conditional_t<(N>=32),m256,m128> v256[N>=32 ? N/32 : 1];
        std::conditional_t<(N>=64),m512,m128> v512[N>=64 ? N/64 : 1];
        uint8_t u8[N];
        int8_t s8[N];
        uint32_t u32[N/4];
        uint64_t u64[N/8];
    } u;

    static SuperVector Zeroes() { return vector_result<SuperVector>(Op::Fill); }
    static SuperVector Ones() { return vector_result<SuperVector>(Op::Fill,nullptr,nullptr,255); }
    static SuperVector load(const void *p) { return vector_result<SuperVector>(Op::Load,p,nullptr,N); }
    static SuperVector loadu(const void *p) { return load(p); }
    static SuperVector Ones_vshl(int n) { return Ones() << n; }
    static SuperVector Ones_vshr(int n) { return Ones() >> n; }
    static constexpr unsigned mask_width() { return 1; }

    SuperVector eq(SuperVector b) const { return vector_result<SuperVector>(Op::Equal,this,&b); }
    SuperVector operator!=(SuperVector b) const { return !eq(b); }
    SuperVector operator!() const { return vector_result<SuperVector>(Op::Not,this); }
    SuperVector operator&(SuperVector b) const { return vector_result<SuperVector>(Op::And,this,&b); }
    SuperVector operator|(SuperVector b) const { return vector_result<SuperVector>(Op::Or,this,&b); }
    SuperVector operator^(SuperVector b) const { return vector_result<SuperVector>(Op::Xor,this,&b); }
    SuperVector opandnot(SuperVector b) const { return vector_result<SuperVector>(Op::AndNot,this,&b); }
    SuperVector opand(SuperVector b) const { return *this & b; }
    SuperVector opxor(SuperVector b) const { return *this ^ b; }
    uint64_t comparemask() const { return rust_vector(N,Op::Mask,this); }
    uint64_t eqmask(SuperVector b) const { return eq(b).comparemask(); }
    SuperVector operator<<(int n) const { return vector_result<SuperVector>(Op::ShiftBytes,this,nullptr,n); }
    SuperVector operator>>(int n) const { return vector_result<SuperVector>(Op::ShiftBytes,this,nullptr,-n); }
    SuperVector vshl_32(int n) const { return vector_result<SuperVector>(Op::Shift32,this,nullptr,n); }
    SuperVector vshr_32(int n) const { return vshl_32(-n); }
    SuperVector vshl_64(int n) const { return vector_result<SuperVector>(Op::Shift64,this,nullptr,n); }
    SuperVector vshr_64(int n) const { return vshl_64(-n); }
    template<int n> SuperVector vshl_imm() const { return *this << n; }
    template<int n> SuperVector vshr_imm() const { return *this >> n; }
    SuperVector vshl_128(int n) const { return vector_result<SuperVector>(Op::Shift128,this,nullptr,n); }
    SuperVector vshr_128(int n) const { return vshl_128(-n); }
    template<bool = false> SuperVector pshufb(SuperVector indexes) const {
        return vector_result<SuperVector>(Op::Shuffle,this,&indexes);
    }
    SuperVector alignr(SuperVector lower,int n) const {
        return vector_result<SuperVector>(Op::Align,&lower,this,n);
    }
};
