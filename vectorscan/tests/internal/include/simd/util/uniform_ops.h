#pragma once
#include "util/simd_utils.h"
#include "util/unaligned.h"
extern "C" {
char testbit_u32(u32,u32);
char testbit_u64a(u64a,u32);
void clearbit_u32(u32 *,u32);
void clearbit_u64a(u64a *,u32);
u8 unaligned_load_u8(const void *);
void unaligned_store_u8(void *,u8);
}
#define UNIFORM(T,L,S) \
inline T load_##T(const void *p){return L(p);} \
inline void store_##T(void *p,T x){S(p,x);}
UNIFORM(u8,unaligned_load_u8,unaligned_store_u8)
UNIFORM(u16,unaligned_load_u16,unaligned_store_u16)
UNIFORM(u32,unaligned_load_u32,unaligned_store_u32)
UNIFORM(u64a,unaligned_load_u64a,unaligned_store_u64a)
UNIFORM(m128,load128,store128)
UNIFORM(m256,load256,store256)
UNIFORM(m512,load512,store512)
#undef UNIFORM
