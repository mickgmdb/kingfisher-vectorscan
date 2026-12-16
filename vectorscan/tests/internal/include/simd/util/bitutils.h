#pragma once
#include "util/simd_utils.h"
extern "C" {
u32 pext32(u32,u32);
u64a pext64(u64a,u64a);
u32 pdep32(u32,u32);
u64a pdep64(u64a,u64a);
u32 clz32(u32);
u32 clz64(u64a);
u32 ctz32(u32);
u32 ctz64(u64a);
u32 rank_in_mask32(u32,u32);
u32 rank_in_mask64(u64a,u32);
u32 findAndClearLSB_32(u32 *);
u32 findAndClearLSB_64(u64a *);
u32 findAndClearMSB_32(u32 *);
u32 findAndClearMSB_64(u64a *);
char bf64_set(u64a *,u32);
void bf64_unset(u64a *,u32);
u32 bf64_iterate(u64a,u32);
void mask128(const void *,const void *,void *,bool);
}
inline u32 compress32(u32 x,u32 m){ return pext32(x,m); }
inline u64a compress64(u64a x,u64a m){ return pext64(x,m); }
inline u32 expand32(u32 x,u32 m){ return pdep32(x,m); }
inline u64a expand64(u64a x,u64a m){ return pdep64(x,m); }
inline m128 compress128(m128 x,m128 m){ m128 out; mask128(&x,&m,&out,false); return out; }
inline m128 expand128(m128 x,m128 m){ m128 out; mask128(&x,&m,&out,true); return out; }
inline m128 set1_2x64(u64a x){ return set2x64(x,x); }
