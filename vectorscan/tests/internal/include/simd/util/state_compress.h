#pragma once
#include "util/simd_utils.h"
extern "C" void state_bits(size_t,void *,const void *,const void *,u32,bool);
#define STATE_OPS(B) \
inline void storecompressed##B(void *d,const void *s,const void *m,u32 n){state_bits(B/8,d,s,m,n,false);} \
inline void loadcompressed##B(void *d,const void *s,const void *m,u32 n){state_bits(B/8,d,s,m,n,true);}
STATE_OPS(32)
STATE_OPS(64)
STATE_OPS(128)
STATE_OPS(256)
STATE_OPS(384)
STATE_OPS(512)
#undef STATE_OPS
