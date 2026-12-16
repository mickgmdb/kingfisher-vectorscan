#pragma once
#include "util/bitutils.h"
extern "C" u32 packed_extract(size_t,const void *,const void *,const void *);
inline u32 packedExtract128(m128 x,m128 p,m128 c) {return packed_extract(16,&x,&p,&c);}
inline u32 packedExtract256(m256 x,m256 p,m256 c) {return packed_extract(32,&x,&p,&c);}
inline u32 packedExtract512(m512 x,m512 p,m512 c) {return packed_extract(64,&x,&p,&c);}
