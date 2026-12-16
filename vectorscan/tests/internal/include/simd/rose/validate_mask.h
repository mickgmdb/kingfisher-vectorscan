#pragma once
#include "util/simd_utils.h"
extern "C" int validateMask(u64a,u64a,u64a,u64a,u64a);
extern "C" int rust_validate32(const void *,u32,const void *,const void *,u32);
inline int validateMask32(m256 data,u32 valid,m256 mask,m256 cmp,u32 neg) {
    return rust_validate32(&data,valid,&mask,&cmp,neg);
}
