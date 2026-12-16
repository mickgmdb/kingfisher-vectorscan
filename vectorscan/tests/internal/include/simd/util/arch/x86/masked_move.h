#pragma once
#include "util/simd_utils.h"
inline m256 masked_move256_len(const u8 *p, size_t n) {
    return loadbytes256(p, n);
}
