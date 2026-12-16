#pragma once
#include "util/multibit.h"
extern "C" {
size_t mmbit_compsize(const u8 *,u32);
char mmbit_compress(const u8 *,u32,u8 *,size_t *,size_t);
char mmbit_decompress(u8 *,u32,const u8 *,size_t *,size_t);
}
