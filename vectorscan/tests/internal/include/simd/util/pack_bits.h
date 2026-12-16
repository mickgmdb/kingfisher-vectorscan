#pragma once
#include "ue2common.h"
extern "C" {
void pack_bits_32(char *,const u32 *,const u32 *,unsigned);
void pack_bits_64(char *,const u64a *,const u32 *,unsigned);
void unpack_bits_32(u32 *,const u8 *,const u32 *,unsigned);
void unpack_bits_64(u64a *,const u8 *,const u32 *,unsigned);
}
