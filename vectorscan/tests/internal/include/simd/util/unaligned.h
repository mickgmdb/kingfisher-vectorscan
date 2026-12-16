#pragma once
#include "ue2common.h"
extern "C" {
u16 unaligned_load_u16(const void *);
u32 unaligned_load_u32(const void *);
u64a unaligned_load_u64a(const void *);
void unaligned_store_u16(void *, u16);
void unaligned_store_u32(void *, u32);
void unaligned_store_u64a(void *, u64a);
}
