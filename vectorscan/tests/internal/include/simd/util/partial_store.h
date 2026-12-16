#pragma once
#include "ue2common.h"
extern "C" {
void partial_store_u32(void *,u32,u32);
void partial_store_u64a(void *,u64a,u32);
u32 partial_load_u32(const void *,u32);
u64a partial_load_u64a(const void *,u32);
}
