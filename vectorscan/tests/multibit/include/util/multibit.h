#pragma once
#include "ue2common.h"
#define MMB_INVALID 0xffffffffu
#define MMB_MAX_BITS (1U<<31)
#define MMB_FLAT_MAX_BITS 256
#define MAX_SPARSE_ITER_STATES 7
using MMB_TYPE=u64a;
extern "C" {
u32 rust_mmbit_size(u32);
void mmbit_clear(u8 *,u32);
bool mmbit_any(const u8 *,u32);
bool mmbit_any_precise(const u8 *,u32);
bool mmbit_all(const u8 *,u32);
bool mmbit_set(u8 *,u32,u32);
bool mmbit_isset(const u8 *,u32,u32);
void mmbit_unset(u8 *,u32,u32);
void mmbit_unset_range(u8 *,u32,u32,u32);
void mmbit_init_range(u8 *,u32,u32,u32);
u32 mmbit_iterate(const u8 *,u32,u32);
u32 mmbit_iterate_bounded(const u8 *,u32,u32,u32);
u32 mmbit_sparse_iter_state_size(u32);
}
