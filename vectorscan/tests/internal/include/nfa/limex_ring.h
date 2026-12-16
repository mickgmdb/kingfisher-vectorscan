// C++ type adapters for the original unit/internal/repeat.cpp.
// All model selection, layout, transitions and packing run in Rust.
#pragma once
#define LIMEX_RING_H
#define REPEAT_H
#define REPEATCOMPILE_H
#include "ue2common.h"
#include "util/depth.h"
#include "util/bitutils.h"
#include <array>
#include <vector>

// Keep Vectorscan's enums, constants and diagnostic names. Marshal the
// fixture's RepeatInfo into an aligned, pointer-free Rust Layout.
#define RepeatInfo NativeRepeatInfo
#define RepeatControl NativeRepeatControl
#include "nfa/repeat_internal.h"
#undef RepeatInfo
#undef RepeatControl
struct alignas(8) RepeatInfo {
    RepeatType type;
    u32 repeatMin, repeatMax, minPeriod, packedCtrlSize, stateSize, horizon;
    u32 packedFieldSizes[2];
    u32 patchCount, patchSize, encodingSize, patchesOffset;
};
struct RepeatControl { u64a base, data; };
static_assert(sizeof(RepeatInfo) == 56, "RepeatInfo ABI");
static_assert(sizeof(RepeatControl) == 16, "RepeatControl ABI");
enum RepeatMatch { REPEAT_NOMATCH, REPEAT_MATCH, REPEAT_STALE };
enum TriggerResult { TRIGGER_FAIL, TRIGGER_SUCCESS, TRIGGER_STALE, TRIGGER_SUCCESS_CACHE };

extern "C" {
void rust_repeat_layout(RepeatInfo *, RepeatType, u32, u32, u32, u64a *);
void repeatStore(const RepeatInfo *, RepeatControl *, void *, u64a, char);
u64a repeatLastTop(const RepeatInfo *, const RepeatControl *, const void *);
u64a repeatNextMatch(const RepeatInfo *, const RepeatControl *, const void *, u64a);
RepeatMatch repeatHasMatch(const RepeatInfo *, const RepeatControl *, const void *, u64a);
void repeatPack(char *, const RepeatInfo *, const RepeatControl *, u64a);
void repeatUnpack(const char *, const RepeatInfo *, u64a, RepeatControl *);
TriggerResult processTugTrigger(const RepeatInfo *, const RepeatControl *, const void *, u64a);
}
namespace ue2 {
struct RepeatStateInfo : RepeatInfo {
    std::vector<u64a> table;
    std::array<u32, 2> packedFieldSizes;
    RepeatStateInfo(RepeatType kind, depth min, depth max, u32 period) {
        u32 bound = max.is_finite() ? static_cast<u32>(max) : REPEAT_INF;
        if (kind == REPEAT_SPARSE_OPTIMAL_P) {
            table.resize(bound + 1);
        }
        rust_repeat_layout(this, kind, static_cast<u32>(min), bound, period, table.data());
        packedFieldSizes = {RepeatInfo::packedFieldSizes[0], RepeatInfo::packedFieldSizes[1]};
    }
};
}
