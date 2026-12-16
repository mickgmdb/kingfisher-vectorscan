// Preserve the original CPU feature bits for Rust's target_to_platform.
#pragma once
#include "hs.h"
namespace ue2 {
struct RustPlatformTarget {
    unsigned long long features;
    explicit RustPlatformTarget(const hs_platform_info &p) : features(p.cpu_features) {}
};
using target_t = RustPlatformTarget;
}
