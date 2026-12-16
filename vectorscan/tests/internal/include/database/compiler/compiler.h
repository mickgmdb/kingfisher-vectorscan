#pragma once
#include "database.h"
#include "util/target_info.h"
extern "C" unsigned long long rust_target_to_platform(unsigned long long);
namespace ue2 {
inline platform_t target_to_platform(const target_t &target) {
    return rust_target_to_platform(target.features);
}
}
