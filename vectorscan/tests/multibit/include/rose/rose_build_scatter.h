#pragma once
#include "ue2common.h"
#include <vector>
namespace ue2 {
template<class T> struct scatter_unit {u32 offset; T val;};
struct scatter_plan_raw {
    std::vector<scatter_unit<u64a>> p_u64a;
    std::vector<scatter_unit<u32>> p_u32;
    std::vector<scatter_unit<u16>> p_u16;
    std::vector<scatter_unit<u8>> p_u8;
};
}
