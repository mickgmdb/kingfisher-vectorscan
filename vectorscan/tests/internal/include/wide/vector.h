// Enable wide fixture bodies only after reading the host ABI and platform types.
#pragma once
#include "config.h"
#include "util/arch.h"
#include "util/simd_utils.h"
#include "util/arch/x86/masked_move.h"
#ifndef HAVE_AVX2
#define HAVE_AVX2 1
#endif
#ifndef HAVE_AVX512
#define HAVE_AVX512 1
#endif
#ifndef HAVE_SIMD_256_BITS
#define HAVE_SIMD_256_BITS 1
#endif
#ifndef HAVE_BMI2
#define HAVE_BMI2 1
#endif
