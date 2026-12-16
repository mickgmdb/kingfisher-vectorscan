// Expose the additional original Sheng32 fixtures on all architectures.
// The Rust engine selects the actual available SIMD implementation.
#pragma once
#include "config.h"
#ifndef HAVE_AVX512VBMI
#define HAVE_AVX512VBMI 1
#endif
