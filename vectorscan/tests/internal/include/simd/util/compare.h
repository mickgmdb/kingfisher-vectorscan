// The originals are inline. Link the same call sites to Rust instead.
#pragma once
#include "ue2common.h"
extern "C" {
char myislower(char c);
char myisupper(char c);
char ourisalpha(char c);
char ourisprint(char c);
char mytolower(char c);
char mytoupper(char c);
u32 theirtoupper32(u32 x);
u64a theirtoupper64(u64a x);
}
