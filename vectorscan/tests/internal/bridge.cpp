// Adapters for Vectorscan-only C++ types. All scanning, mask construction
// and mask decoding are handled by the Rust code in src/rust/shufti.
#include "config.h"
#include "nfa/shufti.h"
#include "nfa/shufticompile.h"
#include "nfa/truffle.h"
#include "nfa/trufflecompile.h"

#include <array>
#include <vector>

extern "C" {
int rust_build(const u8 *, bool, u8 *, u8 *);
void rust_decode(const u8 *, const u8 *, u8 *);
bool rust_double_build(const u8 *, const u8 *, size_t, u8 *, u8 *, u8 *, u8 *);
const u8 *rust_double_find(const m128 *, const m128 *, const m128 *, const m128 *,
                           const u8 *, const u8 *);
const u8 *rust_find(const m128 *, const m128 *, const u8 *, const u8 *, bool, bool);
}

namespace ue2 {
static std::array<u8, 256> unpack(const CharReach &chars) {
    std::array<u8, 256> bytes{};
    for (auto i = chars.find_first(); i != CharReach::npos; i = chars.find_next(i)) {
        bytes[i] = 1;
    }
    return bytes;
}

int shuftiBuildMasks(const CharReach &chars, u8 *lo, u8 *hi) {
    return rust_build(unpack(chars).data(), false, lo, hi);
}

bool shuftiBuildDoubleMasks(const CharReach &singles,
                            const flat_set<std::pair<u8, u8>> &pairs,
                            u8 *lo1, u8 *hi1, u8 *lo2, u8 *hi2) {
    std::vector<u8> bytes;
    for (const auto &p : pairs) {
        bytes.push_back(p.first);
        bytes.push_back(p.second);
    }
    return rust_double_build(unpack(singles).data(), bytes.data(), pairs.size(),
                             lo1, hi1, lo2, hi2);
}

void truffleBuildMasks(const CharReach &chars, u8 *lo, u8 *hi) {
    rust_build(unpack(chars).data(), true, lo, hi);
}

CharReach truffle2cr(const u8 *lo, const u8 *hi) {
    std::array<u8, 256> bytes{};
    rust_decode(lo, hi, bytes.data());
    CharReach cr;
    for (size_t i = 0; i < bytes.size(); i++) {
        if (bytes[i]) cr.set(i);
    }
    return cr;
}
} // namespace ue2

const u8 *shuftiExec(m128 lo, m128 hi, const u8 *buf, const u8 *end) {
    return rust_find(&lo, &hi, buf, end, false, false);
}
const u8 *rshuftiExec(m128 lo, m128 hi, const u8 *buf, const u8 *end) {
    return rust_find(&lo, &hi, buf, end, false, true);
}
const u8 *truffleExec(m128 lo, m128 hi, const u8 *buf, const u8 *end) {
    return rust_find(&lo, &hi, buf, end, true, false);
}
const u8 *rtruffleExec(m128 lo, m128 hi, const u8 *buf, const u8 *end) {
    return rust_find(&lo, &hi, buf, end, true, true);
}
const u8 *shuftiDoubleExec(m128 lo1, m128 hi1, m128 lo2, m128 hi2,
                          const u8 *buf, const u8 *end) {
    return rust_double_find(&lo1, &hi1, &lo2, &hi2, buf, end);
}

// The SIMD fixtures use Vectorscan's bytecode allocator for aligned scratch.
#include <cstring>
namespace ue2 {
void *aligned_malloc_internal(size_t size, size_t alignment);
void aligned_free_internal(void *p);
void *aligned_zmalloc(size_t size) {
    void *p = aligned_malloc_internal(size, 64);
    if (p) std::memset(p, 0, size);
    return p;
}
void aligned_free(void *p) { aligned_free_internal(p); }
}
