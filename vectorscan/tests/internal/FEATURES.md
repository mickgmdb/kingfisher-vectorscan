# Linux CPU profile checks

These checks exercise the same release Rust binary for a target under several
QEMU user-mode CPU profiles. This makes accidental use of unavailable
instructions visible. The wide fixtures also enable original guarded case
bodies in portable adapters. For throughput comparisons, use native hardware.

## Verified runs

Ubuntu arm64, QEMU 10.2.1, optimized Rust with the default target features.
The columns show passing cases in the measured build. Each CPU profile
ran separately. Rust unit test counts can change as the port evolves.

| Target | QEMU CPU | Public GoogleTest | Rust library | Internal release | Internal debug extras | Strict flood | Wide |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| x86-64 | `qemu64` | 4,150 | 158 | 2,787 | 227 | 27 | 132 |
| x86-64 | `Nehalem` | 4,150 | 158 | 12,867 | 227 | 27 | 132 |
| x86-64 | `max` | 4,150 | 158 | 12,867 | 387 | 51 | 132 |
| arm64 | `cortex-a53` | 2,998 | 157 | — | — | — | 132 |
| arm64 | `max,sve-max-vq=1` | 2,998 | 157 | — | — | — | 132 |
| arm64 | `max,sve-max-vq=2` | 2,998 | 157 | — | — | — | 132 |
| arm64 | `max,sve-max-vq=4` | 2,998 | 157 | — | — | — | 132 |

- The three x86 profiles exposed SSE2 without SSSE3, SSSE3 with SSE4.2, and AVX2,
  respectively. AVX2 adds eight Teddy configurations to the debug inventory.
  Strict flood replays the same FDRFlood cases while requiring successful
  compilation of each table. The ordinary fixtures can exit early for Teddy.
- The arm64 profiles exposed NEON and CRC. The three `max` profiles also
  exposed SVE2 with 16, 32 and 64 bytes per vector. Those runs predate
  SVE dispatch. They verify the NEON paths.
- Internal release counts cover the combined `run.py` harness. The SSE2
  pass omitted 10,080 SparseOptimal parameter cases. Separate container,
  graph, MultiBit and translated suites are tracked in
  [the full host inventory](../../INTERNAL_TESTS.md). Dashes indicate
  suites covered by the native arm64 pass. The arm64 public runs combined
  2,432 ordinary cases with 566 literal and multi-gigabyte cases.
- These counts overlap. Replays, CPU profiles and host inventories must
  not be added together.

## x86-64 dispatch

All x86-64 builds include the AVX-512BW kernels as of the Rust 1.89
minimum. The CPU must pass the runtime feature check. The minimum candidate counts
are 128 for Shufti, Truffle and double Shufti and 512 for Vermicelli and
Noodle key searches. Smaller requests use the existing AVX2, SSE or scalar
paths. A two-byte key has one fewer complete candidate than input bytes.
The AVX-512BW literal path tests 63 pair starts in each 64-byte load.
It shifts the second comparison mask by one bit and overlaps consecutive
loads by one byte. Check the first and last match, callback order and
early stop at 63 and 504 starts as well as overlapping tails.

To check all dispatch paths on a host with AVX-512BW, run the library
suite directly and use the x86 QEMU profiles below for reduced features.
The tests in `shufti::tests` cover both directions, masked pairs, an
incomplete last candidate and overlaps across the vector boundaries.

## Linux ARM64 variable-width tests

On Ubuntu 22.04 x86-64 with QEMU 6.2.0, the same optimized ARM64 musl
binary passed all 19 Shufti module tests on Cortex-A53 (NEON) and all
16 SVE vector lengths from 16 through 256 bytes in steps of 16. The tests
cover masked one- and two-byte searches, negation, reverse scans,
unaligned inputs and partial tails. A separate `cntb` probe confirmed
each requested vector length. The same binary passed 252 library tests
on Cortex-A53, 48-byte SVE and 256-byte SVE. After the Noodle
dispatch change, 255 library tests passed on the same three profiles.
The 14 other widths passed 25 Shufti and Noodle tests each.
These are functional checks only.

To repeat this matrix on a Linux machine with QEMU and the musl Rust
target, set `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld` if
needed. The last command runs the fallback profile.

```sh
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
for width in $(seq 16 16 256); do
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER="qemu-aarch64-static -cpu max,sve-default-vector-length=$width"
    cargo test -p vectorscan --release --target aarch64-unknown-linux-musl --lib -- shufti hwlm::noodle || exit 1
done
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER="qemu-aarch64-static -cpu cortex-a53"
cargo test -p vectorscan --release --target aarch64-unknown-linux-musl --lib -- shufti hwlm::noodle
```

## PowerPC64 byte order

Snapshot 41 ran the Linux musl binaries under QEMU on Ubuntu ARM64.
Both `powerpc64le` and `powerpc64` passed the 263 engine and 12 wrapper
unit tests, 2,998 original public tests and 262 Chimera tests. Optimized
assembly for both byte orders contained vector byte comparisons for
single bytes, negation, pairs and positive literal masks. The Rust code
uses fixed arrays and preserves input order for the scalar tail. Hardware
throughput and memory remain unmeasured for both targets.

## Reproduction

Run from the workspace root. Supply the Rust target, QEMU user-mode tools,
a matching Linux C/C++ toolchain, target libraries and Boost headers. For
cross builds, set the Cargo target linker and compiler sysroot flags as
needed. Leave Rust target CPU features at their defaults.

For example, on an arm64 Linux host with the Debian x86-64 cross toolchain,
build the original public C++ tests against the Rust static library and run
the Rust unit tests using the same CPU profile.

```sh
export CXX=x86_64-linux-gnu-g++
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc
target=x86_64-unknown-linux-gnu
cpu=max
runner="qemu-x86_64 -L /usr/x86_64-linux-gnu -cpu $cpu"
python3 scripts/rust-unit-cross.py "$target" --runner "$runner"
CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="$runner" \
    cargo test --release -p vectorscan --lib --target "$target" -- --test-threads=1
```

For the private fixtures, configure one CMake tree for each build mode.
The runner reads CMake's compiler flags and requests only the original test
objects from Make. Rust supplies the engine. Upstream headers assume SSE4.2
for the vector type name. For SSE2-only execution, the C++ test build uses
the equivalent `__m128i` type and explicitly disables newer instructions.
Optimization keeps unused intrinsic helpers out of debug objects while
retaining the debug registrations and assertions.

```sh
mkdir -p target/profiles
printf '%s\n' -O2 >target/profiles/opt.rsp
base="-march=x86-64 -mno-sse4.2 -mno-sse4.1 -mno-ssse3 -mno-popcnt -mno-sse3 -Dm128=__m128i"
for mode in Release Debug
do
    cmake -S kingfisher-vectorscan-sys/vectorscan -B "target/profiles/$mode" \
        -G 'Unix Makefiles' -DCMAKE_BUILD_TYPE="$mode" \
        -DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR=x86_64 \
        -DCMAKE_C_COMPILER=x86_64-linux-gnu-gcc \
        -DCMAKE_CXX_COMPILER=x86_64-linux-gnu-g++ \
        -DCMAKE_C_FLAGS=-march=x86-64-v2 \
        -DCMAKE_CXX_FLAGS="-march=x86-64-v2 -include immintrin.h" \
        -DCMAKE_CXX_FLAGS_RELEASE="-DNDEBUG $base" \
        -DCMAKE_CXX_FLAGS_DEBUG="@$PWD/target/profiles/opt.rsp $base" \
        -DBUILD_STATIC_LIBS=ON -DBUILD_UNIT=ON -DBUILD_SHARED_LIBS=OFF \
        -DFAT_RUNTIME=OFF -DBUILD_TOOLS=OFF -DBUILD_EXAMPLES=OFF \
        -DBUILD_BENCHMARKS=OFF -DBUILD_DOC=OFF -DWARNINGS_AS_ERRORS=OFF \
        -DBUILD_AVX2=OFF -DBUILD_AVX512=OFF -DBUILD_AVX512VBMI=OFF
done
fixture=vectorscan/tests/internal/run.py
python3 "$fixture" --cross-target "$target" --runner "$runner" \
    --oracle target/profiles/Release
python3 "$fixture" --cross-target "$target" --runner "$runner" \
    --oracle target/profiles/Release --wide
python3 "$fixture" --cross-target "$target" --runner "$runner" \
    --oracle target/profiles/Debug --debug
python3 "$fixture" --cross-target "$target" --runner "$runner" \
    --oracle target/profiles/Debug --debug --strict-flood
```

Repeat with `-cpu Nehalem` and `-cpu qemu64` in the runner. To omit
SparseOptimal on the latter profile, add
`--gtest_filter="-SparseOptimal/*.*"` to the first fixture command.
`--build-only` in place of `--runner` prints the executable path and
leaves all execution and GoogleTest filtering to the caller.

For arm64 on an arm64 Linux host, use the host compiler, target
`aarch64-unknown-linux-gnu` and `qemu-aarch64 -cpu cortex-a53` or one
of the three `max` profiles. The corresponding Cargo runner is
`CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER`. The private command
uses the host CMake build directly.

```sh
python3 vectorscan/tests/internal/run.py --wide \
    --runner 'qemu-aarch64 -cpu max,sve-max-vq=4'
```
