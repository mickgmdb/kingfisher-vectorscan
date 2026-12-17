# Vectorscan Rust port

This workspace targets Vectorscan 5.4.13. **Full compatibility remains
open.** The standalone engine and the Kingfisher compatibility crates
default to Rust. For downstream Kingfisher deployments, retain the native
default while evaluating Rust in a separate build.

The [README](README.md) explains the four crates and backend selection.
See [AGENTS.md](AGENTS.md) for test commands, [VALIDATION.md](VALIDATION.md)
for earlier results and [the benchmark report](vectorscan/PERFORMANCE.md)
for methodology. Snapshot and round numbers identify development builds
and test runs. Results apply to the versions and workloads named.

## Scope and remaining work

- The Rust engine supports block, vectored and streaming scans. Test
  application-specific syntax, Unicode behavior, compiler diagnostics,
  offsets, shared IDs and start-of-match tracking against the reference.
- The Rust and native backends use different database formats. Keep the
  original patterns and rebuild caches when switching. Only a subset
  of native layouts can be imported through `CompiledDatabase`. See
  [database compatibility](vectorscan/README.md) for the supported cases.
- The C API and optional Chimera implementation have passed the public
  suites on the configurations below. Some [internal tests](vectorscan/INTERNAL_TESTS.md)
  use adapters or translated assertions. Continue comparing error handling,
  allocator behavior, serialized databases and stream state.
- Repeat the complete matrix on the release candidate. Verify performance
  on native hardware and compare first scans, warmed scans, per-worker
  allocations and peak process memory separately.

## Platform matrix

Snapshot 220 passed the original public release and optional Chimera
suites on 22 configurations. Each configuration passed 262 Chimera cases.
The counts below are the public C++ cases linked against Rust. The matrix
predates later compiler and scanner changes. Virtual machines and
emulators provide correctness evidence for the tested binaries.

| Target | Execution environment | Public tests passed |
| --- | --- | ---: |
| aarch64-apple-darwin | macOS ARM64 | 2,998 |
| x86_64-apple-darwin | Rosetta | 4,150 |
| aarch64-unknown-linux-gnu | Linux ARM64 | 2,998 |
| x86_64-unknown-linux-gnu | Linux x64 | 4,150 |
| aarch64-unknown-linux-musl | Linux ARM64 | 2,998 |
| x86_64-unknown-linux-musl | Linux x64 | 4,150 |
| aarch64-pc-windows-msvc | Windows ARM64 VM | 2,998 |
| x86_64-pc-windows-msvc | Windows x64 | 4,150 |
| x86_64-pc-windows-gnu | Windows x64 | 4,150 |
| aarch64-pc-windows-gnullvm | Windows ARM64 VM | 2,998 |
| aarch64-unknown-freebsd | FreeBSD 14.4, emulated | 2,998 |
| x86_64-unknown-freebsd | FreeBSD 14.4, emulated | 4,150 |
| i686-unknown-freebsd | FreeBSD 14.4, emulated | 4,150 |
| x86_64-unknown-netbsd | NetBSD 10.2, emulated | 4,150 |
| powerpc64le-unknown-linux-gnu | Linux, QEMU | 2,998 |
| i686-unknown-linux-gnu | Linux, QEMU | 4,150 |
| powerpc64le-unknown-linux-musl | Linux, QEMU | 2,998 |
| powerpc64-unknown-linux-musl | Linux, QEMU, big endian | 2,998 |
| armv7-unknown-linux-gnueabihf | Linux, QEMU | 2,998 |
| armv7-unknown-linux-musleabihf | Linux, QEMU | 2,998 |
| i686-unknown-linux-musl | Linux, QEMU | 4,150 |
| i686-pc-windows-msvc | Windows x64, emulated | 4,150 |

## Later validation

Rounds 229–232 improved Linux x64 and ARM64 performance and extended
the compiler's offset and minimum-length checks. The [later benchmarks](vectorscan/PERFORMANCE.md#round-232-final-verification-linux-x64-linux-arm64-macos-arm64)
cover selected Linux and macOS configurations.

### Round 233 · Kingfisher backend review

On macOS ARM64, the release checks passed 504 Rust workspace tests,
267 native comparison and wrapper tests, and 56 Python tests. Kingfisher
at `e80d4d56` passed 727 offline SDK tests with each backend. Both
compiled 606 exact rules. Across 621 bundled examples the 588 callbacks
and 357 findings agreed, including order, first results and cache reloads.
See the [CLI comparison](vectorscan/PERFORMANCE.md#round-233--kingfisher-cli-on-macos-arm64)
for the end-to-end results.

Three compatibility differences from Round 233 were investigated:

1. **Resolved in Round 235:** On input `ab`, two `SINGLEMATCH` expressions
   with ID 1 (`ab` and `a\B`, with `QUIET` on either) plus `zzz` with ID 2
   and `SOM_LEFTMOST` now match native Vectorscan 5.4.13. `report/ordering.rs`
   now clears `quiet` when merging `SINGLEMATCH` alias flags, and
   `differential::singlematch_quiet_aliases_with_som_leftmost` covers both
   orders.
2. **Remaining:** With multiline expressions `\b[^\n]*k024\s*\b$` and
   `A.*abc$` on `Aabc\n`, Rust still reports the second match again at
   stream close. The strict diagnostic below found 248 extra callbacks in
   2,678 scans.
3. **Remaining:** Across 115,514 synthetic scans, match multisets agreed
   but 205 scans differed in order and 148 had different early-stop
   sequences. A larger workload derived from the SDK examples had 220
   reordered scans out of 1,582. Check ordered tuples and termination
   prefixes in addition to the final match set.

Run the strict stream diagnostic with a native 5.4.13 reference. It is
expected to fail until the duplicate callbacks have been resolved.

```sh
HYPERSCAN_ROOT="$PWD/target/oracle" VS_LF_BANKS=64 VS_LF_STRICT=1 \
  cargo test --locked --offline --release -p kingfisher-vectorscan \
  --features native --test stream_lf -- --nocapture
```

### Round 234 · Publication preparation

This summary retains the platform matrix, validation scope, known
differences and reproduction commands. The compiler, scanners, bindings,
upstream reference and regression fixtures are unchanged by the
documentation cleanup. See [RELEASING.md](RELEASING.md) for packaging
and downstream integration requirements.

### Round 235 · Full review, safety hardening, code-size reduction, and cross-platform performance

A full port review and optimization pass resolved the `QUIET + SINGLEMATCH +
SOM_LEFTMOST` compatibility bug (item 1 above), hardened Chimera C API
destructors (`ch_free_database` and `ch_free_scratch` now zero header magic
before freeing), removed the empty unreferenced `sheng/end.rs` placeholder,
de-monomorphized `hwlm::Matcher::scan`, `Noodle::scan`, and
`shufti::Shufti::scan_runs` (`-50.7%` `vectorscan` `.text` size and ~3.1×
faster release builds), and accelerated hot block/streaming scan paths
(flat `Vec<u8>` DFA cores, `Subset::flags`, `overrides_small` + direct
accept-event emission, `eod_cache`, 4-way unrolled anchor bitmap scanning,
short-buffer `runs::observed`, and `single_eligible: [u64; 2]` while
preserving 8-byte allocator alignment).

Across native hardware runs on macOS ARM64, Linux x64, Linux ARM64, and
Windows x64, Rust now beats native Vectorscan 5.4.13 on warm Kingfisher SDK
scanning, plain-text throughput, database compile/reload latency, cache
size, and peak process memory on all four platforms. See
[Round 235 results](vectorscan/PERFORMANCE.md#round-235--cross-platform-kingfisher-sdk-and-corpus-verification)
for full tables. Note that Linux x64 `examples_first_ms` trailed native by
2.2% (+0.62 ms) while `reload_ms + examples_first_ms` was 2.23× faster, and
Windows x64 `block-matches split/first` trailed by 0.75% while `split/warm`
was faster. All four platforms passed `check_small.py --enforce` (219/219),
`check_memory.py --enforce` (76/76), `differential` (91/91), and
`hscollider` (25/25); macOS ARM64, Linux x64, and Linux ARM64 also passed
`rust-unit.py` (2,998 / 4,150 / 2,998) and `rust-chimera.py` (262/262).
