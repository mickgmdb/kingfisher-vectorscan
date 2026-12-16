# kingfisher-vectorscan

The compatibility API uses the standalone [Rust engine](../vectorscan) by
default. Both the high-level wrapper and the raw sys bindings build without
a Vectorscan installation, CMake, Boost or a C++ runtime.

```toml
[dependencies]
kingfisher-vectorscan = { path = "../kingfisher-vectorscan/kingfisher-vectorscan" }
```

Enable `native` to compare with the original engine. Cargo combines features
across dependencies. With both backends selected the crate root uses the
original library and the pure Rust API remains in `kingfisher_vectorscan::rust`.
See the [port log](../PORT_PROGRESS.md) for the platform and test matrix.

### How scanning works

- The parser translates a subset of Vectorscan syntax through `regex-syntax`.
  The Rust port compiles and executes the matchers.
- Fixed-width block expressions can use Rose literal triggers and confirmation
  checks. Noodle, Teddy and FDR search literal sets. Shufti and Truffle check
  byte classes. The SIMD paths use Rust intrinsics on x86-64 and AArch64,
  with scalar implementations for other targets.
- Variable-width expressions and streams use a LimEx position automaton.
  Large block sets can use mandatory literal groups and a bounded per-scanner
  McClellan transition cache. A change in the enabled expressions invalidates
  the cache. First scans of varied inputs can be substantially slower than
  repeated scans. Stream state carries across chunks and `close` flushes
  pending end assertions.

### Compatibility limits

This is a port of selected Vectorscan 5.4.13 algorithms. The companion
`vectorscan-capi` crate implements the C ABI. Some syntax, optimizations
and bytecode formats still differ from native. Rust snapshots contain
checksummed expressions, flags and IDs. Eligible multi-expression LimEx
block databases store scan tables in version 2. Eligible streaming
databases use version 3 for trigger groups and precomputed transitions.
Version 1 snapshots remain readable and recompile on load. Rebuild native caches from the
original patterns when switching engines and key them by `version()`.
Reported sizes estimate Rust storage and differ from native layouts.

The Rust engine reports overlapping match ends. When multiple IDs match the
same input, callback order can differ, including which hit terminates a scan
early. Some Unicode properties, prefilter reductions, and compile diagnostics
differ. Confirm `PREFILTER` candidates with the original rule. Unsupported
expressions return a compilation error with the expression index when known.
The Rust engine has no fallback to native code. The input limits are 8 million patterns and 16,000 bytes per expression.
Graph and memory limits can reject smaller sets.

### Test from a checkout

```sh
cargo test -p kingfisher-vectorscan --no-default-features --features rust --all-targets
cargo test -p kingfisher-vectorscan --features native --test differential
cargo run --release -p kingfisher-vectorscan --features native --example throughput -- 1000
cargo run --release -p kingfisher-vectorscan --no-default-features --features rust --example throughput -- 1000
```

The comparison tests and the first benchmark use native Vectorscan. The
benchmark has 128 fixed-width expressions sharing a literal prefix. Also
compare representative mixed rules and first-scan latency before switching.

To measure fixed class repeats, run the stream benchmark for each backend.
The last argument sets the measurement duration in milliseconds per case.
The native run also compares callbacks with Rust. The benchmark covers
256- and 2,048-byte repeats, four write sizes and four input distributions.

```sh
cargo run --release -p kingfisher-vectorscan --no-default-features --features rust --example stream_sets -- fixed 150
cargo run --release -p kingfisher-vectorscan --no-default-features --features native --example stream_sets -- fixed 150
```

## Legacy native-only releases

Pin the exact legacy version if your application requires 0.1.3. Cargo
also accepts 0.1.4 for `"0.1.3"`, which can switch the default backend to Rust.

```toml
[dependencies]
kingfisher-vectorscan = "=0.1.3"
```

Run `cargo build --release`. On supported targets, Cargo downloads and verifies
the native library automatically; you do not compile Vectorscan locally and do
not need CMake or Boost. Cargo still compiles your Rust application and bindings.
You need Rust, `curl`, the target linker/SDK, and C++ runtime development/linker libraries.
Supported targets are Linux GNU x64/ARM64 (glibc 2.35+, GCC 11-compatible libstdc++),
macOS x64/ARM64 (macOS 11+), Windows `x86_64-pc-windows-gnu` (MSYS2 MINGW64),
and Windows `aarch64-pc-windows-gnullvm` (MSYS2 CLANGARM64).

**Windows MSVC:** normal archive consumers need the matching Microsoft target
SDK/linker and compatible C++ runtime, not a local Vectorscan build. Source builds
use clang-cl with Microsoft's ABI/STL because cl.exe does not support the engine's
GNU extensions. GNU/LLVM libraries are not MSVC-compatible. See the
[Windows guide](https://github.com/micksmix/kingfisher-vectorscan/blob/main/WINDOWS.md).

## Build the native library yourself

```toml
[dependencies]
kingfisher-vectorscan = { version = "0.1.4", features = ["build-from-source"] }
```

Install a C/C++ compiler, CMake, Make or Ninja, and Boost headers, then run
`cargo build --release`. On macOS, install Xcode Command Line Tools and
`brew install cmake boost`; on Debian/Ubuntu, install
`build-essential cmake libboost-dev`. Windows GNU/LLVM setup is in the Windows
guide above. MSVC source builds use clang-cl, Ninja and standalone Boost headers.
The environment variable
`VECTORSCAN_BUILD_FROM_SOURCE=1` is an alternative to the feature.

This crate was originally written as part of [Nosey Parker](https://github.com/praetorian-inc/noseyparker).
This crate was adapted from the [pyperscan](https://github.com/vlaci/pyperscan) project, which uses Rust to expose [Hyperscan](https://github.com/intel/hyperscan) to Python.
(That project is released under either the Apache 2.0 or MIT license.)


## License
The original Rust bindings are licensed under either of

- [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0)
  ([LICENSE-APACHE](LICENSE-APACHE))

- [MIT License](https://opensource.org/licenses/MIT)
  ([LICENSE-MIT](LICENSE-MIT))

at your option. The Vectorscan code adapted into the Rust engine carries the
[BSD-3-Clause terms](LICENSE-VECTORSCAN). See [NOTICE](NOTICE) for provenance.


## Contributing
Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in `kingfisher-vectorscan` by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
