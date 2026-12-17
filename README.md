# Vectorscan in Rust

This workspace ports [Vectorscan 5.4.13](https://github.com/Vectorcamp/vectorscan)
to Rust. It grew out of the Kingfisher fork of [vectorscan-rs](https://github.com/bradlarsen/vectorscan-rs).
See [NOTICE](NOTICE) for attribution. The default engine builds with Cargo.
It requires no CMake, Boost, native archive, or C++ runtime.

| Package | Purpose |
| --- | --- |
| [vectorscan](vectorscan) | Standalone Rust pattern compiler and scanners |
| [vectorscan-capi](vectorscan-capi) | Static and shared libraries exporting the C API |
| [kingfisher-vectorscan](kingfisher-vectorscan) | Existing Kingfisher API and optional native comparison |
| [kingfisher-vectorscan-sys](kingfisher-vectorscan-sys) | Raw Rust bindings using the Rust C ABI by default |

**Port in progress.** See [PORT_PROGRESS.md](PORT_PROGRESS.md) for what is
verified, the platform matrix, benchmarks, and remaining work, and
[ARCHITECTURE.md](ARCHITECTURE.md) ([detailed guide](vectorscan/ARCHITECTURE.md))
for the architecture and comparison with C/C++ Vectorscan 5.4.13. Rust and
native caches use distinct formats. The Rust loader can import some 5.4.13
literal sets and standalone Sheng, McSheng and McClellan DFAs with simple reports. Retain original
patterns for other databases.
Rust can reload compiled tables for eligible block and streaming
databases. It also reads source-only snapshots. See [snapshot measurements](vectorscan/PERFORMANCE.md#block-database-snapshots).
Match order can differ, including the first callback to stop a scan.

**Kingfisher adoption.** Keep native Vectorscan as the production default
while evaluating the Rust backend in a separate build. The offline SDK
tests and example results agree, and Rust uses less peak memory on the
measured hosts. Warm scans of matching inputs can take longer on x64.
See the [SDK measurements](vectorscan/PERFORMANCE.md#kingfisher-sdk)
and [compatibility checks](VALIDATION.md#rust-port-validation).

## Usage

Use a checkout path for the Rust port. Select one dependency in your project.

```toml
[dependencies]
vectorscan = { path = "../kingfisher-vectorscan/vectorscan" }
# For existing Kingfisher imports
kingfisher-vectorscan = { path = "../kingfisher-vectorscan/kingfisher-vectorscan" }
```

The same example works with `use vectorscan::...` in the standalone crate.

```rust
use kingfisher_vectorscan::{BlockDatabase, BlockScanner, Flag, Pattern, Scan};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let database = BlockDatabase::new(vec![
        Pattern::new(b"hello".to_vec(), Flag::default(), None),
    ])?;
    let mut scanner = BlockScanner::new(&database)?;
    scanner.scan(b"hello world", |id, _from, to, _flags| {
        println!("Pattern {id} matched, ending at byte {to}");
        Scan::Continue
    })?;
    Ok(())
}
```

Run the same example with `cargo run -p kingfisher-vectorscan --example scan`.
Existing users can retain `vectorscan_rs` imports by aliasing the package:

```toml
vectorscan-rs = { package = "kingfisher-vectorscan", path = "../kingfisher-vectorscan/kingfisher-vectorscan" }
```

See the [standalone API examples](vectorscan/README.md) for vectored data,
multiple open streams, memory accounting and optional Chimera support.
[Building the C library](vectorscan-capi/README.md) covers the upstream
headers, allocators and checkpoint format.

## Build requirements and portability

The default Rust engine needs Rust and a target linker. To compare with
the original implementation run
`cargo test -p kingfisher-vectorscan --features native --test differential`.
Cargo unifies features. When `native` is enabled the Kingfisher crate root
uses that backend and the Rust API remains under `kingfisher_vectorscan::rust`
with default features enabled.

### Optional native backend

The following archive, C++ and source build instructions apply to `native`
and older native-only releases. An installed library can be selected with
`HYPERSCAN_ROOT` when this feature is enabled.

Starting with release 0.1.1, published crates use prebuilt static
Vectorscan archives from the matching GitHub release on these targets:

| Target | Native runtime requirements |
| --- | --- |
| `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` | Ubuntu 22.04 / glibc 2.35 baseline, GCC 11-compatible libstdc++ |
| `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` (0.1.2+) | Alpine 3.23 musl, GCC-compatible static libstdc++ and target C compiler |
| `x86_64-apple-darwin`, `aarch64-apple-darwin` | macOS 11+, Apple SDK/linker and system libc++ |
| `x86_64-pc-windows-gnu` | MSYS2 MINGW64 linker and static GNU C++ runtime libraries |
| `aarch64-pc-windows-gnullvm` | MSYS2 CLANGARM64 linker and static libc++/libc++abi/unwind libraries |
| `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc` (0.1.3+) | Microsoft target SDK/linker and C++ runtime; prepared 0.1.4 uses the VS 2022 / 14.44 baseline and `/MD` |

A normal published-crate build downloads the archive with `curl` (included in
macOS/Windows; install it on Linux) and verifies a SHA-256 hash embedded in the
crate before extracting it under Cargo's `OUT_DIR`. It needs no CMake, Boost,
Ragel, or Vectorscan compilation. Rust and the target's linker, SDK, and C++
runtime development/linker libraries are still required. This does not eliminate native build
requirements of other dependencies in an application such as Kingfisher.
MSVC release archives start with 0.1.3; source builds need clang-cl,
Ninja, Microsoft's C++ SDK and standalone Boost headers. See [WINDOWS.md](WINDOWS.md).

Build selection and overrides:

- Set `HYPERSCAN_ROOT` to use an installed compatible static library and headers
  on any platform. This takes precedence over downloading.
- Enable `build-from-source` on either crate, or set
  `VECTORSCAN_BUILD_FROM_SOURCE=1`, to compile the bundled Vectorscan source.
  CPU specialization, native unit tests, and ASan features also require source.
  Source options conflict with `HYPERSCAN_ROOT` to avoid silently ignoring them.
- Set `VECTORSCAN_PREBUILT_DIR` to a directory containing the original release
  archive for your target. Its embedded checksum is still enforced.
- Set `VECTORSCAN_OFFLINE=1` (or `CARGO_NET_OFFLINE=true`) to prohibit archive
  downloads. Prepopulate `VECTORSCAN_PREBUILT_DIR` or use an installed library
  or source build. Cargo's `--offline` flag alone does not sandbox build-script
  networking, and `cargo fetch` does not download these native release assets.

Source checkouts have an empty release manifest and build from source. The
publishing workflow fills the manifest from tested assets before packaging.
Unsupported targets also use source builds. Supported MSVC x64/ARM64 targets use
clang-cl; external installations via `HYPERSCAN_ROOT` or a matching vcpkg layout
remain available. A missing download or checksum failure is a hard error
with override instructions; it never silently switches to compiling C++.

### Linux musl and Kingfisher

Version 0.1.2 adds separate x86_64 and ARM64 musl archives. Version 0.1.1
has only GNU Linux archives and still needs a source build for musl. Archives
are selected by the exact Rust target; a musl build never uses a glibc archive.

The musl archives are built with GCC on Alpine 3.23. Consumers need the matching
musl toolchain and static libstdc++ (Alpine's `gcc g++ musl-dev` packages), plus
`curl` for downloads. CMake, Boost, and Ragel are not needed. The build script
asks the target C compiler for `libstdc++.a` and links it statically. Cross builds
must configure the target's `CC` and Rust linker, with that target's runtime
installed; host glibc libraries are not compatible.

After upgrading Kingfisher to a release containing these archives, its Alpine
`linux-x64` and `linux-arm64` recipes can remove
`VECTORSCAN_BUILD_FROM_SOURCE=1`. Keep native dependencies needed by other
crates. The archive CI runs the Rust tests, packages the sys crate, and verifies
that the example executable has no dynamic loader or shared-library dependencies.

Kingfisher's Ubuntu `cargo zigbuild` recipes should retain the explicit source
build unless a compatible musl GCC C++ runtime is supplied. Zig's libc++ is not
an ABI-compatible substitute for the libstdc++ used by the release archives.
`CXXSTDLIB` can override runtime linking for custom source/external builds; it
cannot make a GCC archive compatible with libc++.

### Building Vectorscan yourself

To compile the bundled native library in a consuming project, use:

```toml
[dependencies]
kingfisher-vectorscan = { version = "0.1.3", features = ["build-from-source"] }
```

Then run `cargo build --release`. Alternatively, set
`VECTORSCAN_BUILD_FROM_SOURCE=1` for the build. From this repository, run
`cargo build --workspace --release --features build-from-source`.
These options support Unix, Windows GNU/LLVM, and MSVC-ABI x64/ARM64 source builds
through clang-cl. See [Windows source instructions](WINDOWS.md).

Source builds need a C/C++ compiler, CMake, Make or Ninja, and Boost headers
(>= 1.57). For example, Xcode Command Line Tools plus `brew install cmake boost`
on macOS, or `sudo apt-get install build-essential cmake libboost-dev` on Debian/
Ubuntu. The optional sys-crate `gen` feature additionally needs libclang.

Default builds disable optional SIMD specialization. `cpu_native`,
`simd_specialization`, and `fast_nonportable` may produce binaries that only run
on CPUs compatible with the build machine. Native database serialization
also depends on library and CPU compatibility. The [Rust loader](vectorscan/README.md)
can import a subset of little-endian 5.4.13 literal databases. Keep the
original rules for recompilation and use separate cache keys for each backend.
Both this fork and upstream declare `links = "hs"`, so Cargo cannot include their
sys crates together in one dependency graph.

The workspace requires Rust 1.89 or later. This lets portable x86-64
builds include AVX-512BW search kernels using stable Rust intrinsics.
The scanner checks CPU support at runtime and uses AVX2, SSE or scalar
code where appropriate. The pure Rust engine needs no C or C++ toolchain.

## Development and release preparation

```sh
cargo test --workspace --all-targets
cargo test -p kingfisher-vectorscan --doc
cargo package --workspace --allow-dirty
```

See [RELEASING.md](RELEASING.md) for publication order, GitHub fork setup, and
Kingfisher migration. Branch CI builds/tests only; the separate release workflow
publishes after its required tests pass and publishing authentication is configured.

For repeatable synthetic performance checks, run
`cargo run --release -p kingfisher-vectorscan --example throughput -- 1000`.
It reports compile time and no-match/sparse/dense block-scan throughput. Compare
the same compiler, corpus, host and archive ABI; emulated x64 is not native x64 hardware evidence.

## License

Rust bindings: [Apache-2.0](LICENSE-APACHE) OR [MIT](LICENSE-MIT).
Bundled native Vectorscan and its Rust ports use [BSD-3-Clause](LICENSE-VECTORSCAN), with additional
third-party notices in [NOTICE](NOTICE). All four crate archives include these notices.
