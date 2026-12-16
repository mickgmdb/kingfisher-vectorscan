# Contributing to the Vectorscan Rust port

Read [the port status](PORT_PROGRESS.md) and [validation notes](VALIDATION.md)
before changing the compiler, scanner or bindings. Check `git status --short
--branch` and `git log -1 --oneline` first. Preserve local changes, the
existing lockfile and any test data under `target/`.

## Workspace

- `vectorscan/src/rust/` implements the compiler, scanning engines and state.
  The default build must remain independent of native libraries and C++ tools.
- `vectorscan-capi/` provides the C ABI. `kingfisher-vectorscan/` exposes the
  Rust compatibility API. `kingfisher-vectorscan-sys/` provides the raw
  bindings and vendored Vectorscan 5.4.13 reference.
- Keep the vendored reference and upstream fixtures intact. Compare callback
  order, offsets, multiplicity and early termination as well as totals.
- Cargo combines dependency features. Build the pure Rust and native
  variants separately and use different cache keys for their databases.

## Checks

The workspace requires Rust 1.89 or later. From the repository root,
generate a lockfile if missing and fetch dependencies if needed.

```sh
test -f Cargo.lock || cargo generate-lockfile
cargo fetch --locked
git diff --check
cargo fmt --all --check
HYPERSCAN_ROOT=/missing-vectorscan VECTORSCAN_OFFLINE=1 \
  cargo test --locked --offline --workspace --all-targets --features vectorscan-capi/chimera
python3 -B -m unittest discover -s scripts -p 'test_*.py'
```

For native comparisons on supported macOS and Linux hosts, install CMake,
Make, a C++ compiler, Boost headers and Python 3. The first script builds
the reference library and the second reuses its objects.

```sh
python3 scripts/rust-unit.py
python3 scripts/rust-chimera.py
HYPERSCAN_ROOT="$PWD/target/oracle" cargo test --locked --offline --release \
  -p kingfisher-vectorscan --features native --test differential --test hscollider
```

See [CI](.github/workflows/ci.yml) for other targets and
[performance measurements](vectorscan/PERFORMANCE.md) for comparisons.
Use new output directories for experiments. Keep test data, private
infrastructure details and machine-specific settings out of commits.
Record reproducible results and unresolved differences in
[PORT_PROGRESS.md](PORT_PROGRESS.md). Separate emulation results from
native hardware measurements.
