# Vectorscan Rust Port — Architecture Overview

> This is a concise, high-level overview of the architecture. For the full module-by-module deep dive, data structures, serialization specs, and detailed C/C++ analysis, see [vectorscan/ARCHITECTURE.md](vectorscan/ARCHITECTURE.md).

## What It Is

This repository is a pure-Rust port of **Vectorscan 5.4.13** (~85k LOC across 170 Rust files vs. ~206k LOC across 640 C/C++/Ragel files upstream). It compiles and scans large multi-pattern regex and literal databases in **block**, **vectored**, **streaming**, and optional **Chimera** modes using Cargo and Rust 1.89+ alone—with no CMake, Boost, Ragel, PCRE, or C++ runtime dependency.

## Workspace Layering

```mermaid
flowchart LR
    App["Rust Callers / Kingfisher"] --> KV["kingfisher-vectorscan<br/>(Compatibility API)"]
    App --> VS["vectorscan<br/>(Pure-Rust Engine + Chimera)"]
    C["C / C++ Callers"] --> CAPI["vectorscan-capi<br/>(hs_* / ch_* C ABI)"]

    KV -->|"default: rust"| VS
    KV -.->|"optional: native"| SYS["kingfisher-vectorscan-sys<br/>(Raw FFI + Vendored C++ 5.4.13)"]
    CAPI --> VS
    SYS -.->|"default"| CAPI
```

- **`vectorscan`**: Standalone pure-Rust compiler, SIMD kernels, scanning engines, portable snapshots, safe native-5.4.13 importer, and optional `chimera` hybrid matcher.
- **`vectorscan-capi`**: Exports the `hs_*` and `ch_*` C ABI (`staticlib`/`cdylib`/`rlib`) with `catch_unwind` FFI guards, custom allocator hooks, 8-byte alignment enforcement, and magic-zeroing on free.
- **`kingfisher-vectorscan`**: Preserves the existing Kingfisher/`vectorscan-rs` API and lets callers compare `rust` and `native` backends side by side.
- **`kingfisher-vectorscan-sys`**: Raw FFI bindings plus the vendored C++ Vectorscan 5.4.13 reference oracle.

## High-Level Compile & Scan Flow

```mermaid
flowchart TD
    P["Patterns + Flags + Mode"] --> Parse["Parser &amp; Normalizer<br/>(regex-syntax HIR, parser-only)"]
    Parse --> Sel{"Engine Selector"}

    Sel -->|"1 short literal"| Noodle["Noodle<br/>(1-8B SIMD literal)"]
    Sel -->|"Block literal-anchored"| Rose["Rose<br/>(19 role/delay variants)"]
    Sel -->|"General / Stream /<br/>Multi-rule / Fuzzy / SOM"| LimEx["LimEx Position NFA<br/>+ Groups Prefilter<br/>+ Eager DFAs / Castle / MPV"]

    LimEx -->|"Immutable Arc&lt;Program&gt;<br/>shared across threads"| Scan["Per-Worker Scratch<br/>(NFA state + Lazy McClellan DFA Cache<br/>+ Multiplexed Stream Pool)"]
    Noodle --> Scan
    Rose --> Scan

    Scan --> SIMD["Runtime-Dispatched SIMD Layer<br/>(AVX-512BW, AVX2, SSSE3, NEON, SVE, AltiVec, Scalar)"]
    SIMD --> Rep["Report Plan / Exhaustion /<br/>Logical Combinations / SOM"] --> CB["Match Callback"]
```

## Core Subsystems at a Glance

| Layer | Modules (`vectorscan/src/`) | Purpose |
| --- | --- | --- |
| **Front End** | `rust/parser*`, `rust/prefilter*`, `rust/graph*`, `rust/simple.rs` | Fast-path literal compilation (`simple::Plan`), PCRE-subset normalization via `regex-syntax` (parsing only), anchor/vacuous checks, and graph width analysis |
| **Literal & SIMD Kernels** | `rust/shufti*`, `rust/hwlm*`, `rust/short_literal.rs` | `Vermicelli`, `Shufti`, `DoubleShufti`, `Truffle`, `Noodle`, `Teddy`, and 64-bit `FDR` with runtime CPU feature detection and de-monomorphized scan loops |
| **Block & Multi-Rule Engines** | `rust/rose*`, `rust/groups*` | Rose literal-triggered roles & delay queues; `Groups` Teddy/FDR + 4-way unrolled 256B anchor bitmap + short-buffer gates to activate only matching LimEx rules per block |
| **Automata & Repeat Engines** | `rust/limex*`, `rust/castle.rs`, `rust/mpv.rs`, `rust/repeat*` | 64-bit sparse bit-parallel LimEx NFA, eager DFAs (`Sheng`, `Gough` SOM, `McClellan8/16`), **lazy scratch-resident McClellan DFA cache**, `Castle`, `MPV`, and `LBR` repeats |
| **State, Reporting & Logic** | `rust/stream.rs`, `rust/checkpoint.rs`, `rust/report*`, `rust/logical*` | Multiplexed worker pool with compact inline/prefix/heap stream slots, `VSS\x05` checkpoints, `SINGLEMATCH`/alias reporting, SOM horizons, and boolean combinations |
| **Snapshots & Interop** | `rust/database.rs`, `rust/database/native*` | Portable little-endian CRC32C `VSRD` (V1–V4) archives plus a safe structural importer for supported native 5.4.13 blobs (never executes native bytecode) |
| **Chimera (optional)** | `chimera.rs`, `chimera/*` | Vectorscan Rust prefilter + `fancy-regex` VM + custom `replay::Program` + min-heap non-overlapping result merger |

## Rust Port vs. Original C/C++ Vectorscan 5.4.13

```mermaid
flowchart LR
    subgraph Cpp["C/C++ Vectorscan 5.4.13"]
        CA["Heavy AOT Compile<br/>(Ragel + Boost + Full Rose Bytecode + Eager DFAs)"]
        CB["ISA-Specific Flat Bytecode Blob<br/>+ Fat Multi-Arch Runtime"]
        CA --> CB
    end
    subgraph Rust["Rust Port"]
        RA["Fast Compile<br/>(regex-syntax HIR + Groups + Composable Engines)"]
        RB["Portable VSRD Archive + Single Binary<br/>(Runtime SIMD + Lazy Scratch McClellan DFA)"]
        RA --> RB
    end
```

| Aspect | Original C/C++ Vectorscan 5.4.13 | Rust Port |
| --- | --- | --- |
| **Toolchain & Deps** | CMake, C++17, Boost, Ragel, PCRE 8.41 | Cargo + Rust 1.89+, 3 small crates (+ optional `fancy-regex`) |
| **DFA Compilation** | Strictly ahead-of-time (slow compile, large cache) | Hybrid: eager DFAs for small rules + **lazy McClellan DFA cache in `Scratch`** for large banks |
| **Multi-Rule Dispatch** | Unified Rose bytecode VM + SmallWrite DFA + Tamarama | Typed Rust `Rose` triggers + `Groups` anchor/literal prefiltering into selective LimEx roots |
| **SIMD Portability** | Compile-time ISA flags or fat runtime compiled per ISA | Single portable binary with runtime CPU feature detection (`AVX-512BW`..`Scalar`, `NEON`/`SVE`) |
| **Database Format** | Flat C byte array with internal offsets; ISA-bound | Safe owned `Arc<Program>` + target-independent `VSRD` V1–V4 snapshots (+ safe native importer) |
| **Streaming Memory** | Fixed-size flat `hs_stream` buffer per open stream | Multiplexed worker pool with 8B–30B inline/prefix slots for idle streams |
| **Memory Safety** | Unsafe C/C++ compiler & runtime | Safe Rust core; tightly scoped `unsafe` only for SIMD intrinsics and C FFI boundaries |
| **Chimera Verifier** | Bundled C PCRE 8.41 | Rust `fancy-regex` VM + custom `replay::Program` |
| **Kingfisher 606-Rule Perf** | Baseline (macOS ARM64, Linux x64/ARM64, Windows x64) | **30–57× faster compile**, **2.5–3.5× faster reload**, **-2.8% to -13.6% warm scan latency**, **1.4–2.6× faster plain scan**, **-68% cache**, **-8% to -35% peak RAM** |

### Main Trade-Offs to Know

1. **Cold vs. Warm Scans:** Lazy DFA population inside `Scratch` makes compilation 30–57× faster and caches 68% smaller, while incurring a tiny warmup on the very first scan of a brand-new worker (already amortized by the second scan; combined `reload + first scan` is >2× faster than native).
2. **Callback Tie Ordering:** Callback order at identical end offsets can differ from C++ Vectorscan (though full match sets and Kingfisher's 606-rule SDK callbacks match 100%).
3. **Separate Caches:** `VSRD` snapshots and native 5.4.13 bytecode are distinct formats; keep separate cache keys per backend.

---

## Further Reading

- [vectorscan/ARCHITECTURE.md](vectorscan/ARCHITECTURE.md) — Complete technical architecture, all diagrams, and full subsystem-by-subsystem C/C++ comparison.
- [vectorscan/PERFORMANCE.md](vectorscan/PERFORMANCE.md) — Cross-platform benchmark numbers and methodology.
- [PORT_PROGRESS.md](PORT_PROGRESS.md) — Compatibility matrix, parity tracking, and remaining edge cases.
- [VALIDATION.md](VALIDATION.md) — Differential, fuzzing, and upstream C++ test harness validation.
