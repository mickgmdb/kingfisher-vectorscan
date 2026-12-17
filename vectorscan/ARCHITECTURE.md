# Vectorscan Rust Port — Detailed Architecture

> For a concise, high-level executive summary, see the root [ARCHITECTURE.md](../ARCHITECTURE.md).

This document details the internal architecture of the pure-Rust port of [Vectorscan 5.4.13](https://github.com/Vectorcamp/vectorscan) (`vectorscan`, `vectorscan-capi`, `kingfisher-vectorscan`, and `kingfisher-vectorscan-sys`), traces its compilation and runtime execution pipelines end to end, and compares its design directly against the original C/C++ Vectorscan 5.4.13 implementation.

---

## Table of Contents

1. [Design Goals & Scale](#1-design-goals--scale)
2. [Workspace & Crate Layering](#2-workspace--crate-layering)
3. [Compilation Pipeline](#3-compilation-pipeline)
   - [3.1 Fast Paths & Shared-Expression Deduplication](#31-fast-paths--shared-expression-deduplication)
   - [3.2 Parsing, Normalization & Prefiltering](#32-parsing-normalization--prefiltering)
   - [3.3 Graph Construction & Engine Selection](#33-graph-construction--engine-selection)
4. [Runtime Scanning Engines](#4-runtime-scanning-engines)
   - [4.1 HWLM & SIMD Acceleration Kernels](#41-hwlm--simd-acceleration-kernels)
   - [4.2 Rose Literal-Anchored Engine](#42-rose-literal-anchored-engine)
   - [4.3 LimEx Position NFA & Specialized Sub-Engines](#43-limex-position-nfa--specialized-sub-engines)
   - [4.4 Lazy Scratch-Resident McClellan DFA Cache](#44-lazy-scratch-resident-mcclellan-dfa-cache)
   - [4.5 Multi-Expression Literal Groups & Block Prefiltering](#45-multi-expression-literal-groups--block-prefiltering)
   - [4.6 Repeat, Castle, MPV & LBR Engines](#46-repeat-castle-mpv--lbr-engines)
5. [Reporting, SOM, Exhaustion & Logical Combinations](#5-reporting-som-exhaustion--logical-combinations)
6. [Execution Modes, Scratch Isolation & Stream Multiplexing](#6-execution-modes-scratch-isolation--stream-multiplexing)
7. [Serialization Formats & Native 5.4.13 Bytecode Importer](#7-serialization-formats--native-5413-bytecode-importer)
8. [C ABI (`vectorscan-capi`) & Chimera Hybrid Engine](#8-c-abi-vectorscan-capi--chimera-hybrid-engine)
9. [Detailed Comparison with Original C/C++ Vectorscan 5.4.13](#9-detailed-comparison-with-original-cc-vectorscan-5413)
   - [9.1 Subsystem-by-Subsystem Matrix](#91-subsystem-by-subsystem-matrix)
   - [9.2 Five Major Architectural Contrasts](#92-five-major-architectural-contrasts)
   - [9.3 Performance Profile & Trade-Offs](#93-performance-profile--trade-offs)
   - [9.4 Known Behavioral Differences & Boundaries](#94-known-behavioral-differences--boundaries)

---

## 1. Design Goals & Scale

The Rust port targets full API and matching compatibility with **Vectorscan 5.4.13** across block, vectored, streaming, and optional Chimera modes while eliminating the C++ toolchain, native dependency management, and target-specific bytecode fragility:

- **Zero C/C++ build dependencies by default:** Builds with Cargo and Rust 1.89+ alone—no CMake, Boost, Ragel, PCRE, or C++ runtime library. Only three non-optional crates are used in `vectorscan` (`bitflags`, `regex-syntax`, `thiserror`), plus optional `fancy-regex` for Chimera and `libc` in `vectorscan-capi`.
- **Single portable binary with runtime SIMD dispatch:** Compiles once per target architecture (x86_64, x86, aarch64, powerpc64, etc.) and selects `AVX-512BW`, `AVX2`, `SSSE3`, `SSE2`, `SSE4.2`, `BMI2`, `NEON`, `SVE`, `CRC`, `AltiVec/VSX`, or portable scalar kernels at runtime.
- **Memory-safe owned state & portable archives:** No raw interior pointers or relocatable bytecode offsets inside scanning engines; archives are little-endian, CRC32C-checksummed, and bounds-validated into owned Rust structures before execution.
- **Codebase footprint:** ~85.2k lines across 170 Rust source files (`vectorscan`: 159 files / ~81.5k LOC; `vectorscan-capi`: 8 files / ~2.8k LOC; `kingfisher-vectorscan`: 3 files / ~940 LOC), compared to ~206.1k lines across 640 C/C++/Ragel source files in vendored Vectorscan 5.4.13 (`src/` + `chimera/`).

---

## 2. Workspace & Crate Layering

The repository is organized as a 4-crate Cargo workspace so pure-Rust consumers, C ABI consumers, Kingfisher compatibility callers, and differential tests against the vendored C++ reference can all coexist cleanly.

```mermaid
flowchart TB
    subgraph Callers["Consumers & Test Harnesses"]
        App["Rust Applications / Kingfisher"]
        CApp["C / C++ Callers & Upstream Tests"]
        Diff["Differential & hscollider Tests"]
    end

    subgraph Workspace["Cargo Workspace"]
        KV["kingfisher-vectorscan<br/>(High-level compatibility API)<br/>features: rust (default) | native"]
        VS["vectorscan<br/>(Pure-Rust compiler, scanners & Chimera)<br/>features: chimera | internal-tests"]
        CAPI["vectorscan-capi<br/>(staticlib / cdylib / rlib C ABI)<br/>hs_* and optional ch_* symbols"]
        SYS["kingfisher-vectorscan-sys<br/>(Raw FFI bindings + vendored C++ 5.4.13)<br/>links = 'hs'"]
    end

    App -->|"default: pure Rust"| KV
    App -->|"standalone Rust API"| VS
    CApp -->|"hs_compile / hs_scan / ch_*"| CAPI
    Diff -->|"rust + native side-by-side"| KV

    KV -->|"feature = rust"| VS
    KV -->|"feature = native"| SYS
    CAPI --> VS
    SYS -.->|"default links Rust C ABI"| CAPI
    SYS -.->|"native / build-from-source / HYPERSCAN_ROOT"| CPP["Vendored C++ Vectorscan 5.4.13"]
```

| Crate | Role | Key Exports / Responsibilities |
| --- | --- | --- |
| `vectorscan` | Core standalone Rust engine | `BlockDatabase`, `StreamingDatabase`, `CompiledDatabase`, `Scanner`, `StreamState`, `Pattern`, `Flag`, `ScanMode`, `Ext`, `NativeDatabaseInfo`, optional `chimera` module |
| `vectorscan-capi` | C ABI wrapper | Exports `hs_compile*`, `hs_scan*`, `hs_open_stream`, `hs_serialize_database`, `hs_set_*_allocator`, and optional `ch_*` Chimera C functions; enforces `catch_unwind`, alignment, and handle validation |
| `kingfisher-vectorscan` | Compatibility facade | Preserves the `kingfisher-vectorscan` / `vectorscan-rs` API; defaults to `vectorscan` (`rust` feature), and exposes `native` alongside `kingfisher_vectorscan::rust` for differential testing |
| `kingfisher-vectorscan-sys` | Raw bindings & oracle | Provides `hs_*` raw FFI bindings and bundles the upstream Vectorscan 5.4.13 C/C++ reference source for oracle validation and optional native builds |

---

## 3. Compilation Pipeline

Every database compiles into an immutable, thread-safe `Arc<Program>` (`vectorscan/src/rust/mod.rs`). Compilation flows through specialized fast paths first before falling back to the general HIR/position-graph compiler and engine selector.

```mermaid
flowchart TD
    In["Vec&lt;Pattern&gt; + ScanMode + Vec&lt;Ext&gt; + literal"] --> Check["Validate count (&lt;= 8M), length (&lt;= 16 KiB),<br/>ordered IDs, flags & Ext"]
    Check --> Simple{"Block + ordered IDs +<br/>no Ext + simple::Plan?"}
    Simple -->|"Exact literal / bank /<br/>bounded class / shared tail"| FastOut["Arc&lt;Program&gt;<br/>(Noodle / Rose / Castle / Floating)"]
    Simple -->|"No"| Shared{"No Ext & duplicate<br/>expressions across IDs?"}
    Shared -->|"Yes"| SharedWrap["report::Shared deduplicates<br/>expressions, wraps build_general"]
    Shared -->|"No"| General["Program::build_general"]
    SharedWrap --> General

    General --> Parse["Per-pattern Parser<br/>control_verbs -> normalize -> regex-syntax AST<br/>-> HIR -> prefilter / prefilter_regions"]
    Parse --> Alias["Merge SOM aliases &amp;<br/>resolve QUIET / ordered aliases<br/>(report/ordering.rs)"]
    Alias --> Logic["logical::Logic::compile<br/>(HS_FLAG_COMBINATION trees)"]
    Logic --> Reduce["groups::reduce_start<br/>(if &gt;= 128 expressions, non-SOM)"]
    Reduce --> Float["rose::floating::Floating::split<br/>(extract pure floating literals)"]
    Float --> Select{"Engine Selection"}

    Select -->|"Single short literal"| E_Noodle["Engine::Noodle<br/>(ShortLiteral)"]
    Select -->|"Block & Rose-eligible"| E_Rose["Engine::Rose<br/>(19 specialized Trigger variants)"]
    Select -->|"General / Stream / Fuzzy /<br/>Multi-rule"| E_Limex["Engine::Limex<br/>(Position NFA + optional eager DFA<br/>+ prefixes / Castle / MPV / fixed::Run)"]

    E_Limex --> Grp["groups::Groups::triggered / build<br/>(literal triggers, anchor table, gates)"]
    E_Limex --> SubOpt["Boundary replay, final LF,<br/>compact single report, fixed chains"]
    Grp --> RepPlan["Select report::Plan &amp;<br/>compute single_eligible [u64; 2]"]
    SubOpt --> RepPlan
    E_Noodle --> RepPlan
    E_Rose --> RepPlan
    RepPlan --> Final["Arc&lt;Program&gt;<br/>(immutable, Send + Sync)"]
```

### 3.1 Fast Paths & Shared-Expression Deduplication

- **`simple::Plan` (`vectorscan/src/rust/simple.rs`):** For unflagged block-mode literal banks, single exact literals, fixed literal + bounded byte-class suffixes (e.g., `prefix[a-z]{4,8}`), or banks sharing a common suffix, compilation bypasses full AST/HIR construction and emits `Engine::Noodle`, `Engine::Rose`, `Castle`, or `Floating` directly. This makes large literal-bank compilation and V1 source-snapshot reloads dramatically faster.
- **`report::Shared` (`vectorscan/src/rust/report/shared.rs`):** When multiple external IDs share identical expressions (common in rule sets with alias IDs), `Shared` collapses them to representative patterns before compilation, then fans out callbacks at scan time and optionally builds LimEx class queues (`nfa.plan_class_queues`).

### 3.2 Parsing, Normalization & Prefiltering

- **Parser (`vectorscan/src/rust/parser.rs` & `parser/*`):**
  - Strips leading PCRE control verbs (`(*UTF8)`, `(*UTF)`, `(*UCP)`).
  - Plain ASCII byte sequences with empty flags short-circuit directly to `Hir::literal(bytes)` without building an AST.
  - Normalizes Vectorscan/PCRE syntax into the grammar accepted by `regex_syntax::ast::parse::ParserBuilder` (with a nesting limit of 128), rewriting Vectorscan-specific escapes, UCP character classes (`parser/ucp_table.rs`, `parser/unicode_set.rs`), and `PREFILTER` constructs (`prefilter.rs` handles lookarounds, conditionals, and backreferences via `SafeReferentVisitor`).
  - Uses `regex-syntax` **strictly as an AST/HIR parser**—never for regex compilation or execution.
  - Enforces Vectorscan anchor rules (rejecting embedded `^`/`$`), vacuous-match checks (`ALLOWEMPTY`), and reachability (`parser/graph.rs`, `parser/graph/depth.rs`), and applies `prefilter_regions::reduce` for `HS_FLAG_PREFILTER` patterns.

### 3.3 Graph Construction & Engine Selection

- **Graph Primitives (`vectorscan/src/rust/graph.rs`, `graph/build.rs`, `graph/optimize.rs`):** Provides a stable-ID directed multigraph `Graph<V, E>` and `Depth` lattice ported from Vectorscan's `util/ue2_graph.h` and `depth.h` for width bounds, reachability, and graph optimization.
- **Anchored Quick-Reject (`AnchoredKey` in `mod.rs`):** Single start-anchored block patterns extract a required 2-byte literal window within the first 64 bytes (`SWAR` 8-byte parallel scan) to reject non-matching blocks before touching worker state.
- **Floating Literal Extraction (`rose/floating.rs`):** Extracts pure literal expressions out of large NFA banks into a dedicated `Floating` literal matcher so the LimEx NFA only covers genuine regexes.
- **Engine Enum (`Program::engine`):**
  1. `Engine::Noodle(ShortLiteral)` — single 1–8 byte literal (exact or caseless).
  2. `Engine::Rose(rose::Rose)` — block-mode literal-anchored patterns (exhaustible, queued, leftfix, masked, delayed, tails, leaves, etc.).
  3. `Engine::Limex(Box<limex::Limex>)` — general position NFA covering streaming, fuzzy (`edit_distance`/`hamming_distance`), SOM, Unicode/UTF-8 assertions, and multi-expression rule banks; internally upgrades to eager DFAs (`Sheng`, `Gough`, `McClellan8`, `McClellan16`), `Castle`, `Mpv`, `fixed::Run`, `prefix::Program`, or lazy scratch-side McClellan DFAs.
  4. `Engine::Outfix(Box<database::Outfix>, bool)` — standalone validated DFA imported from a native Vectorscan 5.4.13 archive (no source patterns).

---

## 4. Runtime Scanning Engines

```mermaid
flowchart LR
    subgraph Entry["Program::scan_*"]
        AK["AnchoredKey /<br/>minimum_width guard"]
        FL["Floating Literal Bank<br/>(rose/floating.rs)"]
        GR["Literal Groups Prefilter<br/>(groups/block.rs &amp; stream.rs)"]
    end

    subgraph Engines["Core Engines"]
        N["ShortLiteral / Noodle<br/>(1-8B SIMD literal)"]
        R["Rose<br/>(19 literal-triggered<br/>role variants)"]
        L["LimEx Position NFA<br/>(64-bit bit-parallel<br/>sparse active words)"]
        O["Outfix<br/>(Imported native DFA)"]
    end

    subgraph SubEngines["LimEx Internal Accelerators &amp; Sub-Engines"]
        DFA["Eager DFAs:<br/>Sheng 16/32/64 | Gough (SOM)<br/>McClellan8 | McClellan16"]
        LAZY["Lazy McClellan Cache<br/>(in Scratch, flat Vec&lt;u8&gt; &amp; 16-bit rows)"]
        REP["Repeat Engines:<br/>Castle | MPV | LBR | fixed::Run"]
        PRE["Prefix / Suffix Triggers:<br/>prefix::Program | selection::Queues"]
    end

    subgraph SIMD["Portable SIMD Kernel Layer (shufti/ + hwlm/)"]
        K["Vermicelli | Shufti | DoubleShufti | Truffle<br/>Noodle | Teddy | 64-bit FDR"]
        ISA["Runtime Dispatch:<br/>x86: AVX-512BW / AVX2 / SSSE3 / SSE2 / BMI2<br/>ARM64: NEON / SVE (Linux) / CRC<br/>PPC64: AltiVec/VSX | Scalar fallback"]
    end

    AK --> FL
    AK --> GR
    GR -->|"active subset / roots"| L
    AK --> N
    AK --> R
    AK --> O
    L --> DFA
    L --> LAZY
    L --> REP
    L --> PRE
    N & R & FL & GR & DFA & REP & PRE --> K
    K --> ISA
```

### 4.1 HWLM & SIMD Acceleration Kernels

- **Byte & Class Scanners (`vectorscan/src/rust/shufti/`):**
  - `Vermicelli` / `Vermicelli16` / `DoubleVermicelli16`: 1-byte and 2-byte literal/caseless scans (`shufti/vermicelli.rs`, `shufti/wide.rs`).
  - `Shufti` & `DoubleShufti`: 16-byte nibble lookup tables (`lo[16]`, `hi[16]`) using `pshufb` / `vqtbl1q_u8` / `vperm` to test up to 8 byte-class buckets in parallel (`shufti.rs`, `shufti/double.rs`), with 4×16-byte unrolled `skip_groups` reduction.
  - `Truffle` & `WideTruffle`: Fallback when a character class requires more than 8 Shufti buckets.
  - **Runtime Dispatch:** Every kernel checks CPU capabilities dynamically via `std::arch::is_x86_feature_detected!` (`avx512bw`, `avx2`, `ssse3`, `sse2`, `sse4.2`, `bmi2`) and `std::arch::is_aarch64_feature_detected!` (`neon`, `sve` on Linux, `crc`), with PowerPC64 (`shufti/power.rs`) and portable scalar fallbacks. All AVX-512BW kernels use stable Rust 1.89 intrinsics.
- **Multi-Literal HWLM (`vectorscan/src/rust/hwlm.rs`, `hwlm/noodle.rs`, `hwlm/fdr.rs`):**
  - `Matcher` selects among six filter strategies based on literal count and widths:
    1. `Noodle` / `Shared` — single 1–8 byte literal (or shared prefix) with rarest 2-byte key.
    2. `Pairs` / `ShortPairs` — 2–8 literals using `DoubleShufti` over a common-delay 2-byte key + packed 64-bit word verification.
    3. `Packed` — 16–24 byte literals stored in contiguous `Box<[[u8; 24]]>` slabs (two loads, zero per-literal pointer chases).
    4. `Multiple(Triggers)` — Teddy (SIMD nibble-bucket candidate filter) and 64-bit `Fdr` (`hwlm/fdr.rs`, multiply-hash bucket confirmation with `ClassRuns`, `Key`, `Pairs`, and `Rolling` engines).
  - **De-monomorphized Dispatch:** `Matcher::scan`, `Noodle::scan`, and `Shufti::scan_runs` delegate through `&mut dyn FnMut(...) -> bool` (`*_dyn`) helpers so SIMD loops are compiled once instead of duplicated for every closure call site (reducing `vectorscan` `.text` size by ~50%).

### 4.2 Rose Literal-Anchored Engine

Ported from Vectorscan's `rose/` (`vectorscan/src/rust/rose.rs` and `rose/*`):

- Factors block-mode expressions into a **literal trigger** (longest/best literal) plus straight-line **confirmation `Role` checks** (`Check::Literal`, `Check::Class(Shufti, count)`, `Check::Look`, `Check::BeforeFinalLf`) at fixed offsets around the trigger.
- Dispatches across **19 specialized `Trigger` variants**: `Tails`, `Leaves`, `Suffixes`, `Queued`, `Exclusive`, `Delayed`, `Masked`, `Alternatives`, `SuffixPair`, `Leftfix`, `Chain`, `Bank`, `AnchoredBank`, `Anchored`, `Literal`, `Prefix`, `Class`, `Boundary`, and `Exhaustible`.
- When expressions have varying distances from trigger end to match end, a bounded **delay queue** (`rose/delayed.rs`, `rose/queued/`) interleaves pending reports in offset order; variable-width prefixes are verified backwards via `rose/leftfix/` without delay.

### 4.3 LimEx Position NFA & Specialized Sub-Engines

Ported from `src/nfa/limex_*` (`vectorscan/src/rust/limex.rs` and `limex/*`):

- **Bit-Parallel Glushkov NFA:** Positions are packed into 64-bit `Word`s. Each `Word` stores a `reach_map` index (interned via `ReachMaps` into `reach_maps: Vec<[u8; 256]>`), `shift` (forward 1-bit shift mask), `stay` (self-loop mask), and `exception` mask (positions with arbitrary outgoing `Edge`s, assertions, `ACCEPT`, or `SOM`).
- **Sparse Active-Word Tracking (`Active`):** Maintains `bits: Vec<u64>` alongside a compact `live: Vec<usize>` list of non-zero word indices so scanning a large multi-hundred-rule database touches only currently active words.
- **Start-State Acceleration (`limex/accel.rs`):** Computes the stop-byte set reachable from the start state and skips non-matching input spans using `Vermicelli`, `Shufti`, `DoubleShufti`, or offset-based acceleration (`accel/offset.rs`).
- **Eager DFAs (`limex/dfa.rs`):** When an NFA determinizes cleanly within strict size limits, compilation replaces byte-by-byte NFA stepping with an eager DFA:
  - **`Sheng` (`limex/sheng.rs`):** 16-, 32-, or 64-state shuffle DFA where each byte maps to a SIMD shuffle mask (`pshufb` / `vqtbl1q_u8`).
  - **`Gough` (`limex/gough.rs`):** Tagged SOM DFA (`<= 128` states, `<= 16` start registers) that resolves `MIN` operations at determinization time and executes compact `MOV`/`NEW` register updates at runtime.
  - **`McClellan8` / `McClellan16` (`limex/mcclellan/static16.rs`, `limex/mcclellan/eager.rs`):** Alphabet-compressed 8-bit and 16-bit DFAs with flood detection (`limex/flood.rs`) and acceleration.

### 4.4 Lazy Scratch-Resident McClellan DFA Cache

One of the defining architectural features of the Rust port (`vectorscan/src/rust/limex/mcclellan.rs`):

- For large multi-rule LimEx NFAs (such as Kingfisher's 606-rule secret-detection bank) where full ahead-of-time determinization would blow up memory or compile time, `Limex` builds a **compressed `Alphabet`** (partitioning bytes into equivalence classes while preserving 7 left-context categories: start/other, `\r`, `\n`, ASCII word, ASCII non-word, UTF-8 continuation, UTF-8 lead).
- Transition rows are determinized **lazily on demand inside per-worker `Scratch`**—keeping the shared `Arc<Program>` strictly immutable and ensuring cold scans produce identical results to warm scans.
- **Compact Flat Fast Path:** While reachable states remain small (`COMPACT_ROWS <= 64`, `FLAT_MAX_CELLS = 32_768`), transitions use a flat `cores: Vec<u8>` table with bit-packed flags (`ACCEPTING`, `OVERRIDE`), `Subset::flags`, `overrides_small` + `accept_overrides`, `accept_events` with `direct_emit` for single-report accepts, and an `eod_cache` (`EOD_UNKNOWN`/`EOD_NONE`/`EOD_UNCACHEABLE`).
- **Bounded Memory Caps:** Hard caps prevent unbounded growth (`ROW_LIMIT = 16_384`, `TABLE_LIMIT = 4 MiB`, `SPARSE_WORD_LIMIT = 1 MiB`), gracefully falling back to sparse NFA stepping if a pathological input overflows the cache.
- **Wide / Split-Stream Transitions:** Caches up to 8-byte inline transitions and split-stream transitions across chunk boundaries.

### 4.5 Multi-Expression Literal Groups & Block Prefiltering

Ported and extended from Rose's group concept (`vectorscan/src/rust/groups.rs`, `groups/block.rs`, `groups/stream.rs`, `groups/snapshot.rs`):

- Analyzes every expression in a large LimEx database to extract required literal triggers, byte-class spans, prefix/suffix lookaround `Context` checks (up to 8 `Check`s within a 128-byte window), and start-anchor `ByteSet`s.
- Partitions rules into **always-on** rules and **literal-triggered** rules (`inactive` count).
- **Block Scan Fast Path (`groups/block.rs`):**
  1. Scans the input block with `matcher: Triggers` (Teddy/FDR) and evaluates `PairBatch` / `Consumer` lookarounds.
  2. Checks anchored/first-byte rules with a **4-way unrolled 256-entry `anchor_table`** (`[u64; 256]`) and `always_non_anchor` / `anchor_always_mask` fast checks.
  3. On short buffers (`<= 256` bytes), runs `runs::observed` gate filtering (`gates`) to prune rules whose required byte-class runs cannot occur in the buffer.
  4. Computes the active rule bitmask (`select -> bool`) and calls **fused `enable_block`** on `Limex`, activating only the NFA/DFA roots (`Roots`) for rules whose prerequisites actually appeared. On plain text with no triggers, the LimEx NFA is skipped completely!
- **Streaming Groups (`groups/stream.rs`):** Maintains a bounded history window (`REWIND`) across chunk boundaries to fire triggers spanning write boundaries and activate rooted LimEx states.

### 4.6 Repeat, Castle, MPV & LBR Engines

- **`repeat` (`vectorscan/src/rust/repeat.rs`, `repeat/*`):** Implements all 8 Vectorscan bounded-repeat state models (`Ring`, `First`, `Last`, `Range`, `Bitmap`, `SparseOptimal`, `Trailer`, `Always`) plus Large Bounded Repeat (`Lbr`) with SIMD escape scanning.
- **`Castle` (`vectorscan/src/rust/castle.rs`):** Multi-tenant bounded repeat engine where a bank of literal tops feeds repeats sharing identical character reachability; a single escape scan terminates all active repeats simultaneously.
- **`Mpv` (`vectorscan/src/rust/mpv.rs`):** Multiple-Puff Vector grouping untriggered/triggered long repeats into "kilopuff" clusters scheduled by a min-heap (`containers/pqueue`).
- **`fixed::Run` (`vectorscan/src/rust/limex/fixed.rs`):** Accelerates single unanchored fixed class chains with 64–4,096 identical middle class positions (e.g., `[a-z]{2}[^a]{2048}[a-z]`).

---

## 5. Reporting, SOM, Exhaustion & Logical Combinations

- **`report::Plan` (`vectorscan/src/rust/report.rs`, `report/ordering.rs`, `report/class.rs`):** Selects the cheapest callback delivery path at compile time:
  - `Direct`: Zero-overhead direct callback invocation (Noodle, direct Rose, static byte DFAs).
  - `Classes` / `FinalPair`: Specialized block-mode class-ordered and trailing-newline pair plans.
  - `Offsets` / `Exhaustion`: Deduplicates per-offset aliases and tracks `SINGLEMATCH` exhaustion bitsets (`multibit` sparse trees in `multibit.rs`), accelerated for the first 128 reports by a bitmask `single_eligible: [u64; 2]` (preserving 8-byte C-allocator alignment).
  - `OrderedAliases` / `SomAliases`: Preserves Vectorscan alias flag rules (including mixed `QUIET`, `SINGLEMATCH`, `SOM_LEFTMOST`, and `FLIP_QUIET` lookahead offset adjustments).
- **Start of Match (`SOM_LEFTMOST`):** Tracked via `Gough` register DFAs (when small), `limex::Origins` (carrying earliest start per active NFA position), or fixed relative widths (`relative_width`), respecting streaming horizons (`SOM_SMALL = 2^16`, `SOM_MEDIUM = 2^32`, `SOM_LARGE = u64::MAX`).
- **Logical Combinations (`vectorscan/src/rust/logical.rs`, `logical/region.rs`):** Implements `HS_FLAG_COMBINATION` boolean expressions (`&`, `|`, `!`) with persistent leaf values and offset-scoped combination activation (`Dependents::Mask(u64)` fast path for <=64 combinations, sparse `List` beyond), plus `block_limit` early expiration for fully anchored logical banks and EOD evaluation for purely negative expressions.

---

## 6. Execution Modes, Scratch Isolation & Stream Multiplexing

```mermaid
sequenceDiagram
    participant App as Caller Thread
    participant DB as Program (Immutable Arc)
    participant Worker as StreamingScanner (1 per worker)
    participant Pool as Stream Slot Pool (255 inline + general)
    participant Scratch as Worker Scratch (Expanded NFA + Lazy DFA)

    App->>Worker: open_stream() -> StreamHandle A
    App->>Worker: open_stream() -> StreamHandle B
    App->>Worker: A.scan(chunk1)
    Worker->>Worker: AtomicU64 lease (Acquire)
    Worker->>Scratch: A already active? (zero pack/unpack)
    Scratch->>DB: Read immutable tables, update lazy DFA cache
    Scratch-->>App: Match callbacks (id, from, to, flags)

    App->>Worker: B.scan(chunk1)
    Worker->>Pool: Save A into Slot (Inline 30B / Prefix 16B / Heap)
    Pool->>Scratch: Restore B into Scratch
    Scratch-->>App: Match callbacks

    App->>Worker: A.compress()
    Worker-->>App: VSS\x05 + checksum + state + CRC32C
```

- **Thread Model:** `CompiledDatabase` / `BlockDatabase` / `StreamingDatabase` wrap an immutable `Arc<Program>` and are `Send + Sync`. Workers (`Scanner`, `BlockScanner`, `StreamingScanner`) own mutable `Scratch` space (temporary NFA bitvectors, report state, floating history, and the lazy McClellan DFA cache) and are created once per worker thread.
- **Block & Vectored Modes:** Block mode scans a single `&[u8]`. Vectored mode (`scan_vectored`) bridges slices without coalescing the full input into one buffer, flushing end assertions only after the final slice.
- **Multiplexed Streaming (`vectorscan/src/rust/stream.rs`):**
  - A single `StreamingScanner` worker multiplexes arbitrarily many interleaved `Stream` handles while maintaining only **one** expanded NFA/DFA `Scratch`.
  - Consecutive writes to the same stream require **zero** state packing/unpacking.
  - Switching streams suspends the active stream into compact `Slot` representations: `New`, `Prefix(u64, [u8; 16])`, `Inline(u8, [u8; 30])`, `Heap(Box<[u8]>)`, or `Terminated(u64)`.
  - For compact fixed-history databases, the first 255 streams on a worker share a dense array of 8-byte records; short-literal and small-DFA streams store a transition byte inline.
  - An `AtomicU64` lease (`SCANNING`, `POOL_BUSY`, active key) guards worker reentrancy without OS mutex overhead on the hot path.
- **Stream Checkpoints (`vectorscan/src/rust/checkpoint.rs`):** `Scanner::compress()` / `CompiledDatabase::expand()` serialize live stream state, report exhaustion, logic state, and bounded history into a `VSS\x05` frame bound to the program's 4-byte checksum and verified with CRC32C.

---

## 7. Serialization Formats & Native 5.4.13 Bytecode Importer

### Portable Rust Snapshots (`VSRD` — `vectorscan/src/rust/database.rs`)

All Rust archives are little-endian, target-independent (`PLATFORM = 0`), framed with a 24-byte header (`b"VSRD"`, version, mode, platform, length) and a trailing hardware-accelerated CRC32C (`SSE4.2` / ARM64 `crc` / table fallback in `database/checksum.rs`):

| Version | Tag | Contents | Reload Behavior |
| --- | --- | --- | --- |
| **V1** | `SOURCE` | Compiler inputs (`Pattern` expressions, flags, IDs, `Ext`, literal flag) | Recompiles on load (fast via `simple::Plan` for literal banks) |
| **V2** | `BLOCK` | V1 source + validated block LimEx transition tables + optional `Groups` snapshot | Direct table decode + local SIMD accel rebuild (no re-parsing or NFA compilation) |
| **V3** | `STREAM` | V1 source + rooted streaming `Groups` + precomputed McClellan rows | Direct table decode for eligible streaming databases |
| **V4** | `OUTFIX` | Validated standalone DFA transitions + report tables (no source patterns) | Used when re-serializing standalone DFAs imported from native 5.4.13 databases |

Every external count is checked against compiler maximums and remaining byte length (`Reader::count`) before reserving memory. Checksums detect corruption only (not cryptographic authentication).

### Safe Native 5.4.13 Importer (`vectorscan/src/rust/database/native.rs` & `native/*`)

`NativeDatabaseInfo::parse` and `CompiledDatabase::deserialize` can inspect and selectively import serialized **C++ Vectorscan 5.4.13** databases (`0xdbdbdbdb` magic, little- or big-endian):

- **Core security invariant:** The importer **never executes native bytecode and never casts serialized offsets into pointers**.
- It validates header fields, platform flags, and CRC32C, then structurally decodes supported native sub-engines and either recovers equivalent source patterns or converts verified transition tables into safe Rust `Outfix` / `Program` structures:
  - Literal sets (`Noodle`, `Teddy`, `FDR`, shared suffixes, delayed bytes, long-literal history tables, end-anchored `\z`/`$`/`\Z`).
  - Fixed-width Rose lookarounds (byte/mask/class/Shufti checks within 2–128 bytes + offset range guards).
  - Standalone and triggered `MPV` runs, selected `LimEx32`–`LimEx512` class/repeat chains.
  - Standalone `Sheng`, `McClellan8`/`16` (including Sherman sparse rows and wide chains), and `McSheng` DFAs (both floating and start-anchored).
- Unsupported native layouts fail cleanly with an error so callers know to recompile from original patterns.

---

## 8. C ABI (`vectorscan-capi`) & Chimera Hybrid Engine

### C ABI Layer (`vectorscan-capi/src/`)

```mermaid
flowchart LR
    C["C / C++ Caller"] -->|"hs_* / ch_*"| Guard["status(): catch_unwind<br/>+ pointer/magic/align check"]
    Guard --> Alloc["alloc.rs<br/>4 custom allocator slots:<br/>Database | Misc | Scratch | Stream<br/>(8-byte alignment enforced)"]
    Guard --> DB["hs_database_t (64B repr(C))<br/>magic 0xdbdbdbdb + VSRD payload<br/>owned ptr OR _at MappingIndex"]
    Guard --> SCR["hs_scratch_t<br/>magic 0x53524348 + AtomicBool busy<br/>+ UnsafeCell&lt;Worker&gt;"]
    DB --> Core["vectorscan::CompiledDatabase"]
    SCR --> Scanner["vectorscan::Scanner"]
```

- **Database Handle Layout (`database.rs`):** 64-byte `#[repr(C)] hs_database_t` mirrors upstream `src/database.h` through `bytecode`, followed by the serialized `VSRD` payload. Owned databases hold a live `*mut CompiledDatabase`; caller-owned `hs_deserialize_database_at` mappings store **no Rust pointers** (so callers can drop/unmap memory without `hs_free_database`) and bind scanners via `MappingIndex` (`address`, `generation`, `length`, `checksum`).
- **Scratch Exclusion (`runtime.rs`):** `hs_scratch_t` carries a magic cookie, self-pointer check (`owner == self`), 8-byte alignment check, and an `AtomicBool` `busy` lock returning `HS_SCRATCH_IN_USE` on concurrent/reentrant misuse. Both `hs_free_*` and `ch_free_*` zero `magic` before deallocation to harden against double-free and use-after-free.
- **Custom Allocators (`alloc.rs`):** Supports `hs_set_allocator` and all four per-kind setters (`Database`, `Misc`, `Scratch`, `Stream`), releasing the global `RwLock` before invoking foreign callbacks and enforcing `HS_BAD_ALLOC` on misaligned pointers.
- **Panic Safety (`lib.rs`):** Every `extern "C"` entrypoint wraps execution in `std::panic::catch_unwind`, translating panics to `HS_UNKNOWN_ERROR` so Rust never unwinds across FFI.

### Chimera Hybrid Engine (`vectorscan/src/chimera.rs` & `chimera/*`, `vectorscan-capi/src/chimera.rs`)

- **Two-Stage Hybrid Architecture:** Mirrors upstream Chimera's design of pairing a multi-pattern Vectorscan front end with a backtracking PCRE-feature verifier (supporting captures, backreferences, lookarounds, and branch resets):
  1. **Front End:** Compiles prefiltered expressions into a Vectorscan `CompiledDatabase` to locate candidate patterns/regions in parallel.
  2. **Verifier (`Rule::Matcher`):** Uses `fancy-regex` (`BytesMode`) for general PCRE constructs and a custom Rust `replay::Program` (`chimera/replay.rs`) for direct execution, non-ASCII caseless backreferences, and branch-reset capture layouts (`chimera/branch_reset.rs`), enforcing match and recursion limits (`chimera/limits.rs`, `ScanError::MatchLimit` / `RecursionLimit`).
  3. **Result Merger:** Merges non-overlapping per-pattern matches via a min-heap (`BinaryHeap<Reverse<...>>`) ordered by `(end, start, internal_index)`.

---

## 9. Detailed Comparison with Original C/C++ Vectorscan 5.4.13

### 9.1 Subsystem-by-Subsystem Matrix

| Dimension | Original C/C++ Vectorscan 5.4.13 | Rust Port (`vectorscan` + `vectorscan-capi`) |
| --- | --- | --- |
| **Language & Scale** | C++17 (compiler) + C11 (runtime) + Ragel; ~206k LOC / 640 files | Pure Rust (edition 2021, MSRV 1.89); ~85k LOC / 170 files |
| **Build & Dependencies** | CMake, C/C++ compiler, Boost >= 1.57, Ragel, PCRE 8.41 (Chimera), Python | Cargo + `rustc` 1.89+; 3 core crates (`bitflags`, `regex-syntax`, `thiserror`), optional `fancy-regex` |
| **Parser & Front-End IR** | Ragel state machine (`parser/Parser.rl`) -> custom `Component` AST -> `NGHolder` (Boost Graph Library NFAGraph) | `parser.rs` normalizer + `regex-syntax` AST/HIR (parser-only) -> `graph::Graph` + direct HIR analysis |
| **Global Compiler Pipeline** | Heavy multi-pass graph analysis (`ng_*`: Som, Repeat, Rose split, Castle, Tamarama, SmallWrite, Haig/Gough, McClellan, Sheng, FDR/Teddy) generating flat bytecode blobs | Fast-path `simple::Plan` + `report::Shared` -> `Floating` split -> `Noodle` / `Rose` / `Limex` + `Groups` trigger synthesis -> `Arc<Program>` |
| **DFA Strategy** | Strictly **ahead-of-time** during `hs_compile` (McClellan 8/16, Sheng 16/32/64, McSheng, Gough, SmallWrite DFAs); compile can take seconds on 600+ rules | Hybrid: **eager** DFAs (`Sheng`, `Gough`, `McClellan8/16`) when small, plus **lazy on-demand scratch-resident McClellan DFA cache** (flat `Vec<u8>` + bounded 16-bit rows) for large LimEx banks |
| **Multi-Rule Filtering** | Rose bytecode VM (`program_runtime.c`) executing per-role instructions with always-on vs anchored/floating groups & Tamarama sub-engines | `groups::Groups` (Teddy/FDR triggers + 4-way unrolled 256B `anchor_table` + short-buffer `runs::observed` + fused `enable_block` activating only matched LimEx roots) + `Rose` 19 specialized Rust `Trigger` variants |
| **Literal Matching (HWLM)** | Noodle, Teddy, Fat Teddy, FDR with per-ISA C/C++ template instantiations | Noodle, Pairs/ShortPairs, Packed 24B slabs, Teddy, 64-bit FDR with de-monomorphized `*_dyn` callbacks |
| **SIMD & CPU Dispatch** | Compile-time ISA targeting (`-march=...`) or **fat runtime** compiling all runtime `.c` files multiple times (`dispatcher.c` + IFUNC/function pointers per ISA) | **Single binary** with fine-grained runtime CPU feature checks (`is_x86_feature_detected!`, `is_aarch64_feature_detected!`) across AVX-512BW, AVX2, SSSE3, SSE2, BMI2, SSE4.2, NEON, SVE, CRC, AltiVec/VSX, and scalar |
| **Database Memory Model** | Single contiguous flat bytecode allocation containing relative offsets cast to structs/pointers at scan time | Immutable `Arc<Program>` of owned Rust structs; C ABI embeds `VSRD` archive beside a 64B header (no pointers inside `_at` mappings) |
| **Serialization & Portability** | CPU/ISA-specific and version-specific flat bytecode (`hs_platform_info_t`); not portable across architectures or ISA tiers | Target-independent little-endian `VSRD` V1–V4 snapshots (`PLATFORM = 0`) with CRC32C and full bounds validation; plus safe structural importer for a subset of native 5.4.13 databases |
| **Scratch & Threading** | Immutable database + mutable per-thread `hs_scratch_t` holding NFA state, delay queues, dedupe logs, and SOM slots | Immutable `Arc<Program>` + mutable per-worker `Scratch` holding NFA state, report state, AND the lazy McClellan DFA cache |
| **Streaming State** | Fixed-size flat `hs_stream` byte buffer allocated per stream (`hs_stream_size`); manual `hs_compress_stream` bit-packing | Multiplexed worker pool with lock-free `AtomicU64` lease, 255-entry inline 8B history array, compact `Slot` variants (`Inline(30B)`, `Prefix(16B)`, `Heap`), and `VSS\x05` checkpoints |
| **Small-Write Engine** | Separate compiled `SmallWrite` DFA (`src/smallwrite/`) invoked for short blocks (< ~70B) | Handled via `AnchoredKey`, `runs::observed` (`<= 256B`), compact flat McClellan DFA rows, and `report::Index` short/small-write alias rules |
| **Chimera Backend** | Vectorscan prefilter + bundled C **PCRE 8.41** (`chimera/ch_runtime.c`) | Vectorscan Rust prefilter + Rust **`fancy-regex`** VM + custom `replay::Program` for branch-reset/caseless-ref |
| **Memory Safety & FFI** | Unsafe C/C++ throughout compiler & runtime; corrupted serialized blobs can cause UB if CRC bypassed or misaligned | Safe Rust for parser, compiler, graph, reporting, serialization, and state; tightly scoped `unsafe` strictly for SIMD intrinsics and `vectorscan-capi` FFI pointers (with `catch_unwind` + magic zeroing) |

### 9.2 Five Major Architectural Contrasts

```mermaid
flowchart TB
    subgraph CPP["Original C/C++ Vectorscan 5.4.13"]
        C1["Compile Time (Heavy AOT)<br/>Ragel -> Boost NFAGraph -> Full Rose Split<br/>-> Eager DFAs + SmallWrite + Tamarama"]
        C2["Artifact: Flat ISA-Specific Bytecode Blob<br/>(Pointer/offset casts, fat runtime dispatch)"]
        C3["Scan Time<br/>Rose Bytecode Interpreter -> Fixed AOT Engines<br/>(Large cache, fast cold scan, slower compile)"]
        C1 --> C2 --> C3
    end

    subgraph RUST["Rust Port (vectorscan)"]
        R1["Compile Time (Lightweight)<br/>regex-syntax HIR -> Fast Paths / Rose / LimEx<br/>+ Groups Trigger &amp; Anchor Tables"]
        R2["Artifact: Safe Arc&lt;Program&gt; &amp; Portable VSRD<br/>(Single binary, runtime SIMD dispatch)"]
        R3["Scan Time<br/>Groups Prefilter -> Selective LimEx Roots<br/>+ Lazy Scratch McClellan DFA Cache<br/>(Tiny cache, 30-57x faster compile, beats warm scan)"]
        R1 --> R2 --> R3
    end
```

1. **Ahead-of-Time Global Rose Bytecode (C++) vs. Composable Dispatch + Lazy Scratch DFA + Group Filtering (Rust):**
   - C++ Vectorscan invests heavily at compile time to decompose all patterns into a unified Rose bytecode program (`rose_program.h`, `program_runtime.c`), merging suffixes into Tamarama/McClellan/Sheng engines and emitting a separate SmallWrite DFA. This produces large multi-megabyte compiled images and multi-second compile times on 600+ regexes.
   - The Rust port keeps compilation lightweight (30×–57× faster on Kingfisher's 606 rules) by preserving clean Rust enum engines, prefiltering multi-rule banks via `groups::Groups` (Teddy/FDR + 4-way unrolled anchor bitmap + short-buffer class gates + fused `enable_block`), and lazily determinizing only the actually visited LimEx NFA subsets into a bounded flat-`Vec<u8>` McClellan DFA cache inside `Scratch`.
2. **Fat Multi-Compilation (C++) vs. Runtime SIMD Dispatch (Rust):**
   - C++ Vectorscan achieves portable binaries by compiling the entire runtime multiple times with different compiler flags (SSE3, AVX2, AVX-512, AVX-512VBMI) and wiring a runtime `dispatcher.c` jump table—inflating build time and binary size.
   - Rust compiles one portable artifact and uses `#[target_feature(enable = "...")]` leaf kernels gated by runtime CPU detection, combined with de-monomorphized `*_dyn` scanners so hot SIMD loops are not duplicated per caller.
3. **Flat Offset Bytecode (C++) vs. Owned Rust Structures & Versioned `VSRD` Snapshots:**
   - C++ treats `hs_database_t` as a relocatable flat C byte array whose internal offsets are reinterpreted as engine structs at runtime; serialized databases are tied to the producer's ISA/platform.
   - Rust stores immutable owned structures in `Arc<Program>`, serializes portable little-endian `VSRD` V1–V4 snapshots validated on load, and provides a safe structural importer (`database/native/`) that lifts supported C++ 5.4.13 blobs without ever executing native bytecode.
4. **Fixed Per-Stream Structs (C++) vs. Multiplexed Slot Pool (Rust):**
   - C++ allocates a fixed `hs_stream_size` byte block per open stream and writes state directly into it on every `hs_scan_stream`.
   - Rust decouples the active expanded `Scratch` (one per worker) from suspended stream handles, storing inactive streams in compact inline/prefix/heap slots (down to 8 bytes in the 255-entry history pool), trading a fast pack/unpack on stream switch for dramatically lower memory across thousands of concurrent idle streams.
5. **Ragel/Boost/PCRE (C++) vs. `regex-syntax`/`fancy-regex` (Rust):**
   - Replacing Ragel + Boost Graph Library with `regex-syntax` (strictly for parsing) and `graph::Graph` shrinks the compiler dramatically and eliminates C++ template build times. For Chimera, replacing C PCRE 8.41 with Rust `fancy-regex` + `chimera/replay.rs` keeps the entire stack memory-safe, though subtle PCRE edge cases and work-limit semantics can differ.

### 9.3 Performance Profile & Trade-Offs

Measured on native hardware against Vectorscan 5.4.13 on the 606-rule Kingfisher SDK workload (Round 235, see [PERFORMANCE.md](PERFORMANCE.md) for full methodology and corpus/small-pattern breakdowns):

| Metric (Kingfisher 606 Rules) | macOS ARM64 | Linux ARM64 | Linux x64 | Windows x64 |
| --- | --- | --- | --- | --- |
| **Compile + Store** | **35.9× faster** | **34.7× faster** | **56.9× faster** | **30.5× faster** |
| **Snapshot Reload** | **3.47× faster** | **2.61× faster** | **2.48× faster** | **2.70× faster** |
| **Warm Scan (matching inputs)** | **-13.6% latency** | **-10.9% latency** | **-5.8% latency** | **-2.8% latency** |
| **Plain-Text Warm Throughput** | **2.58× faster** | **1.83× faster** | **1.75× faster** | **1.36× faster** |
| **Serialized Cache Size** | **-67.9%** (1.03 vs 3.22 MB) | **-68.0%** | **-68.0%** | **-67.6%** |
| **Peak Process Memory** | **-34.9%** | **-9.6%** | **-9.4%** | **-8.3%** |

**Architectural trade-off to keep in mind:** Because the McClellan DFA cache in `Scratch` is populated lazily on first use, the very first cold scan of a freshly reloaded database pays a small warmup cost compared to C++'s fully AOT DFAs (e.g., +0.62 ms / +2.2% on Linux x64 first scan alone, though `reload + first scan` combined is still **2.23× faster** than native). Once warmed on the worker's `Scratch`, Rust outperforms native across all four platforms.

### 9.4 Known Behavioral Differences & Boundaries

- **Callback Ordering:** Match callback order at identical end offsets can differ from C++ Vectorscan 5.4.13 (which can affect which callback triggers `Scan::Terminate` early). Complete match sets and offsets match across `differential` (91/91), `hscollider` (25/25), and Kingfisher's 606-rule SDK (588/588 callbacks and 357/357 findings in exact order).
- **Cache Compatibility:** Rust `VSRD` snapshots and native C++ bytecode are distinct formats—use separate cache keys when running both backends.
- **Unicode Graph Limits:** Because Rust's position graph shares UTF-8 prefixes and checks `max_offset` directly instead of synthesizing anchored bounded repeats (as in native `ng_extparam.cpp`), Rust successfully compiles several large Unicode `UTF8 | UCP | SOM_LEFTMOST` and `max_offset` expressions that native Vectorscan 5.4.13 rejects with `Pattern is too large.` (documented in [vectorscan/README.md](README.md)).
- **Chimera Semantics:** `fancy-regex` + `replay::Program` covers the vast majority of Chimera tests (262/262 upstream Chimera C++ tests pass), but PCRE-specific edge syntax and match/recursion limit boundaries should still be verified for custom PCRE rules.
- **Tracked Edge Cases:** See [PORT_PROGRESS.md](../PORT_PROGRESS.md) for current parity status and remaining tracked edge cases.
