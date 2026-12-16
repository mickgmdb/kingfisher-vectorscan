# vectorscan-capi

This crate exports Vectorscan 5.4.13's public `hs_*` functions from the Rust
engine. Build with `cargo build --release -p vectorscan-capi`. The static
and shared libraries are named `vectorscan_capi`. Use the matching upstream
`hs.h`, `hs_common.h`, `hs_compile.h` and `hs_runtime.h` headers. Use
the `vectorscan` crate directly for Rust applications.

Build with `cargo build --release -p vectorscan-capi --features chimera`
to include the `ch_*` functions for use with upstream `ch.h`. The Rust
verifier can differ from PCRE in syntax, diagnostics and matching limits.

The Rust backend provides portable fallback paths, so `hs_valid_platform`
returns `HS_SUCCESS`. On x86, `hs_populate_platform` reports the detected
tuning family and supported AVX2, AVX-512BW and AVX-512VBMI flags.
Other architectures report generic tuning and zero feature bits, as in
Vectorscan 5.4.13. The compiler checks the target hints and builds a
portable database. The scanner selects CPU-specific kernels at runtime.

Follow the upstream lifetime, alignment, callback and allocator requirements.
The C handle sizes reported by `hs_database_size`, `hs_scratch_size` and
`hs_stream_size` cover their respective allocator requests. Always use
`hs_serialized_database_size` to allocate space for
`hs_deserialize_database_at`. A V3 stream mapping stores all the compiled
tables and can require more space than the handle returned by
`hs_compile` or `hs_deserialize_database`. A resident V3 handle keeps the
source archive and regenerates the tables from the decoded program on
serialization. Caller-owned mappings contain no Rust pointers.

Imported Vectorscan 5.4.13 databases keep the original mapping size.
If the translated program would exceed that size, the mapping stores
the native header and bytecode without the unused trailing padding.
Loading that mapping repeats the checked import. Serialization still
returns the portable Rust archive.

Stream handles pack repeated sequences if doing so saves at least one
eighth of the archive. This applies to V1 sources from 8 KiB to 1 MiB
and V3 mapped tables from 8 KiB to 4 MiB. Sizing and loading these handles
costs an extra pass over the archive. V1 streams recompile on load.
V3 restores validated streaming tables directly. Serialization returns
the original archive format in both cases.
Use the serialization, clone and stream copy functions to duplicate handles.

Measure total memory separately. The Rust allocator holds decoded programs,
worker tables and any stream history that outgrows the inline storage. A
scanner validates its mapping on first use, then compares the address,
generation, length and stored checksum on later scans. Keep database
contents immutable. Reinitializing the same region with
`hs_deserialize_database_at` gives it a fresh generation. Independent
workers and streams can share a decoded program for the same live
mapping. The index stores weak references for the first 32 live mappings
in fixed storage. An overflow list grows on demand and releases its
allocation when empty. Opening another stream on the same live mapping
uses its current binding. A new initialization gives the mapping a
different identity. The last owner releases the program and its index
entry. Budget space for the mapped archive, a single decoded program and
a scratch allocation for each worker.

The Rust engine writes portable Rust databases and stream checkpoints.
The serialized info and size calls also recognize Vectorscan 5.4.13
databases in either byte order. The importer accepts known SIMD flags even if the
local CPU lacks those instructions. Unknown platform bits return
`HS_DB_PLATFORM_ERROR` during deserialization. Metadata remains readable
for archives with a valid header and checksum.

For big-endian images, both loaders support a single Noodle literal
without a separate history table or a standalone Sheng16 or McClellan8
DFA with a single report program and no end-of-data reports. These cases
were tested with converted fixtures.

For little-endian images, both loaders can translate supported Noodle,
Teddy and FDR literal programs and standalone Sheng, McSheng and
McClellan DFAs with simple reports to Rust. Imported DFA tables serialize
as portable V4 archives. An in-place translation must fit the mapping
size returned by `hs_serialized_database_size`.
Other native programs return
`HS_INVALID` and require recompilation from the original patterns.
Recreate native stream checkpoints with the Rust engine.

See `PORT_PROGRESS.md` in the source checkout for test commands and gaps.
