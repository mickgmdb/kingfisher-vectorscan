# Measuring the Rust port

See the [Kingfisher CLI comparison](#round-233--kingfisher-cli-on-macos-arm64)
for the effect on a local working-tree scan and the [Kingfisher SDK](#kingfisher-sdk)
for measurements on bundled examples. Earlier tables document development
builds and the workloads used to tune them.

The reference is Vectorscan 5.4.13. The original measurements used an Apple M4 Max,
macOS 27.2.1 on ARM64, Rust 1.99.0 and Cargo release builds. The native
library was either the installed `5.4.13 2026-08-23` or the vendored
release build `5.4.13 2026-12-13` for the Kingfisher block and stream runs. Other builds ran on the host during
parts of this work. The early 606-rule block and streaming measurements
predate the change to expand optional bytes during streaming. Treat the numbers as machine-specific observations.
They do not establish a speedup for arbitrary patterns or hardware.
See [Small block databases](SMALL_PATTERNS.md) for 47 additional rule
sets, including 12 that track leftmost start offsets.

## Compiler selection

The minimum compiler is Rust 1.89. It provides stable x86-64 AVX-512BW
intrinsics and lets the crate include these kernels without a compiler
version probe. Dispatch checks CPU features at runtime. Older x86-64
processors still use AVX2, SSE or scalar implementations.

These measurements isolate compiler choice on the same pre-change code
(snapshot 48). Seven alternating release runs on Apple M4 Max used the
606-rule corpus. Throughput is the median in MiB/s. Stream pass 1 is
measured with a fresh worker in the passes test. The first stream in a
new process is a separate measurement.

| Measurement | Rust 1.73 | Rust 1.89 | Rust 1.99 |
| --- | ---: | ---: | ---: |
| Examples, 4 KiB stream pass 1 | 62.045 | 68.033 | 72.394 |
| Examples, 4 KiB steady stream | 176.946 | 185.218 | 186.973 |
| Examples, 64-byte stream pass 1 | 43.024 | 47.040 | 49.446 |
| Source, first block | 819.59 | 907.55 | 851.53 |
| Source, warmed block | 1,526.38 | 1,623.03 | 1,696.29 |
| Block database bytes | 1,533,266 | 1,533,266 | 1,533,266 |

The 4 KiB first-pass worker size was 41,936 bytes on 1.73 and 41,928
on the other two compilers. For new builds use a current stable toolchain
and recheck the workload of interest. The table compares Rust compilers
only. See the sections below for comparisons with native Vectorscan.

On Ubuntu 22.04, Xeon Platinum 8375C, seven runs per compiler of the
same snapshot gave the following medians. The three builds rotated
positions each round and ran on one pinned logical CPU. Each executable
used its compiler's supported kernels. In particular, 1.73 lacks the
stable AVX-512BW path, so these numbers include the change in CPU dispatch.

| Measurement | Rust 1.73 | Rust 1.89 | Rust 1.99 |
| --- | ---: | ---: | ---: |
| Examples, 4 KiB stream pass 1 (MiB/s) | 22.777 | 26.058 | 27.808 |
| Examples, 4 KiB steady stream (MiB/s) | 48.719 | 82.588 | 85.564 |
| Examples, 64-byte stream pass 1 (MiB/s) | 15.098 | 15.599 | 16.102 |
| Source, first block (MiB/s) | 445.56 | 531.55 | 549.30 |
| Source, warmed block (MiB/s) | 542.91 | 739.34 | 712.66 |
| Logs, warmed block (MiB/s) | 797.16 | 1,105.87 | 1,103.29 |
| Block compile (ms) | 88.268 | 84.470 | 80.857 |
| Block database bytes | 1,533,258 | 1,533,258 | 1,533,258 |

An independent kernel test pinned each process to one logical CPU.
Seven alternating trials measured no-match searches over a repeated
69-byte ASCII line, with 1,024 lines in the buffer. Each trial ran at
least 120 ms. Medians below are MiB/s over the in-cache input. The
two 1.89 columns use identical code with AVX-512BW disabled or enabled
at build time. Both 1.97 and 1.99 include AVX-512BW.

| Search | 1.89 disabled | 1.89 enabled | 1.97 | 1.99 |
| --- | ---: | ---: | ---: | ---: |
| Decimal digit | 41,317 | 60,160 | 59,850 | 59,788 |
| Single byte | 36,664 | 94,203 | 56,029 | 56,924 |
| Literal pair | 27,717 | 46,770 | 46,924 | 47,113 |
| Reverse caseless pair | 28,510 | 45,768 | 43,899 | 43,768 |
| Double Shufti | 21,927 | 32,064 | 31,983 | 32,021 |

On Windows Server 2022 x86-64, five alternating runs of snapshot 49
compared two MSVC builds of the Rust engine. Event counts agreed for
all three scenarios (`block-matches`, `stream-first`, `stream-passes`).
Of 82 throughput medians, 49 were higher with 1.97, 19 with 1.99, and
14 tied at the reported precision. Small changes varied by workload.
The compiler comparison does not support raising the minimum past 1.89.

| Measurement | Rust 1.97 | Rust 1.99 |
| --- | ---: | ---: |
| Joined examples, first block (MiB/s) | 28.22 | 27.53 |
| Examples, 4 KiB first stream (MiB/s) | 23.833 | 23.560 |
| Examples, 4 KiB warm stream (MiB/s) | 30.953 | 31.225 |
| Examples, 4 KiB stream pass 1 (MiB/s) | 27.567 | 27.489 |
| Examples, 4 KiB steady stream (MiB/s) | 83.960 | 82.877 |
| Examples, 4 KiB first-pass worker bytes | 41,920 | 41,920 |
| Block database bytes | 1,533,258 | 1,533,258 |

## Kingfisher rules

The `corpus` example compiles all 606 rules together. The first three
rows have zero matches, using generated HTTP requests, deterministic
pseudorandom text and repeated files from the wrapper checkout. The
remaining rows use 621 examples, first individually, then joined with LF.
We also varied the joined input across 192 blocks, recording 80,843
callbacks and 75.47 MiB/s in Rust versus 53.95 MiB/s in native code.
Comparing all 1,582 blocks gave identical multisets of 83,751 callback
tuples. Order differed on 259 blocks.

Rates are MiB/s, medians of five alternating process pairs per workload.
Each process used at least 93% of elapsed time as CPU time. Misses reused
a scanner, warming each input for at least 330 ms. Match workloads used
a fresh scanner for each row. The warm sample is the median of another
30 passes. First scans include the cost of filling any lazy tables.
The first source scan was 1.6% slower in Rust. The warmed scan was 14% faster.

| Input | Native first | Rust first | Native warm | Rust warm |
| --- | ---: | ---: | ---: | ---: |
| Logs | 369.32 | 1,809.83 | 404.12 | 2,188.58 |
| Printable | 415.24 | 1,185.91 | 540.64 | 2,219.67 |
| Source | 606.41 | 596.63 | 1,135.52 | 1,293.65 |
| 621 individual examples | 40.13 | 45.90 | 55.14 | 71.29 |
| First 4 KiB | 45.82 | 48.63 | 71.95 | 134.70 |
| 11 blocks up to 4 KiB each | 40.73 | 53.56 | 49.84 | 70.64 |
| Joined examples | 44.39 | 64.92 | 50.65 | 70.39 |

| Resource | Native | Rust |
| --- | ---: | ---: |
| Compile time in miss test (ms) | 3,487 | 46 |
| Database size (bytes) | 3,219,048 | 1,536,814 |
| Scanner scratch after source (bytes) | 234,469 | 36,662 |
| Peak process RSS in miss test (bytes) | 152,256,512 | 17,596,416 |
| Peak process RSS in match test (bytes) | 150,224,896 | 16,515,072 |

Peak RSS was measured on an earlier revision using `/usr/bin/time -l` on each executable directly,
including compilation, input construction and scanning.

### Database and worker memory

The `bank_sizes` example counts requested Rust allocations using the
system allocator. It checks the reported sizes and verifies that dropping
the database, checkpoint and scanner releases those allocations. Run it
with the same reference and private corpus as the timing tests.

```sh
cargo run --release --offline -p kingfisher-vectorscan --features native \
  --example bank_sizes -- target/corpus
```

Columns after the case, mode and rule count are in bytes except for
`hits`, the number of callbacks. `native_db` and `native_scratch` are
native API results. `database` and `loaded` count heap allocations for
fresh and reloaded Rust programs. `compile_peak` is the highest increase
in live Rust allocations during compilation, including the rule copy.
`archive` is the serialized length. `initial`, `retained` and
`reloaded_retained` include the inline Rust scanner and its owned heap
before scanning, after scanning and after scanning with a reloaded
program. The measurements exclude allocator overhead, shared process
tables and borrowed inputs. The raw C API below sizes different objects.

In 200 synthetic measurements and four Kingfisher measurements, the
fresh and loaded databases and both used workers fit within the
corresponding native sizes. Every input set produced matches. The
606-rule streaming program retained 1,835,629 bytes versus 2,153,016 in
native code. After scanning the changing inputs continuously, Rust
retained 111,944 worker bytes versus 168,424 in native scratch alone.
This check does not bound peak memory or growth on other workloads.

### Cache reload and early termination

The offline integration test used `kingfisher-core` 3.0.0,
`kingfisher-rules` 4.0.1 and `kingfisher-scanner` 5.0.1. All 606 rules
compiled without a prefilter fallback. The 621 positive and negative
examples came from 83 rules. On each backend the test stored a cache,
reloaded it and verified exact callback and finding metadata sequences
against a fresh database. The two cache filenames differed. Kingfisher
includes the engine version in its key. The latest Rust run used a version 2
archive with a compiled plan for this rule set.

Both engines produced the same per-input multisets of 588 callbacks and
357 findings. The comparison preserves duplicates and uses numeric rule
IDs and offsets. It excludes captured values. In earlier snapshots, order
differed on 16 inputs for callbacks and one for findings, and returning
`Scan::Terminate` from the first callback differed on 13 of 442 matching
inputs (1 of 298 for findings), always at the same end offset.

As of Round 232, Kingfisher SDK parity (`scripts/kingfisher.py --compare-native --extra`
on commit `e80d4d56`) matches native Vectorscan 5.4.13 with **0 callback diffs,
0/621 callback order diffs, 0/621 finding order diffs, 0/442 first-callback
diffs, and 0/298 first-finding diffs**. Returning `Scan::Terminate` from the
first callback stops each scanner immediately and allows reuse on the next
block. For arbitrary rule sets beyond the catalog, callers requiring a
deterministic tie-breaker at equal end offsets should still collect results
and apply an explicit order. Kingfisher's standard content scan collects all
candidates unless its scan control cancels.

### Block database snapshots

The `snapshot` example starts a compiler process, pipes its serialized
database to a fresh loader and checks the sorted callbacks, preserving
duplicates. Both backends reported 588 events on the 621 Kingfisher
examples. Each load builds a new database. Timers exclude process startup,
I/O, object destruction and scanner creation.

Each pair shows **native / Rust**. Times are microseconds, with medians
over nine trials in alternating backend order. First calls run in fresh
processes. Warm timings average repeated calls within each process.

| Database | First save | Warm save | First load | Warm load |
| --- | ---: | ---: | ---: | ---: |
| One short literal | 0.458 / 1.333 | 0.065 / 0.024 | 6 / 5.125 | 0.352 / 0.054 |
| One fixed-width regex | 0.541 / 1.375 | 0.152 / 0.025 | 7.666 / 8.333 | 1.505 / 0.169 |
| 256 literals | 4.5 / 3.917 | 10.681 / 1.016 | 59.5 / 46.125 | 46.08 / 18.753 |
| 64 bounded suffixes | 2.583 / 3.667 | 2.114 / 0.423 | 29.583 / 28.5 | 21.444 / 5.092 |
| 48 grouped expressions | 8.167 / 6.292 | 13.43 / 1.427 | 105.917 / 113.083 | 88.371 / 59.626 |
| 512 grouped expressions | 23.125 / 6.125 | 20.094 / 3.122 | 215.959 / 157.334 | 184.334 / 56.46 |
| 512 two-prefix expressions | 45.459 / 8.208 | 28.729 / 3.629 | 285.416 / 193 | 249.622 / 94.649 |
| 606 Kingfisher rules | 428.417 / 197.625 | 111.409 / 99.278 | 1,509.542 / 771.292 | 1,331.786 / 534.724 |

For the 606 rules, creating a scanner after loading took 1,171.25 µs
in native code and 5.125 µs in Rust. The native engine loaded the
fixed-width regex and the 48-rule group faster on the first call.
Rust loaded all eight databases faster on subsequent calls. First calls
include any cost of bringing code and data pages into memory.

The next table reports bytes in the same **native / Rust** order.
The loaded database and per-worker scratch columns use `size()` and
`scratch_size()`. Rust estimates storage from owned allocations. The
last column includes scratch retained after scanning the examples.
These sizes exclude allocator overhead and peak process memory.

| Database | Archive | Loaded database | Initial scratch | Scratch after scans |
| --- | ---: | ---: | ---: | ---: |
| One short literal | 1,000 / 50 | 1,000 / 468 | 2,319 / 848 | 2,319 / 848 |
| One fixed-width regex | 4,072 / 65 | 4,072 / 615 | 2,346 / 848 | 2,346 / 848 |
| 256 literals | 114,760 / 5,154 | 114,760 / 38,928 | 2,326 / 848 | 2,326 / 856 |
| 64 bounded suffixes | 55,472 / 2,530 | 55,472 / 11,952 | 2,708 / 968 | 2,708 / 1,160 |
| 48 grouped expressions | 226,440 / 15,533 | 226,440 / 27,235 | 7,838 / 1,568 | 7,838 / 1,568 |
| 512 grouped expressions | 476,232 / 24,610 | 476,232 / 88,055 | 60,096 / 848 | 60,096 / 848 |
| 512 two-prefix expressions | 619,736 / 30,754 | 619,736 / 93,229 | 77,353 / 848 | 77,353 / 848 |
| 606 Kingfisher rules | 3,219,048 / 1,031,213 | 3,219,048 / 1,530,670 | 234,469 / 33,936 | 234,469 / 37,524 |

The first four cases and both 512-rule banks use Rust v1 snapshots
containing the original rules. The compiler recognizes plain literals
and shared bounded byte classes. For the two larger banks, each key
ends in a separator that the shared suffix cannot consume. No key
is a suffix of another. This lets the engine compile one anchored
suffix automaton and stop it before the next trigger can report.
The loader parses the common suffix once and verifies every prefix.

The 48-expression and 606-rule banks use v2, which stores the LimEx
graph and trigger plans. The 606-rule archive shares identical byte
lookup tables and uses 16-bit edge set indices. Its trigger records
include starting positions and the context needed to replay matching
prefixes. The loader checks table bounds and reconstructs local
acceleration. The serializer computes the output length before allocating
and combines independent CRC32C results on supported 64-bit CPUs.

An earlier seven-trial baseline measured 40.9 ms for the first Rust
load of the 606 rules from an 83,635-byte v1 snapshot.
`CompiledDatabase::serialize_source()` still produces v1.

With `target/corpus` generated as described below, reproduce the
comparison from the workspace root. The example prints nanoseconds.

```sh
HYPERSCAN_ROOT=/opt/homebrew/opt/vectorscan cargo run --offline --release \
  -p kingfisher-vectorscan --features native,rust --example snapshot -- target/corpus 9
```

### C API allocations

The sys crate's `memory` example uses the C allocator callbacks and a
counting Rust system allocator in separate executables. The callback
allocator uses libc directly so its requests are counted once. To compare
74 synthetic cases, run `python3 scripts/check_memory.py`. Use the optional
corpus argument for two additional Kingfisher cases. The budget check
compares the database plus one active worker in both ownership modes.
It also checks the incremental cost of a second worker using that same
database. Both workers process the same input and keep independent streams
open during the measurement. Their scan and close callbacks must agree on
the event count and checksum.

```sh
export HYPERSCAN_ROOT="$PWD/target/oracle"
python3 scripts/check_memory.py --enforce --corpus target/corpus
```

The stream measurement includes V3 compression of caller-provided mappings.
The example checks the reported handle, scratch and initial stream sizes
against callback requests. It compares normal scans with scans from a
caller-provided mapping and checks that private allocations are released.
The two backends agreed on counts and additive event checksums in all 76
cases. Use the differential tests for comparisons of complete event lists.

| Kingfisher, requested bytes | Native block | Rust block | Native stream | Rust stream |
| --- | ---: | ---: | ---: | ---: |
| Owned database (`resident`) | 3,219,048 | 2,568,099 | 2,153,016 | 1,864,829 |
| Reloaded database (`restored`) | 3,219,048 | 2,561,955 | 2,153,016 | 1,864,829 |
| Worker and open stream after scanning (`active`) | 234,469 | 43,764 | 171,725 | 57,192 |
| Caller-provided storage (`mapping`) | 3,219,048 | 1,031,277 | 2,153,016 | 419,088 |
| Worker with mapped database (`mapped_active`) | 234,469 | 1,568,290 | 171,725 | 1,892,837 |
| Second worker, owned database (`extra`) | 234,469 | 43,764 | 171,725 | 57,192 |
| Second worker, mapped database (`mapped_extra`) | 234,469 | 37,620 | 171,725 | 57,208 |

The owned and reloaded databases, initial stream handles and active
workers each fit within the corresponding native sizes in these cases.
The mapped case has a different lifetime. Rust retains decoded tables
while a worker or stream uses the archive. The combined mapping and first
worker fit within the native total in all 76 cases. The 606-rule stream
used 2,311,925 bytes against 2,324,741 for native. A shared index allows
concurrently bound workers to share decoded tables, including programs
that expand from very small archives. The second worker used fewer bytes
than native in all 76 comparisons for each ownership mode. First use of
the index on this host retained 64 bytes once, reported separately in
`process`. The measurements above use two live workers in a single thread.
They exclude lock contention and peak memory during compilation and reload.

`handle`, `scratch` and `stream` measure only callback allocations.
`serial` is the archive length. `initial` and `used` measure worker
storage when allocated and after scanning. All totals exclude allocator
rounding, transient peaks, and native allocations outside the callbacks.
For the stream measurement the examples are consecutive writes to one
stream, so its events can differ from individual block scans.

## Same C API, both engines

The `modes` example uses the same `hs_compile_multi`, scratch allocation,
scan calls and callback for both implementations. Its default bank has 128
expressions with multiline anchors, word boundaries, ASCII case folding
and variable-length suffixes. The miss, sparse and dense inputs produced
0, 76 and 5,569 events respectively. SOM enables leftmost start offsets,
using the large horizon for streams.

Each vectored or streaming scan uses reproducible fragment lengths from
one byte through the requested maximum. Additional empty fragments and
gaps between buffers exercise discontiguous input. Streaming time includes
opening and closing the stream. Input preparation and checking all event
tuples are outside the timed loop. The timed callback counts matches.

The table gives **warm MiB/s** with a maximum fragment size of 512 bytes.
Each value is the median of three samples of at least 220 ms per input.
The order of backend runs alternated between trials.

| Mode | Input | Native | Rust | Native SOM | Rust SOM |
| --- | --- | ---: | ---: | ---: | ---: |
| Block | Miss | 1,818 | 3,197 | 1,777 | 3,220 |
| Block | Sparse | 2,592 | 7,791 | 2,262 | 7,438 |
| Block | Dense | 161 | 360 | 88 | 332 |
| Vectored | Miss | 1,740 | 2,553 | 1,620 | 2,562 |
| Vectored | Sparse | 2,711 | 4,504 | 2,295 | 4,452 |
| Vectored | Dense | 114 | 341 | 70 | 313 |
| Stream | Miss | 1,665 | 2,244 | 1,560 | 2,222 |
| Stream | Sparse | 1,922 | 3,590 | 1,671 | 3,528 |
| Stream | Dense | 113 | 321 | 69 | 297 |

An earlier run across maxima of 64, 512 and 4,096 bytes had 53 faster
Rust results in 54 comparisons. That run preceded the compact C stream
layout. Its one slower result was the 64-byte maximum stream miss without
SOM, at 455 MiB/s versus native's 477. With the new layout and fixed-width
idle prefix history the corresponding medians were 633 and 483 MiB/s.
At the same maximum, streaming sparse and dense rates were 808 and 194
MiB/s in Rust, and 378 and 75 MiB/s in native.

For this 128-expression stream bank the raw C database size was 6,306
bytes in Rust and 160,120 in native without SOM. Scratch queries gave
856 and 5,481 bytes. The Rust queries cover the serialized database and
handle storage. Compiled tables and dynamic worker buffers are separate.
The stream handles measured 56 and 63 bytes. An independent 200 ms run of
all six modes at the 512-byte maximum had peak process RSS of 6,733,824
bytes in Rust and 21,610,496 bytes in native.

The latest runs at each of the three maxima gave higher warm medians
for Rust in all 54 cases. At a 4,096-byte maximum, streaming miss,
sparse and dense rates without SOM were 3,033, 6,659 and 362 MiB/s in
Rust and 2,409, 3,592 and 119 MiB/s in native. The 64- and 4,096-byte
runs used three trials of at least 120 ms each.

### One short literal

Pass `literal` as the third argument to use the pattern `hello`. Each
input is 40,960 bytes. The miss input repeats `hellx`, so every five
bytes pass the initial two-byte key. The sparse input replaces one in
128 words with a match. The dense input repeats `hello`. The counts
are 0, 64 and 8,192.

The following warm MiB/s medians use the same 512-byte maximum, three
220 ms trials and the packed short-literal stream state. The C stream
handle measured 22 bytes on both backends.

| Mode | Input | Native | Rust | Native SOM | Rust SOM |
| --- | --- | ---: | ---: | ---: | ---: |
| Block | Miss | 3,088 | 10,945 | 3,057 | 10,961 |
| Block | Sparse | 2,939 | 10,584 | 2,849 | 10,528 |
| Block | Dense | 680 | 1,726 | 498 | 1,716 |
| Vectored | Miss | 2,404 | 7,028 | 2,368 | 7,023 |
| Vectored | Sparse | 2,270 | 6,826 | 2,232 | 6,852 |
| Vectored | Dense | 643 | 1,472 | 475 | 1,469 |
| Stream | Miss | 2,358 | 5,181 | 2,296 | 5,223 |
| Stream | Sparse | 2,222 | 5,145 | 2,161 | 5,215 |
| Stream | Dense | 627 | 1,379 | 465 | 1,377 |

Shorter fragments reduce the advantage. At a 64-byte maximum, the
regular stream miss reached 1,052 MiB/s in Rust and 999 MiB/s in native.
For the dense input the corresponding rates were 638 and 434 MiB/s.

## Large streaming databases

The safe-API `stream_sets` example uses fixed-size writes. The literal
banks contain 19-byte hexadecimal identifiers. The first three include a
shared three-byte prefix. The fourth varies the leading bytes. The
65,536-byte workloads start with synthetic log messages and replace a
word every 509 bytes for sparse matches, or every 23 bytes for dense
matches. Each scan opens a stream, writes the input, then closes it.
The first scan of each workload uses a new scanner. The warm loop reuses
that scanner, with a fresh stream on every iteration.

These **warm MiB/s** figures use 512-byte writes. Numbers in each rate
column are miss / sparse / dense, in that order. The measurements are
medians of three alternating pairs at 125 ms per case. One earlier pair
received less than 95% CPU time and was repeated.

| Bank | Native database (B) | Rust database (B) | Native MiB/s | Rust MiB/s |
| --- | ---: | ---: | ---: | ---: |
| 128 shared prefix | 91,048 | 21,728 | 2,777 / 2,533 / 1,254 | 12,770 / 9,492 / 2,429 |
| 1,024 shared prefix | 220,264 | 164,512 | 2,703 / 2,402 / 968 | 13,007 / 9,568 / 2,278 |
| 4,096 shared prefix | 664,488 | 524,132 | 2,726 / 2,147 / 530 | 12,809 / 9,289 / 1,836 |
| 4,096 varied prefixes | 681,000 | 590,593 | 3,914 / 2,993 / 861 | 6,125 / 4,808 / 1,501 |

Across these banks and 64-, 512- and 4,096-byte writes, all 36 Rust warm
medians exceeded native on this host. Rust was slower on two first scans
with varied prefixes. With 64-byte writes, sparse matches reached 695
MiB/s in Rust and 1,153 MiB/s in native. With 4,096-byte writes, dense
matches reached 761 and 855 MiB/s respectively. In 11 additional pairs
with zero duration, the same first-scan medians were 1,531 and 1,234
MiB/s for sparse matches and 755 and 714 MiB/s for dense matches.

The native stream size query returned 36 bytes. The Rust estimate was 50
bytes, including its safe handle. After two interleaved 64-byte writes
per stream, 64 open streams and their safe handles occupied an estimated
3,328 bytes in native and 3,200 bytes in Rust. This excludes allocator
overhead and the shared worker. Worker sizes at 64 / 512 / 4,096 bytes per
write were 2,317 / 2,317 / 2,317 bytes in native and 1,068 / 1,516 / 1,022
in Rust. Long writes use a small buffer only for crossing matches.

The comparison checked all event multisets at write sizes of 7, 64, 512
and 4,096 bytes. All 48 literal scans agreed, covering 47,708 callbacks.
With the optional Kingfisher corpus, it also scanned each of 621 examples
separately with 29-byte writes and compared all 606 rules on three
4 KiB workloads at the four write sizes. Additional checks covered
the joined examples, their 4 KiB fragments and 192 streams with varying
contents. All 873 corpus scans agreed, including 86,033 callbacks across
writes and close. Input bytes stay local.

### Streaming the 606 Kingfisher rules

The block and stream workloads use the same 606 expressions. In this
stream run the reference was the local release build of 5.4.13. Each
stream received 4 KiB of generated logs, printable ASCII or the beginning
of the examples joined with LF. The example stream produced 62 callbacks.
Each cell gives **MiB/s** at 64 / 512 / 4,096 bytes per write. These are
medians of five alternating process pairs at 125 ms per case. The
driver repeated a pair when either process received less than 93% of
elapsed time as CPU time.

| Input | Native first | Rust first | Native warm | Rust warm |
| --- | ---: | ---: | ---: | ---: |
| Logs | 61.6 / 97.8 / 104.9 | 131.5 / 184.2 / 196.9 | 87.0 / 111.4 / 115.7 | 288.6 / 429.9 / 652.7 |
| Printable | 44.3 / 70.0 / 86.5 | 93.5 / 156.5 / 166.8 | 91.0 / 112.1 / 117.3 | 437.1 / 1071.7 / 1243.6 |
| Examples | 16.7 / 26.2 / 41.8 | 16.9 / 28.8 / 29.2 | 32.3 / 37.4 / 49.6 | 80.9 / 117.0 / 122.0 |

Rust trailed native on the first 4,096-byte write of the examples
after the earlier warm loops. With the duration set to zero, the first
example scan medians of five alternating process pairs were
17.9 / 28.6 / 45.1 MiB/s in native and 22.2 / 36.6 / 45.7 MiB/s in Rust.
The second pass reached 25.5 / 34.9 / 49.1 in native and
28.6 / 49.5 / 58.4 in Rust. A separate test opened 32 independent
streams on a new scanner, writing a different 4 KiB of printable ASCII
to each in 512-byte chunks. It reached 275 MiB/s in Rust and 67 MiB/s
in native with zero callbacks.

The **passes** experiment repeated each measurement on 21 fresh workers
per process, including opening, writing and closing each stream. Across
five alternating pairs the first pass reached 32.45 / 37.22 / 48.43
MiB/s in native and 40.89 / 50.19 / 51.74 in Rust. This method reduces
the impact of a single cold access to program data. Each new write
checks the 458 expressions eligible for boundary replay in 19 groups.

The **varied** run used all 42,674 bytes of joined examples, either in
11 streams with a 4,096-byte boundary (539 events), or in one stream
(549 events). Each case took the median of 31 fresh workers per process.
The scan timer includes opening, writing and closing streams. Each cell
below is the median across five accepted pairs in MiB/s.

| Write size | Native split | Rust split | Native joined | Rust joined |
| ---: | ---: | ---: | ---: | ---: |
| 64 | 25.84 | 37.54 | 22.31 | 37.11 |
| 512 | 35.28 | 47.92 | 34.66 | 53.23 |
| 4,096 | 37.82 | 49.81 | 41.01 | 55.87 |
| 16,384 | 40.36 | 58.04 | 37.53 | 55.60 |

Reusing one worker for 192 related but changing streams gave 80,843
callbacks in 8,193,408 bytes. Rust reached 44.90 MiB/s versus 33.46 in
native. The worker's largest observed size was 52,160 bytes in Rust and
168,424 in native.

| Resource | Native | Rust |
| --- | ---: | ---: |
| Compile time (ms) | 3,560 | 68 |
| Database (bytes) | 2,153,016 | 1,835,629 |
| 64 interleaved open streams and handles (bytes) | 212,288 | 14,839 |
| Shared worker after the interleaved writes (bytes) | 168,424 | 36,712 |
| Largest worker in the nine 125 ms cases (bytes) | 168,424 | 69,224 |

Interleaving used two 64-byte writes from the examples input on each
stream. Rust keeps active positions and trigger history for suspended
streams, so retained bytes vary with input. Its worker cache can also
grow on other workloads.

## VMware Fusion measurements

The round 26 guest benchmarks ran inside Ubuntu 24.04 and Windows 11
on the same M4 Max. Each build used the same 606 patterns and the guest's
optimized Vectorscan 5.4.13 reference. The driver alternated backend order.
The GNU and GNU LLVM runs used five pairs per scenario. The other three
used three pairs. Only the Linux runs required 93% CPU time in both
processes. Windows runs predate child CPU accounting. These are
development measurements. The x64 row includes instruction translation.

Rates in MiB/s show **native / Rust**. The first and warm columns use
4 KiB writes of the matching examples in the 125 ms stream experiment.
The two changing-input columns cover the 192 related inputs. The final
column counts all slower Rust rates across the six corpus scenarios,
including the other write sizes, repeated passes and misses.

| OS and ABI | Changing blocks | First write | Warm writes | Changing streams | Slower rates |
| --- | ---: | ---: | ---: | ---: | ---: |
| Ubuntu ARM64 GNU | 48.7 / 71.5 | 40.2 / 26.6 | 46.0 / 120.6 | 30.2 / 44.0 | 1 of 116 |
| Ubuntu ARM64 musl | 51.8 / 68.7 | 42.8 / 25.8 | 48.2 / 121.8 | 34.7 / 46.3 | 5 of 116 |
| Windows ARM64 MSVC | 51.3 / 66.4 | 34.8 / 17.9 | 47.8 / 109.0 | 33.7 / 46.8 | 3 of 116 |
| Windows ARM64 GNU LLVM | 51.4 / 73.4 | 34.2 / 15.5 | 36.3 / 114.1 | 27.8 / 39.5 | 2 of 116 |
| Windows x64 MSVC, emulated | 32.1 / 25.8 | 25.5 / 11.3 | 27.8 / 58.1 | 19.1 / 18.6 | 34 of 116 |

All five builds passed the 76 C API memory comparisons including the
additional live worker on owned and mapped databases. These checks cover
requested bytes in the measured cases. Allocator overhead, program code
and guest process peaks are outside that budget. The ARM64 builds lost
throughput only on first scans in these runs. The emulated x64 build
also lost throughput on some warmed and changing inputs. A physical
x86-64 comparison remains open.

## Linux and Windows development measurements

Development runs on December 14 used the same 606 Kingfisher rules on each
backend. Both use the vendored Vectorscan 5.4.13 as the native reference.
These historical runs tracked progress toward the x86-64 performance gate
(closed in Round 230/232 below). Each row counts slower medians
among 116 rate comparisons. The 78 size comparisons are separate.

| OS | Native configuration | Rust snapshot | Pairs | Slower rates |
| --- | --- | --- | ---: | ---: |
| Ubuntu 22.04 | SSE4.2 | before 33 | 5 | 4 |
| Ubuntu 22.04 | Ice Lake, AVX-512 VBMI | before 33 | 5 | 18 |
| Windows Server 2022 | SSE4.2 | 32 | 3 | 11 |
| Windows Server 2022 | Ice Lake, AVX-512 VBMI | 33 | 3 | 25 |
| Ubuntu 22.04 | Ice Lake, AVX-512 VBMI | 33 | 5 | 19 |
| Windows Server 2022 | Ice Lake, AVX-512 VBMI | 35 | 3 | 22 |
| Amazon Linux 2 | Graviton3, SVE | 35 | 5 | 1 |
| Ubuntu 22.04 | Ice Lake, AVX-512 VBMI | 34 | 5 | 19 |
| Ubuntu 22.04 | Ice Lake, AVX-512 VBMI | 37 | 5 | 17 |
| Ubuntu 22.04 | Ice Lake, AVX-512 VBMI | 40 | 5 | 6 |
| Windows Server 2022 | Ice Lake, AVX-512 VBMI | 37 | 3 | 19 |
| Windows Server 2022 | Ice Lake, AVX-512 VBMI | 40 | 3 | 10 |
| Amazon Linux 2 | Graviton3, SVE | 37 | 5 | 1 |
| Amazon Linux 2 | Graviton3, SVE | 38 | 5 | 1 |
| Amazon Linux 2 | Graviton3, SVE | 40 | 5 | 1 |
| Amazon Linux 2 | Graviton3, SVE | 42 | 5 | 0 |
| Windows Server 2022 | Ice Lake, AVX-512 VBMI | 43 | 3 | 12 |
| Amazon Linux 2 | Graviton3, SVE | 44 | 5 | 0 |
| Ubuntu 22.04 | Ice Lake, AVX-512 VBMI | 42 | 5 | 6 |
| Windows Server 2022 | Ice Lake, AVX-512 VBMI | 44 | 3 | 12 |
| Ubuntu 22.04 | Ice Lake, AVX-512 VBMI | 44 | 5 | 6 |
| Windows Server 2022 | Ice Lake, AVX-512 VBMI | 45 | 3 | 13 |
| Amazon Linux 2 | Graviton3, SVE | 45 | 5 | 0 |
| Ubuntu 22.04 | Ice Lake, AVX-512 VBMI | 45 | 5 | 6 |
| Windows Server 2022 | Ice Lake, AVX-512 VBMI | 47 | 3 | 13 |
| Amazon Linux 2 | Graviton3, SVE | 47 | 5 | 0 |
| Ubuntu 22.04 | Ice Lake, AVX-512 VBMI | 47 | 5 | 7 |
| Amazon Linux 2 | Graviton3, SVE | 48 | 5 | 0 |
| Windows Server 2022 | Ice Lake, AVX-512 VBMI | 48 | 3 | 14 |
| Ubuntu 22.04 | Ice Lake, AVX-512 VBMI | 48 | 5 | 6 |
| Amazon Linux 2 | Graviton3, SVE | 49 | 5 | 0 |
| Windows Server 2022 | Ice Lake, AVX-512 VBMI | 49 | 3 | 12 |
| Ubuntu 22.04 | Ice Lake, AVX-512 VBMI | 49 | 5 | 6 |
| Amazon Linux 2 | Graviton3, SVE | 50 | 5 | 0 |
| Amazon Linux 2 | Graviton3, SVE | 52 | 5 | 0 |
| Windows Server 2022 | Ice Lake, AVX-512 VBMI | 52 | 3 | 9 |
| Amazon Linux 2 | Graviton3, SVE | 53 | 5 | 0 |
| Amazon Linux 2 | Graviton3, SVE | 54 | 5 | 0 |
| Windows Server 2022 MSVC | Ice Lake, AVX-512 VBMI | 54 | 3 | 8 |
| Ubuntu 22.04 | Ice Lake, AVX-512 VBMI | 54 | 5 | 4 |
| Amazon Linux 2 | Graviton3, SVE | 55 | 5 | 0 |
| Windows Server 2022 MSVC | Ice Lake, AVX-512 VBMI | 55 | 3 | 10 |
| Windows Server 2022 GNU | Ice Lake, AVX-512 VBMI | 55 | 5 | 13 |
| Amazon Linux 2 | Graviton3, SVE | 56 | 5 | 0 |
| Ubuntu 22.04 | Ice Lake, AVX-512 VBMI | 55 | 5 | 4 |
| Amazon Linux 2 | Graviton3, SVE | 57 | 5 | 0 |
| Amazon Linux 2 | Graviton3, SVE | 58 | 5 | 0 |
| Windows Server 2022 MSVC | Ice Lake, AVX-512 VBMI | 58 | 5 | 5 |
| Windows Server 2022 GNU | Ice Lake, AVX-512 VBMI | 58 | 5 | 5 |
| Ubuntu 22.04 glibc | Ice Lake, AVX-512 VBMI | 58 | 5 | 2 |
| Ubuntu 22.04 musl | Ice Lake, AVX-512 VBMI | 58 | 5 | 8 |
| Windows Server 2022 MSVC | Ice Lake, AVX-512 VBMI | 59 | 5 | 5 |
| Amazon Linux 2 musl | Graviton3, SVE | 59 | 5 | 0 |
| Amazon Linux 2 | Graviton3, SVE | 59 | 5 | 0 |
| Windows Server 2022 GNU | Ice Lake, AVX-512 VBMI | 59 | 5 | 6 |
| Ubuntu 22.04 glibc | Ice Lake, AVX-512 VBMI | 59 | 5 | 3 |
| Amazon Linux 2 | Graviton3, SVE | 60 | 5 | 0 |
| Ubuntu 22.04 glibc | Ice Lake, AVX-512 VBMI | 60 | 5 | 3 |
| Windows Server 2022 MSVC | Ice Lake, AVX-512 VBMI | 60 | 5 | 5 |
| Amazon Linux 2 | Graviton3, SVE | 61 | 5 | 0 |

Graviton3 passed all 116 rates and all 78 sizes on snapshots
42, 44, 45, 47, 48, 49, 50, 52, 53, 54, 55, 56, 57, 58, 59, 60 and 61.
On 44 the first 4 KiB matching stream ran at 24.150 MiB/s
in Rust and 20.349 native. Warm source blocks reached 595.240 and
551.570 MiB/s. These comparisons cover this corpus and CPU. Windows
snapshot 43 measured 22.450 and 29.548 MiB/s on the same first stream.

Snapshot 52 used all 606 rules for the comparisons below. The first
stream row measures 4 KiB chunks after the preceding workloads in
`--scenario stream`. The process memory rows are medians of three
trials with 64 streams open, including database, workers and input.
Each pair lists Rust first, followed by native.

| Measurement | M4 Max | Graviton3 | Windows x86-64 |
| --- | ---: | ---: | ---: |
| Rates at least as fast as native | 115/116 | 116/116 | 107/116 |
| Sizes at or below native | 78/78 | 78/78 | 78/78 |
| Examples, first stream (MiB/s) | 36.323 / 39.607 | 24.747 / 20.309 | 23.447 / 30.565 |
| Peak bytes, Rust | 20,365,312 | 13,885,440 | 16,494,592 |
| Peak bytes, native | 143,753,216 | 58,482,688 | 70,889,472 |

On the M4, two scenarios were rerun separately after the CPU filter
rejected too many trials. Both retries retained the 93% CPU threshold.
On Windows the slower cases included six streaming rates plus warmed
split, warmed joined and changing block inputs. In separate single runs
on Graviton3 and Windows x86-64, all 35 small cases met or exceeded
native throughput on both text and matching input. Recheck those rates
with paired trials before relying on small differences.

The first write of 4 KiB from the matching examples remains sensitive
to the CPU and build. The table shows the first stream rate in MiB/s
for each indicated snapshot. All 78 size comparisons passed on each.
The M4 run required a separate retry of the final two scenarios under
the same 93% CPU threshold. The Windows GNU binaries were cross-compiled
on Linux and measured on the Windows server.

| Machine | Snapshot | Rust | Native |
| --- | ---: | ---: | ---: |
| M4 Max | 56 | 32.952 | 34.316 |
| Graviton3 | 56 | 26.606 | 20.183 |
| Ubuntu x86-64 | 54 | 24.094 | 30.279 |
| Windows x86-64 MSVC | 55 | 24.038 | 30.446 |
| Windows x86-64 GNU | 55 | 24.202 | 29.151 |

Snapshot 58 used five accepted pairs per throughput scenario and three
pairs per process peak measurement. The first-stream rates below are
for matching examples at 4 KiB in `--scenario stream`. The peak figures
measure 64 open streams. Both columns with paired figures list Rust
first. All 78 size comparisons and all five process peak checks passed
on each machine.

| Machine | Rates at least as fast as native | First stream (MiB/s) | Peak bytes |
| --- | ---: | ---: | ---: |
| M4 Max | 114/116 | 31.491 / 32.383 | 19,775,488 / 140,132,352 |
| Graviton3 | 116/116 | 27.066 / 20.071 | 13,905,920 / 58,703,872 |
| Windows x86-64 MSVC | 111/116 | 24.491 / 30.328 | 16,707,584 / 70,971,392 |
| Windows x86-64 GNU | 111/116 | 26.059 / 29.548 | 16,891,904 / 65,835,008 |
| Ubuntu x86-64 glibc | 114/116 | 24.150 / 29.277 | 15,077,376 / 62,099,456 |

The M4 also missed the first individual matching block. CPU contention
required rerunning the final two scenarios with the same 93% CPU
threshold. On Windows MSVC, four more stream rates fell behind, including
the first pass at 64 bytes and 4 KiB. In the separate small-pattern
run, Graviton3 and Windows MSVC each passed all 70 throughput checks.
Ubuntu glibc passed 69 of 70. Its other slower corpus result was the
first pass on the 4 KiB examples, 32.186 versus 33.799 MiB/s.

Snapshot 59 passed all 116 rates and 78 sizes on M4 Max and Graviton3.
The first matching stream measured 38.660 versus 36.808 MiB/s on the
M4 and 26.350 versus 20.257 on Graviton3. Median peak bytes with 64
streams were 19,857,408 versus 139,444,224 and 13,680,640 versus
58,458,112 respectively. Run-to-run variation is significant on the
Mac, which was also hosting the functional test VMs. The broader
Kingfisher comparison matched the 83,751-event multiset but had
different ordering on 225 of 1,582 scans.

On snapshot 59 all three slower Ubuntu glibc rates were first
passes over matching examples in 4 KiB writes. The dedicated first-scan
test measured 26.828 MiB/s in Rust and 28.596 native. On Windows GNU,
the same test measured 25.514 and 28.450 MiB/s respectively. The
anchored small case `^.{1,10}flibble` had one slower Xeon rate.

On snapshot 60 the first 4 KiB matching stream test reached 27.276 MiB/s
in Rust and 19.503 native on Graviton3. Both Graviton3 and M4 Max passed
all 78 size comparisons and five peak checks. The Mac had one slower
rate in the first comparison, scanning individual matching blocks
at 32.410 MiB/s in Rust and 34.450 native. Eleven additional accepted
pairs measured 44.380 and 35.910 MiB/s respectively. These runs used
a shared machine. The repeat does not eliminate the original result.

On Ubuntu glibc and Windows MSVC, snapshot 60 still trailed the
native library on the first 4 KiB matching stream test. Rust reached
26.520 MiB/s against 28.364 on Ubuntu and 26.501 against 28.554 on
Windows. All three slower glibc rates were on first passes.

Snapshot 61 passed all 116 rates, 78 sizes and five process peaks
on Graviton3 and M4 Max. On the Mac an initial attempt failed to
obtain five pairs meeting the 93% CPU threshold. The repeat after
the Windows guest powered off used the original acceptance threshold.
The first 4 KiB matching stream reached 65.013 MiB/s against 43.362
on M4 Max and 30.517 against 19.434 on Graviton3. The Rust worker
used 58,056 and 58,048 bytes respectively, down from 61,632 bytes
on Graviton3 in snapshot 60. Native used 168,424 bytes on both.
The larger callback comparison still differed in order on 221 scans.

The static musl builds used Zig C++ for the native libraries, with
Ice Lake Server on x86-64 and Neoverse V1 on AArch64. Both executables
used static relocation. On x86-64, snapshot 58 passed all 78 sizes and
five process peak checks. The first 4 KiB matching stream measured
23.594 MiB/s in Rust and 26.811 native. On Graviton3, snapshot 59
passed all 116 rates, 78 sizes and five process peaks. The first 4 KiB
matching stream measured 25.651 versus 19.819 MiB/s, with peaks of
12,849,152 versus 69,988,352 bytes for 64 open streams. Windows MSVC
59 passed all 78 sizes but five 4 KiB stream rates trailed native,
including the first matching stream at 26.094 versus 28.914 MiB/s.

Ubuntu ran on a Xeon Platinum 8375C. The first Ubuntu baseline shared the
worker with other tests. The Windows rows use different Rust revisions.
Rebuild the optimized reference with `FAT_RUNTIME=OFF`, `BUILD_AVX2=ON`,
`BUILD_AVX512=ON` and `BUILD_AVX512VBMI=ON` and check the emitted compiler
flags before comparing. The Windows snapshot 33 run gave 19.659 MiB/s Rust
and 29.910 native on the first 4 KiB matching stream test. Warm source
blocks gave 561.04 and 622.60 MiB/s. The one-worker 48-prefix block database
exceeded native memory by 364 bytes owned and 3,836 bytes mapped on both
optimized references.

Snapshot 35 passed all 76 memory cases on Windows and Amazon Linux.
Windows warm source scanning reached 664.05 MiB/s Rust and 632.77 native.
The owned and mapped 48-prefix cases used 1,172 and 1,180 fewer bytes
respectively. Match-heavy block and stream regressions remain.

On Amazon Linux 2 with Graviton3 the probe reported a 32-byte SVE vector.
The reference used GCC 14.2, `BUILD_SVE=ON`, `FAT_RUNTIME=OFF` and
`-mcpu=neoverse-v1` for C and C++. Disassembly confirmed SVE instructions.
The first matching 4 KiB stream write reached 21.097 MiB/s in Rust and
20.400 native. The warm source block scan reached 550.11 MiB/s in Rust
and 550.30 native. This small difference counts as a slower rate in the
table. See the [later results](#engine-comparisons-on-snapshot-220) for comparison.

### First scans and process memory

Snapshot 40 used shared lookahead checks and more selective stream
verification. Slower cases on Ubuntu were confined to stream scans.
Windows still had two slower block scans in addition to stream differences.
Both machines used the optimized native reference. All rates below are
medians in MiB/s for the same revision and corpus.

| CPU and OS | Source warm Rust | Source warm native | First 4 KiB examples Rust | First 4 KiB examples native |
| --- | ---: | ---: | ---: | ---: |
| Xeon, Ubuntu 22.04 | 750.500 | 688.160 | 22.264 | 29.788 |
| Xeon, Windows Server 2022 | 796.550 | 655.980 | 22.579 | 30.211 |
| Graviton3, Amazon Linux 2 | 580.690 | 589.290 | 23.976 | 20.207 |

Peak process memory includes compilation, database storage, worker state,
temporary allocations, runtime and executable pages. The final case opens
64 streams and includes subsequent scans. The numbers below are median
peak bytes over three alternating pairs per workload on snapshot 40.
On Linux the collector uses `wait4` and on Windows it polls the peak
working set every 5 ms. Compare within a platform.

| Scenario | Windows Rust | Windows native | Graviton3 Rust | Graviton3 native | Ubuntu Rust | Ubuntu native |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Block | 16,072,704 | 74,928,128 | 13,660,160 | 63,414,272 | 15,114,240 | 68,038,656 |
| Matching blocks | 16,220,160 | 74,792,960 | 13,697,024 | 63,463,424 | 15,052,800 | 68,055,040 |
| Stream passes | 16,236,544 | 70,569,984 | 13,836,288 | 59,518,976 | 15,020,032 | 62,119,936 |
| Matching streams | 16,191,488 | 71,421,952 | 13,836,288 | 59,506,688 | 15,032,320 | 62,279,680 |
| 64 open streams | 16,732,160 | 71,004,160 | 13,807,616 | 58,621,952 | 14,991,360 | 62,255,104 |

After building the same paired executables as for throughput, run
`python3 scripts/benchmark_peak.py --bin-dir target/compare40 --corpus target/corpus --trials 3 --enforce`.
Use a separate run for `scripts/check_memory.py` to check per-worker
storage for mapped and owned databases.

### Snapshot 65 paired measurements

These runs used the same 606 rules, five alternating pairs per scenario
and a minimum CPU time of 93% of wall time for both processes. Each row
covers 116 rates and 78 storage measurements. All 78 storage comparisons
and five separate process peak comparisons favored Rust on every row.
The first scan and steady state below both use the examples in 4 KiB
chunks. Values are medians in MiB/s. The first scan is from the
`stream` run and steady state is from `stream-passes`.

| Platform | Rates at least as fast | First Rust | First native | Steady Rust | Steady native |
| --- | ---: | ---: | ---: | ---: | ---: |
| M4 Max, macOS | 115/116 | 43.788 | 44.034 | 195.186 | 49.217 |
| Xeon, Ubuntu 22.04 | 114/116 | 26.833 | 29.930 | 84.843 | 36.011 |
| Graviton3, Amazon Linux 2, glibc | 116/116 | 29.835 | 20.038 | 82.501 | 22.035 |
| Graviton3, Amazon Linux 2, musl | 116/116 | 27.805 | 20.034 | 82.770 | 23.665 |

The remaining slower Xeon rate was the first pass with 64-byte chunks
in `stream-passes`, at 17.052 MiB/s versus 17.300 native. These counts
include small differences. Repeat the comparison on the intended CPU
and workload before relying on a particular margin.

### Snapshot 71 and x86 controls

With the same corpus, driver and 93% CPU threshold, the paired results
on ARM64 covered 116 rates and 78 storage comparisons. The M4 Max
missed one first scan by 1.4%. Graviton3 matched or exceeded native
speed on all 116. All 78 storage and five process peak comparisons
passed on both machines. The macOS and glibc runs also passed the 70 ordinary small scans,
24 Gough checks and 125 queued comparisons in
[SMALL_PATTERNS.md](SMALL_PATTERNS.md).

The x86-64 controls use an earlier snapshot, 68. The Windows run missed
the first matching 4 KiB block, both first 4 KiB stream measurements
and the first 64-byte pass. The Ubuntu run overlapped work on the
other logical CPU of the same core. Treat its absolute rates as
contended measurements. Both runs missed queued scans
on the column workload and on spaces. Ubuntu also missed three short
input comparisons. The counts below cover only the corpus driver.
Throughput is in MiB/s for 4 KiB example chunks.

| Snapshot and host | Rates at least as fast | First Rust | First native | Steady Rust | Steady native |
| --- | ---: | ---: | ---: | ---: | ---: |
| 71, M4 Max, macOS | 115/116 | 41.446 | 42.022 | 192.511 | 50.848 |
| 71, Graviton3, Amazon Linux 2, glibc | 116/116 | 30.518 | 20.297 | 82.006 | 22.037 |
| 71, Graviton3, Amazon Linux 2, musl | 116/116 | 28.523 | 20.740 | 81.613 | 23.642 |
| 68, Xeon, Windows Server 2022, MSVC | 112/116 | 27.509 | 30.187 | 81.750 | 37.026 |
| 68, Xeon, Ubuntu 22.04, contended | 115/116 | 13.727 | 15.366 | 40.711 | 18.044 |

## Reproduce the comparisons

Run from the workspace root. These commands assume a populated Cargo
cache, a POSIX shell and an installed reference library. Set
`HYPERSCAN_ROOT` to the installation prefix on the test machine.

```sh
export HYPERSCAN_ROOT=/opt/homebrew/opt/vectorscan
export CARGO_TARGET_DIR="$PWD/target"
mkdir -p target/compare
for backend in native rust; do
  cargo build --offline --release -p kingfisher-vectorscan-sys \
    --no-default-features --features "$backend" --example modes
  cp target/release/examples/modes "target/compare/$backend"
  "target/compare/$backend" 0 512 >"target/compare/$backend.events"
  "target/compare/$backend" 0 512 literal >"target/compare/$backend.literal"
done
cmp target/compare/native.events target/compare/rust.events
cmp target/compare/native.literal target/compare/rust.literal
```

A zero duration verifies block, vectored and streamed event multisets
across several fragmentations, including one-byte writes, with and
without SOM. The output is sorted by ID, start, end and flags. This checks
multiplicity and offsets. It leaves callback ordering to the downstream
checks. The default datasets produced 11,290 event tuples per backend.
The literal test produced 16,512.

The timing helper first checks the complete callback tuples, then alternates
backend order. On POSIX and Windows it rejects a whole
pair if either process receives less than 90% of its elapsed time as CPU
time. This reduces scheduling interference. Accepted rates still use
elapsed time. The helper prints all rejection decisions and stops after
at most nine pairs for the default three accepted trials. Pass `--enforce`
to exit with a failure if any warm median is slower than native.

```sh
for width in 64 512 4096; do
  ms=120
  if [ "$width" -eq 512 ]; then ms=220; fi
  python3 scripts/benchmark-modes.py --ms "$ms" --max-fragment "$width"
  python3 scripts/benchmark-modes.py --ms "$ms" --max-fragment "$width" --literal
done
```

For a single unfiltered sample, run `target/compare/native 220 512`
and `target/compare/rust 220 512`. Each also prints a first-scan rate.
On macOS use `/usr/bin/time -l target/compare/rust 200 512` to measure
memory separately. Linux GNU time uses `-v` and reports peak RSS in KiB.

The following checks use Rust 1.99 or newer and locally cached Kingfisher
packages. The generated corpus contains test data. Keep it in the private
local build directory.
The comparison tools print only aggregate results and numeric metadata.

```sh
ruby scripts/kingfisher-corpus.rb \
  "${CARGO_HOME:-$HOME/.cargo}"/registry/src/index.crates.io-*/kingfisher-rules-4.0.1/generated/rules \
  target/corpus
cargo run --offline --release -p kingfisher-vectorscan --example corpus \
  --features native -- target/corpus compare
cargo run --offline --release -p kingfisher-vectorscan --example mixed \
  --features native -- compare
for backend in native rust; do
  cargo build --offline --release -p kingfisher-vectorscan \
    --no-default-features --features "$backend" --example corpus --example mixed
  cp target/release/examples/corpus "target/compare/block-$backend"
  target/release/examples/mixed 290
done
python3 scripts/kingfisher.py --compare-native --extra
```

Build the larger streaming comparison separately. Omit `target/corpus`
to measure only literal banks. Append `corpus` after the directory to
measure only Kingfisher rules.

```sh
for backend in native rust; do
  cargo build --offline --release -p kingfisher-vectorscan \
    --no-default-features --features "$backend" --example stream_sets
  cp target/release/examples/stream_sets "target/compare/stream-$backend"
done
python3 scripts/benchmark_corpus.py --trials 5 --enforce
```

The corpus driver first compares the direct and restored results with the
native library. It then alternates the two binaries, comparing event counts
and reporting the median rate, compile time and storage for each case.
Both processes must receive at least 93% CPU time for the pair to count.
The driver measures child CPU time with `getrusage` on POSIX and
`GetProcessTimes` on Windows. Use `--min-cpu 0` only for diagnostics.
Windows timings through round 26 predate this filter. The driver allows up to three
attempts per requested sample. Use `--scenario stream-passes` to focus on
the first five passes and steady state. Omit `--enforce` to report timing
and size regressions without failing the run. Use `scripts/check_memory.py`
for the combined database and worker allocation check.

For individual trials, including the separate literal banks, run

```sh
for trial in 1 2 3 4 5 6 7 8 9 10 11; do
  if [ $((trial % 2)) = 1 ]; then
    target/compare/stream-native 0
    target/compare/stream-rust 0
  else
    target/compare/stream-rust 0
    target/compare/stream-native 0
  fi
done
for backend in native rust rust native native rust; do
  "target/compare/stream-$backend" varied target/corpus corpus
  "target/compare/stream-$backend" 125 target/corpus corpus
done
for backend in native rust rust native native rust rust native native rust; do
  "target/compare/stream-$backend" 0 target/corpus corpus
done
```

## Kingfisher SDK

To compare the same Kingfisher revision on both backends, point
`HYPERSCAN_ROOT` at your native 5.4.13 installation. Run from the port's
workspace root. Use a checkout with the SDK dependencies in Cargo's
offline cache. Set `KINGFISHER_CHECKOUT` to the checkout root. The commands
read the Git commit at HEAD, excluding
uncommitted changes. They build the rules, scanner and core crates in
a temporary copy using the local port and Kingfisher's lockfile.

```sh
python3 scripts/kingfisher.py --checkout "$KINGFISHER_CHECKOUT" --compare-native --extra
python3 scripts/benchmark_kingfisher.py --checkout "$KINGFISHER_CHECKOUT" --trials 10
```

The workload uses Kingfisher commit `e80d4d56`. The benchmark checks the
606-rule catalog, both fresh and cached results, the sequence of 588
callbacks and 357 findings over 621 examples, early termination and
distinct cache keys. It times the same executables after this check.
It measures database construction with a new cache, reload with rule
setup, then `Scanner::scan_bytes` on the examples and on 108 KiB of
synthetic plain text. The first pass excludes scanner construction.
The plain text runs after the examples. Peak resident memory includes
process startup, both rule databases and one SDK scanner. File traversal,
network validation and CLI startup are outside this measurement.

Runs alternate backend order. A pair is repeated if either process
receives less than 93% CPU. The output includes each accepted sample,
medians by backend and the median and range of paired Rust/native ratios.
For times and memory, smaller values are better. For MiB/s, larger values
are better. Track warm scan latency separately from setup costs.

### SDK comparison on snapshot 220

**Keep Rust opt-in for Kingfisher.** Compiling and storing a new
database took 1.8% to 3.2% of native time. Peak memory fell on every
host, and repeated scans of plain text gained throughput. Warm scans
of the 621 rule examples took longer on both x64 systems. The SDK
examples also cover only part of the catalog. Use distinct cache keys,
retain the patterns for recompilation and keep the native build available
during evaluation. Check callback ordering and early exits on representative
inputs before a default switch.

Each cell below gives the Rust median followed by the native median
over ten accepted pairs. Times are milliseconds. Peak memory is
resident set size on Unix or working set size on Windows, in MiB.

| Platform | Compile and store | Reload | First scan | Warm scan | Peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| Apple M4 Max, macOS ARM64 | 106.04 / 3,712.01 | 53.81 / 182.98 | 10.458 / 11.925 | 2.757 / 2.837 | 167.8 / 246.1 |
| Graviton3, Linux ARM64 | 193.78 / 6,528.04 | 114.00 / 296.84 | 21.956 / 23.499 | 5.332 / 5.437 | 111.7 / 122.6 |
| Xeon, Linux x64 | 193.54 / 10,941.12 | 116.74 / 303.79 | 23.957 / 23.582 | 5.325 / 5.027 | 114.0 / 126.3 |
| Windows Server 2022 x64 | 241.03 / 7,508.81 | 147.34 / 398.82 | 26.807 / 27.077 | 6.834 / 6.157 | 115.0 / 125.3 |

These changes use the median of the ten within-pair ratios. That
calculation can differ from dividing the two medians above. Negative
changes in latency or memory favor Rust. Higher throughput favors Rust.

| Platform | First latency | Warm latency | Plain throughput | Peak memory |
| --- | ---: | ---: | ---: | ---: |
| Apple M4 Max, macOS ARM64 | -8.9% | -1.7% | 2.75× | -31.7% |
| Graviton3, Linux ARM64 | -6.5% | -1.9% | 1.63× | -8.8% |
| Xeon, Linux x64 | +1.7% | +5.9% | 1.68× | -9.7% |
| Windows Server 2022 x64 | -1.3% | +10.8% | 1.48× | -8.3% |

Warm latency was higher in every pair on both x64 machines. The
Linux ratios ranged from 1.031 to 1.080 and the Windows ratios from
1.020 to 1.182. On both ARM machines the range crossed 1.0. The
original Windows run overlapped other work. Ten additional pairs
on an idle logical CPU with the same SDK binaries measured 6.692 vs
6.170 ms warm, a paired increase of 8.4%. The paired first-scan
latency fell 1.2% and peak memory fell 8.1% in this repeat.

The following table uses the original ten pairs. Throughput is for
warm scans. The cache files use backend-specific formats.

| Platform | Cache bytes | Plain MiB/s | Examples MiB/s |
| --- | ---: | ---: | ---: |
| Apple M4 Max, macOS ARM64 | 1,034,512 / 3,219,387 | 1,489.2 / 534.6 | 14.55 / 14.14 |
| Graviton3, Linux ARM64 | 1,034,512 / 3,267,323 | 550.0 / 336.7 | 7.52 / 7.38 |
| Xeon, Linux x64 | 1,034,511 / 3,288,634 | 702.1 / 418.9 | 7.53 / 7.98 |
| Windows Server 2022 x64 | 1,034,511 / 3,288,634 | 688.7 / 464.7 | 5.87 / 6.51 |

### Engine comparisons on snapshot 220

Each count shows how often Rust matched or beat the optimized native
build on the same machine. Rates are block and stream throughput on
the 606-rule corpus. Compile measures elapsed time. Size counts the
database, scratch and stream sizes reported by the benchmarks. Peak
covers five separate process measurements. Small rates cover 35 small
databases and 12 start-offset databases with two inputs each, plus
125 queued-literal cases.

The corpus comparisons used medians from five accepted alternating
pairs. Peak measurements used three pairs. The small cases used a
separate timed run. These are strict comparisons with no tolerance
for measurement noise. The counts give each case equal weight, so
they cannot predict application throughput.

| Target | Rates | Compile | Size | Peak | Small rates |
| --- | ---: | ---: | ---: | ---: | ---: |
| macOS ARM64 | 116/116 | 6/6 | 72/72 | 5/5 | 219/219 |
| Linux ARM64 glibc | 116/116 | 6/6 | 72/72 | 5/5 | 219/219 |
| Linux ARM64 musl | 116/116 | 6/6 | 72/72 | 5/5 | 219/219 |
| Linux x64 glibc | 115/116 | 6/6 | 72/72 | 5/5 | 219/219 |
| Linux x64 musl | 107/116 | 6/6 | 72/72 | 5/5 | 219/219 |
| Windows x64 MSVC | 110/116 | 6/6 | 72/72 | 5/5 | 218/219 |
| Windows x64 GNU | 109/116 | 6/6 | 72/72 | 5/5 | 219/219 |
| Windows 11 ARM64 MSVC VM | 115/116 | 6/6 | 72/72 | 5/5 | 219/219 |

Across all eight configurations, Rust matched or exceeded native speed
on 904 of 928 corpus rates and 1,751 of 1,752 small rates. Compilation
was at least as fast in all 48 comparisons. The main regressions were
on matching inputs split across blocks or joined into one block, and
on the first stream pass with 4 KiB chunks. In the latter case Rust
reached 28.059 vs 28.941 MiB/s on Linux x64 glibc, 26.636 vs 29.341
on Linux x64 musl and 25.791 vs 42.479 in Windows 11 ARM64 under
Fusion. The VM result needs a hardware check.

On Windows Server 2022, three additional small-pattern runs pinned
to one idle logical CPU passed 219/219 each for both toolchains.
The original MSVC result includes a 10.4% loss on one start-offset
case. Six fresh pairs on that CPU repeated the same six MSVC and
seven GNU throughput losses in the two affected scenarios. MSVC
split-block first scans were 6.0% slower in this repeat.

The allocation test in `scripts/check_memory.py` measured 76 block
and stream cases per configuration. For each case it compared the
database plus a worker for owned and mapped storage, then the extra
cost of a second worker for each. All 2,432 combined or incremental
totals were smaller in Rust. Individual allocations can grow. For
the Mac streaming corpus, the first mapped worker including shared
decoded tables used 1,893,364 bytes in Rust and 171,725 in native.
Adding the mapping brought those totals to 2,313,525 and 2,324,741
bytes. One-time process allocations are reported separately. The
tests cover the specified workloads and concurrency levels only.

### Round 232 final verification (Linux x64, Linux ARM64, macOS ARM64)

These results cover the listed Linux and macOS configurations against
optimized Vectorscan 5.4.13 (Ice Lake AVX-512 VBMI on Xeon 8375C, SVE on
Graviton3, NEON on Apple M4 Max). The Kingfisher SDK order comparison
covers 621 examples. Round 233 found differences on broader inputs.

| Target | Corpus rates (`--trials 5`) | Compile | Size | Peak (`--trials 3`) | `check_memory` | Small rates (`--enforce`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| macOS ARM64 (M4 Max) | — (SDK 10-trial below) | — | — | — | 76/76 | 219/219 (min 1.105×) |
| Linux ARM64 glibc (Graviton3 SVE) | 116/116 | 6/6 | 72/72 | 5/5 (`13.7–15.3 / 57.6–63.7 MiB`) | 76/76 | 219/219 (min 1.277×) |
| Linux ARM64 musl (Graviton3 SVE) | 116/116 | 6/6 | 72/72 | 5/5 (`12.5 / 57.6–64.8 MiB`) | — | — |
| Linux x64 glibc (Xeon 8375C AVX-512) | 116/116 | 6/6 | 72/72 | 5/5 (`14.6–14.9 / 59.3–64.9 MiB`) | 76/76 | 219/219 (min 1.292×) |
| Linux x64 musl (Xeon 8375C AVX-512) | 115/116 single-pass; 20/20 `stream` recheck (116/116 in R230) | 6/6 | 72/72 | 5/5 (`13.1–13.3 / 59.3–65.0 MiB`) | — | — |

Key Round 232 corpus medians (**Rust / native**, MiB/s unless noted):

- **Linux x64 glibc:** block compile `86.82 / 10,678.98 ms` (123×), DB
  `1,536,934 / 3,288,296 B`, warm `block/{logs,printable,source}`
  `870.77/323.31`, `1,305.03/467.85`, `666.76/560.19`, warm
  `block-matches/{individual,first4k,split,joined}` `28.53/25.22`,
  `77.49/42.63`, `30.67/27.96`, `30.48/27.52`, `stream/examples/4096/{first,warm}`
  `29.36/27.77`, `86.87/35.84`.
- **Linux x64 musl:** block compile `115.06 / 10,631.07 ms` (92×), warm
  `block/{logs,printable,source}` `883.64/324.73`, `1,318.18/466.67`,
  `705.24/561.64`, `stream-first/examples/4096/first` `32.29/28.48`,
  `stream-passes/examples/4096/{pass1,steady}` `44.86/33.53`, `87.36/35.86`,
  `stream/examples/4096/warm` `88.22/35.97` (post-warm cold
  `stream/examples/4096/first` measured `29.65/30.14` in the single pass and
  `29.71/29.24` in the 5-trial `stream` run).
- **Linux ARM64 glibc & musl:** block compile `93.71 / 6,858.88 ms` (glibc)
  and `127.68 / 6,925.34 ms` (musl), warm `block/{logs,printable,source}`
  `688.98/212.25`, `973.25/294.31`, `564.67/448.63` (glibc),
  `stream/examples/4096/{first,warm}` `32.33/17.78`, `82.60/19.73` (musl).
- **macOS ARM64 Kingfisher SDK (`benchmark_kingfisher.py --trials 10`, commit `e80d4d56`):**
  compile+store `103.07 / 4,074.48 ms` (39.5×), reload `49.74 / 183.55 ms`
  (3.7×), first scan `10.756 / 11.443 ms` (paired `-6.9%`), warm scan
  `2.546 / 2.379 ms` (paired `-2.8%`, `+2.9%` MiB/s), plain warm
  `1,500.7 / 562.0 MiB/s` (paired `2.59×`), cache `1,034,512 / 3,219,387 B`
  (`-67.9%`), peak RSS `167.6 / 247.4 MiB` (`-32.3%`); **0 callback diffs,
  0 order diffs, 0/442 first-callback diffs, 0/298 first-finding diffs**.

## Round 233 · Kingfisher CLI on macOS ARM64

Kingfisher 2.23.0 (`e80d4d56`) was built twice with Rust 1.99.0 on an
Apple M4 Max. The baseline used its original Cargo.lock and published
0.1.4 bindings linked to the vendored Vectorscan 5.4.13 release archive.
The opt-in used the Rust port with the native dependency
disabled across the CLI, rules and scanner crates. Both used the same
release profile, full LTO, stripping and default allocator features.

Both executables scanned the same working tree with the 606 bundled
rules. The input is unpublished, so these numbers illustrate one workload.
Use a representative local checkout to compare the two builds. Supply a
fresh cache directory for the first run and reuse it only with that backend.

```sh
"$KINGFISHER_BIN" scan --no-validate --no-update-check --git-history none \
  --jobs 8 --quiet --redact --format json --rule-cache-dir "$RULE_CACHE" "$INPUT"
```

Each trial started a new process. Empty and reused refer to the compiled
rule cache. The OS file cache was left intact. Runs alternated which
backend went first. Times include startup, enumeration and JSON output.
RSS is the maximum resident set reported by macOS `/usr/bin/time -l` for
each process. The table gives medians.

| Eight-worker CLI | Native | Rust |
| --- | ---: | ---: |
| Empty cache, 4 runs each | 5.62 s | 1.99 s |
| Reused cache, 12 runs each | 2.29 s | 1.93 s |
| Peak RSS, empty cache | 1,302 MiB | 1,163 MiB |
| Peak RSS, reused cache | 1,198 MiB | 1,175 MiB |
| Rule cache | 3,219,387 B | 1,034,512 B |
| Stripped executable | 37,745,328 B | 37,449,056 B |

Rust cut median wall time by 64.6% with an empty cache and by 15.6%
on reuse. Rust finished first in all 12 reused-cache pairs. Peak RSS
fell 10.7% and 1.9% respectively, with overlapping ranges. In the
empty-cache group native peaked at 997–1,337 MiB and Rust at 1,122–1,170
MiB. Treat the memory difference as workload dependent. The compiled
cache shrank 67.9%. The executable shrank 0.8% (289 KiB).

Both engines agreed on finding counts per rule. With deduplication
enabled, the location chosen for a repeated finding could vary between
runs of the same executable. With `--no-dedup` the backends agreed on
the complete multisets of rule IDs, fingerprints, paths, source files,
lines, columns and encodings. The comparison excluded randomly salted
redaction text.

With one worker and `--no-dedup`, median wall time with a reused cache
was 9.59 s native versus 7.39 s Rust and peak RSS was 450 versus 433 MiB
(four pairs). With an empty cache the corresponding values were 12.90
versus 7.39 s and 568 versus 422 MiB (two pairs).

### Matcher alone

A single worker scanned preloaded files with one block per file and
the same 606 patterns with empty flags. The test checked callback tuples
before six alternating timed runs per backend. Median throughput was
596.9 MiB/s native and 761.6 MiB/s Rust (+27.6%). Match multisets agreed
per file. Some callbacks differed in order, though the first callback
always agreed on this workload. This test excludes CLI filtering,
extraction, I/O and result processing.

The native database reported 3,219,048 bytes and Rust estimated 1,536,546.
Native worker scratch was 234,469 bytes. Rust estimated 32,304 bytes
initially and up to 43,292 after scanning individual files. These API
counts exclude other process allocations. See [Round 233](../PORT_PROGRESS.md#round-233--kingfisher-backend-review)
for the compatibility findings and a stream regression test.

## Round 235 · Cross-platform Kingfisher SDK and corpus verification

Round 235 eliminated the x64 warm-scan Kingfisher SDK regression seen on
snapshot 220 and earlier, cut `vectorscan` `.text` size by 50.7% via
matcher de-monomorphization (`Matcher::scan`, `Noodle::scan`, and
`Shufti::scan_runs`), and accelerated LimEx/McClellan DFA execution and
group anchor filtering.

### Kingfisher SDK (`benchmark_kingfisher.py`)

Each cell reports the Rust median followed by the native Vectorscan 5.4.13
median across alternating accepted pairs (5 trials on macOS ARM64, Linux
x64, and Linux ARM64; 6 trials on Windows x64; all pairs passed the 93% CPU
threshold and matched all 588 callbacks and 357 findings in order). Times
are milliseconds; peak memory is RSS (Unix) or peak working set (Windows)
in MiB.

| Platform | Compile and store | Reload | First scan | Warm scan | Peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| macOS ARM64 | 93.56 / 3,358.03 | 44.39 / 155.08 | 9.27 / 10.45 | 1.729 / 2.018 | 164.9 / 252.7 |
| Linux ARM64 | 202.38 / 7,017.67 | 120.94 / 316.16 | 24.36 / 25.51 | 5.76 / 6.66 | 112.4 / 124.5 |
| Linux x64 | 192.34 / 10,943.94 | 116.50 / 288.66 | 23.22 / 22.60 | 4.661 / 4.941 | 114.3 / 126.2 |
| Windows x64 MSVC | 290.21 / 8,849.69 | 185.99 / 503.20 | 29.95 / 31.52 | 7.043 / 7.241 | 114.7 / 125.1 |

Paired Rust/native median changes (negative latency/memory and higher
throughput ratios favor Rust):

| Platform | First latency | Warm latency | Plain throughput | Peak memory |
| --- | ---: | ---: | ---: | ---: |
| macOS ARM64 | -9.8% | -13.6% | 2.58× (1,491 / 578 MiB/s) | -34.9% |
| Linux ARM64 | -4.5% | -10.9% | 1.83× (539 / 295 MiB/s) | -9.6% |
| Linux x64 | +2.2% | -5.8% | 1.75× (687 / 390 MiB/s) | -9.4% |
| Windows x64 MSVC | -4.5% | -2.8% | 1.36× (486 / 359 MiB/s) | -8.3% |

### Corpus, small-pattern, memory, and parity suites

| Platform | Corpus rates | `check_small --enforce` | `check_memory --enforce` | `differential` / `hscollider` | C++ `unit` / `chimera` |
| --- | ---: | ---: | ---: | ---: | ---: |
| macOS ARM64 | 116/116 (`regressions=0`) | 219/219 (medians 1.85×–3.06×) | 76/76 | 91/91, 25/25 | 2,998, 262 |
| Linux ARM64 | 116/116 (`regressions=0`) | 219/219 (medians 2.17×–3.18×) | 76/76 | 91/91, 25/25 | 2,998, 262 |
| Linux x64 | 116/116 (`regressions=0`) | 219/219 (medians 3.18×–4.62×) | 76/76 | 91/91, 25/25 | 4,150, 262 |
| Windows x64 MSVC | 115/116 (`split/first` -0.75%; all stream 0 regressions) | 219/219 (medians 3.23×–4.28×) | 76/76 | 91/91, 25/25 | — |

On Linux x64, `block-matches individual/first` in `benchmark_corpus.py`
reached 25.49 vs 22.19 MiB/s (+14.9%) and combined `reload_ms +
examples_first_ms` in the SDK benchmark was 139.7 vs 311.3 ms (2.23×
faster). On Windows x64, `block-matches split/first` measured 23.76 vs
23.94 MiB/s (-0.75%) while `split/warm` beat native at 25.43 vs 24.17 MiB/s.
