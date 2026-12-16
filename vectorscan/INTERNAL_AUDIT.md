# Internal fixture audit

[Internal test coverage](INTERNAL_TESTS.md) counts the tests registered by GoogleTest. This audit checks the source declarations, the inputs shared across builds and the paths that return before a fixture finishes. It does not measure line coverage or verify which machine instructions a CPU executed.

## Run the audit

1. Run `python3 vectorscan/tests/internal/ci.py --check` on macOS arm64 to build both implementations and check their reports.
2. Run `python3 vectorscan/tests/internal/audit.py --check` to compile instrumented copies and compare these results. Omit `--check` to regenerate the reports. For another host, pass `--host` to both commands. For x86-64 under Rosetta, also pass `--target x86_64-apple-darwin` to each command.
3. Inspect `test.xml`, `test.log` and `early.log` for each replay under `target/oracle-audit` or `target/oracle-rosetta/audit`. The ordinary suite uses unmodified upstream sources.

## Observed early returns

The native and Rust runs reached identical return sites for identical test IDs, with identical visit counts. In release, **554 cases** returned early at least once across **1,032 calls**. In the additional debug suites, **24 cases** returned early. These counts include exits inside helper functions. A test can perform some checks before returning or call several guarded helpers.

| Replay | Cases run | Cases with an early return | Implementations |
| --- | ---: | ---: | --- |
| Repeat, bitfield and byte shifts | 10,913 | 489 | Native and Rust |
| MultiBit guarded operations | 148 | 65 | Native and Rust |
| Additional debug fixtures | 227 | 24 | Native and Rust |
| FDRFlood strict replay | 27 | 0 | Native and Rust |
| Wide Truffle and Sheng32 | 33 | 0 | Rust |

The strict replay exercises **all 27 FDRFlood cases** by enabling the existing `NO_TEDDY_FAIL_ALLOWED` branch in separate fixture copies. It spells the smart pointer check as `fdr.get() != nullptr` because the bundled GoogleTest cannot implicitly convert the pointer. The ordinary branch exits when a Teddy description and a compiled object are both present.

The release harness and this audit compile `simd_utils.cpp` with `-UNDEBUG` so the original `assert` calls in `lshiftbyte128` and `rshiftbyte128` check each byte at each shift distance. The LimEx 64-bit scratch slot uses the same 16-byte padding as the original queue, while serialized state excludes this padding. The compressed-state fixture now reaches its checks on both implementations.

The remaining exits reflect repeat model and spacing constraints, small bitfields and upstream stride restrictions. The three Simple3 helpers can return on the same test ID. The wide replay enables the feature guards on portable Rust implementations. No disabled test names or explicit GoogleTest skips appeared in the upstream internal sources.

| Upstream source line | Guard | Calls |
| --- | --- | ---: |
| `bitfield.cpp:447` | `part < 1` | 1 |
| `fdr.cpp:65` | `descr && fdr.get() == nullptr` | 0 |
| `fdr_flood.cpp:59` | `descr && fdr.get() != nullptr` | 24 |
| `limex_nfa.cpp:206` | `nfa->scratchStateSize == 8` | 0 |
| `multi_bit.cpp:609` | `stride > 1` | 14 |
| `multi_bit.cpp:1096` | `stride > 1` | 14 |
| `multi_bit.cpp:1170` | `stride == 1` | 23 |
| `multi_bit.cpp:1262` | `stride > 1` | 14 |
| `repeat.cpp:271` | `info.repeatMax == REPEAT_INF` | 10 |
| `repeat.cpp:295` | `info.type == REPEAT_ALWAYS` | 1 |
| `repeat.cpp:339` | `info.type != REPEAT_RING && info.type != REPEAT_RANGE` | 37 |
| `repeat.cpp:374` | `info.type == REPEAT_FIRST \|\| info.type == REPEAT_LAST \|\| info.type == REPEAT_ALWAYS` | 19 |
| `repeat.cpp:461` | `info.repeatMax == REPEAT_INF` | 10 |
| `repeat.cpp:568` | `second > info->repeatMax \|\| second < info->minPeriod` | 122 |
| `repeat.cpp:610` | `diff * 2 > info->repeatMax \|\| diff < info->minPeriod` | 239 |
| `repeat.cpp:663` | `diff * 2 > info->repeatMax \|\| diff < info->minPeriod` | 239 |
| `repeat.cpp:700` | `diff * 2 > info->repeatMax \|\| diff < info->minPeriod` | 239 |
| `repeat.cpp:948` | `patch_count < 3` | 50 |
| `sheng.cpp:525` | `svcntb()<32` | 0 |
| `sheng.cpp:562` | `svcntb()<32` | 0 |
| `sheng.cpp:611` | `svcntb()<32` | 0 |
| `sheng.cpp:643` | `svcntb()<32` | 0 |
| `sheng.cpp:684` | `svcntb()<32` | 0 |
| `truffleWide.cpp:45` | `!CAN_USE_WIDE_TRUFFLE` | 0 |

## Original declarations

The scanner found **885 test declarations in 52 files** under `unit/internal`. Each declaration appears once, under the first report that exercised it. Typed and parameterized declarations can produce many test cases. The debug build registers 14,009 cases, with 13,782 inputs already represented in release. The comparison preserves duplicate parameters and matches their values even when an index changes.

| Source | Release | Additional debug | Additional feature replay |
| --- | ---: | ---: | ---: |
| `bitfield.cpp` | 23 | 0 | 0 |
| `bitutils.cpp` | 24 | 0 | 1 |
| `charreach.cpp` | 19 | 0 | 0 |
| `compare.cpp` | 4 | 0 | 0 |
| `database.cpp` | 2 | 0 | 0 |
| `depth.cpp` | 15 | 0 | 0 |
| `fdr.cpp` | 0 | 14 | 0 |
| `fdr_flood.cpp` | 0 | 3 | 0 |
| `fdr_loadval.cpp` | 2 | 0 | 0 |
| `flat_map.cpp` | 19 | 0 | 0 |
| `flat_set.cpp` | 20 | 0 | 0 |
| `graph.cpp` | 70 | 0 | 0 |
| `graph_undirected.cpp` | 2 | 0 | 0 |
| `insertion_ordered.cpp` | 10 | 0 | 0 |
| `lbr.cpp` | 4 | 0 | 0 |
| `limex_nfa.cpp` | 0 | 9 | 0 |
| `masked_move.cpp` | 0 | 0 | 1 |
| `multi_bit.cpp` | 41 | 0 | 0 |
| `multi_bit_compress.cpp` | 7 | 0 | 0 |
| `nfagraph_comp.cpp` | 3 | 0 | 0 |
| `nfagraph_equivalence.cpp` | 12 | 0 | 0 |
| `nfagraph_find_matches.cpp` | 1 | 0 | 0 |
| `nfagraph_literal_analysis.cpp` | 1 | 0 | 0 |
| `nfagraph_redundancy.cpp` | 7 | 0 | 0 |
| `nfagraph_repeat.cpp` | 1 | 0 | 0 |
| `nfagraph_util.cpp` | 9 | 0 | 0 |
| `nfagraph_width.cpp` | 1 | 0 | 0 |
| `noodle.cpp` | 28 | 0 | 0 |
| `pack_bits.cpp` | 4 | 0 | 0 |
| `parser.cpp` | 2 | 0 | 0 |
| `partial.cpp` | 12 | 0 | 0 |
| `pqueue.cpp` | 27 | 0 | 0 |
| `repeat.cpp` | 25 | 0 | 0 |
| `rose_build_merge.cpp` | 1 | 0 | 0 |
| `rose_mask.cpp` | 6 | 0 | 0 |
| `rose_mask_32.cpp` | 3 | 0 | 0 |
| `rvermicelli.cpp` | 15 | 0 | 12 |
| `sheng.cpp` | 5 | 0 | 5 |
| `shuffle.cpp` | 8 | 0 | 4 |
| `shufti.cpp` | 52 | 0 | 0 |
| `simd_utils.cpp` | 38 | 0 | 2 |
| `state_compress.cpp` | 10 | 0 | 0 |
| `supervector.cpp` | 29 | 0 | 56 |
| `truffle.cpp` | 54 | 0 | 0 |
| `truffleWide.cpp` | 0 | 0 | 28 |
| `unaligned.cpp` | 3 | 0 | 0 |
| `unicode_set.cpp` | 6 | 0 | 0 |
| `uniform_ops.cpp` | 12 | 0 | 0 |
| `utf8_validate.cpp` | 1 | 0 | 0 |
| `util_string.cpp` | 18 | 0 | 0 |
| `vermicelli.cpp` | 21 | 0 | 23 |
| `vermicelli_extra.cpp` | 50 | 0 | 0 |
| **Total** | 727 | 26 | 132 |
