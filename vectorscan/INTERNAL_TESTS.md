# Vectorscan internal test coverage

The reference run in `target/oracle/unit-internal.xml` contains **14,162 tests in 81 suites**. The counts below refer to original cases. A single Rust test can run multiple original inputs. Only verified ports are credited. The public API tests are tracked separately. The reference suite reflects the configured architecture. In particular, AVX and SVE conditional tests are absent in the macOS arm64 run.

**14,162 verified, 0 remaining.**

The debug build enables **227 additional cases**. **227 verified, 0 remaining.**

The registration check reconciled **885 distinct test declarations in 52 source files** with the release, additional debug and architecture-conditional reports. Of 14,009 debug registrations, 13,782 use the same inputs as release and 227 are unique to debug. The release build adds 380 registrations. The check uses parameter values with their multiplicities because the debug build renumbers inputs at 106 shared test names.

Counts track registered cases, including parameter combinations that upstream guards exclude from part or all of the test body. See the [fixture audit](INTERNAL_AUDIT.md) for the measured early returns, assertion checks and additional flood tests. Run `python3 vectorscan/tests/internal/audit.py --check` after the primary suite to repeat the audit.

## How to verify

Run `python3 vectorscan/tests/internal/ci.py --check` on macOS arm64 to build the native reference, run all Rust harnesses, and compare the complete inventory with this file. The runner requires Python 3.9+, Rust, CMake, Make, a C++ compiler and Boost headers. It stores individual logs next to the XML reports. Omit `--check` to regenerate the file. Use `--host` on another architecture to validate its own reference and write `target/oracle/INTERNAL_TESTS.md`. Each run requires fresh reports, checks all original case names and parameter values, and fails on missing suites. It also verifies that the Rust translations ran.

On Apple silicon with Rosetta and the Rust `x86_64-apple-darwin` target installed, run `python3 vectorscan/tests/internal/ci.py --host --target x86_64-apple-darwin`. It builds separate x86-64 C++ and Rust executables in `target/oracle-rosetta/{Release,Debug}` using an SSE4.2 baseline. The verified Rosetta and Ubuntu 24.04 arm64 runs each covered 14,162 release cases, 227 additional debug cases and 132 architecture-conditional replays against the corresponding native host inventory. Both harness configurations use optimized Rust code.

## Public scanner paths

With the Rust `llvm-tools` component and a native reference available, run `python3 vectorscan/tests/internal/runtime.py`. Set `HYPERSCAN_ROOT` to the native installation prefix if needed. This records the Rust code reached by the differential, extended, hscollider, stream_groups, native_archives, allocation and native_database suites, independently of the internal test adapters. The per-file report goes to `target/engine-coverage/RUNTIME.md`. The extended cases include serializing and reopening databases, resuming streams at every byte boundary and scanning a large rule bank with varying minimum character-class runs.

### What the internal helpers cover

- The release scanner selects Noodle, Teddy and FDR through `hwlm.rs` and `hwlm/fdr.rs`. The original debug fixtures also specify bucket layouts, masks and groups via the test-only `hwlm/table.rs`. Their results cover those explicit table layouts. Production chooses its own layout.
- Sheng uses the LimEx queue compiler when reducing a graph. The normal scanner executes optimized NFA or DFA state transitions. The queue event API and LBR queue wrapper have dedicated tests. The engine also uses repeat classes, escape searches and Castle history directly.
- The scanner uses the MPV priority queue, MultiBit report state, packed ASCII comparisons, Truffle table conversion and Rose leaf merging. Other utility tests exercise standalone containers, packed bit operations and vector emulation. A file can contain both production routines and separately tested helpers.
- Rust database archives and stream checkpoints have their own formats. The archive uses the production CRC routine. CPU compatibility flag conversion is tested separately, and the original internal compression fixtures do not establish interoperability with native databases or streams.

### SIMD dispatch

Shufti, Truffle, double Shufti and Vermicelli use AVX2 for groups of 32 candidates on x86. On x86-64 with Rust 1.89 or later they can also use AVX-512BW for groups of 64. Shorter buffers and older CPUs use SSSE3 for shuffle tables, SSE2 for masked literals or scalar code. Noodle and Teddy have runtime AVX2 dispatch. On Linux ARM64, Shufti, Truffle and Vermicelli use SVE when available for at least 64 candidates. Noodle uses SVE to locate sparse keys and returns to NEON for dense regions. On PowerPC64, byte searches and literal masks use 16-byte groups that the compiler can vectorize on both byte orders. See the [CPU profile checks](tests/internal/FEATURES.md).

The [Linux CPU profile checks](tests/internal/FEATURES.md) replay public, private and conditional tests under QEMU. The AVX2 profile enables 160 additional Teddy parameter combinations. A separate strict replay covers the FDRFlood cases that can return early in the original fixtures.

From the workspace root, run `rustc --edition=2021 -O vectorscan/tests/internal/shufti_bench.rs -o target/shufti-bench` and `target/shufti-bench` to measure mask compilation, folded literal confirmation and warmed miss scans. The benchmark reports the median of five runs per operation. Use `--test` with the same source to build the standalone correctness suite. It checks arbitrary classes, directional searches, partial pairs, overlap handling, callback termination and misaligned tails against scalar results. Emulated runs provide behavioral checks. Benchmark native hardware for throughput.

## Individual suites

- Run `python3 vectorscan/tests/internal/run.py --gtest_output=xml:unit-internal-rust.xml` to build the native fixture objects and link the selected suites to Rust. The C++ adapter passes native vector types and byte classes to Rust. Inline functions use adapters that forward operations to Rust. The alignment test checks the platform ABI types used by the adapter.
- The internal harness also passes original database, string, Noodle, LBR, graph-query and Sheng16 cases through Rust. It uses C++ wrappers for ownership, iterator positions, graph metadata and ABI conversions. These tests check the original assertions against Rust operations. They do not imply native bytecode compatibility.
- Run `python3 vectorscan/tests/multibit/run.py` for the MultiBit suites.
- Run `python3 vectorscan/tests/graph/run.py` for depth and graph traversal.
- Run `python3 vectorscan/tests/containers/run.py --gtest_output=xml:unit-containers-rust.xml` for the container suites. The inventory includes each separate harness report when present.
- Run `cargo test -p vectorscan --lib -- rust::parser rust::role_aliasing` from a checkout containing the vendored source.
- The RoseMerge port in `src/rust/rose/role_aliasing.rs` constructs the same shared leaf and non-leaf graph with the Rust Graph API. It tests the suffix clustering pass separately from runtime compilation. Its companion test checks report preservation on a successful merge.
- The parser tests in `src/rust/parser/fixtures.rs` read all 13 original expressions and build prefilter databases. The clone checks compare the Rust normalized expression tree before and after cloning, with the original dropped. Rust performs the unsupported-component reductions during normalization.
- The UTF-8 test reads all 42 original byte strings from `unit/internal/utf8_validate.cpp`. It compiles and scans valid strings as quoted literals and checks diagnostics for malformed input.
- The runner checks the bundled property tables with `python3 scripts/generate-ucp.py --check`. Run the same command without `--check` to regenerate them from the vendored parser sources.
- The six tests in `src/rust/parser/unicode_set.rs` build classes through the Rust parser. They cover the original range, subset and set-operation checks on the Unicode intervals passed to the engine.
- To regenerate the native baseline after configuring `target/oracle` with the internal test command, run `cmake --build target/oracle --target unit-internal` and `target/oracle/bin/unit-internal --gtest_output=xml:target/oracle/unit-internal.xml`.
- Run `python3 vectorscan/tests/internal/run.py --debug --gtest_output=xml:unit-internal-debug-rust.xml` to create the native and Rust reports for additional debug suites in `target/oracle-debug`.
- Run `python3 vectorscan/tests/internal/run.py --wide --gtest_output=xml:unit-internal-wide-rust.xml` to replay architecture-conditional fixtures using portable Rust kernels.
- The additional Rust test `split_checksum_and_platform_flags` checks all combinations of the database AVX2, AVX-512 and AVX-512 VBMI feature bits, including those unavailable on the host.
- After the test runs, `python3 vectorscan/tests/internal/coverage.py` verifies that each linked suite ran every original case, runs the Rust parser and leaf clustering tests, and refreshes this file.

## Release inventory

Numbered ranges are inclusive and follow the original GoogleTest case names.

| Original suite | Cases | Verified | Remaining | Coverage | Original tests |
| --- | ---: | ---: | ---: | --- | --- |
| `BitfieldTest/0` | 23 | 23 | 0 | Original GoogleTest | `empty, set1, setn, allbits, allbits2, flipn, flip_on, equality_copy, trivial_operations, even_odd, operator_lt, find_first, find_last, find_next_all, find_next_npos, find_next_last, find_nth_one, find_nth_all, find_nth_sparse, unordered_set, set_range_one, set_range_all, set_range_part` |
| `BitfieldTest/1` | 23 | 23 | 0 | Original GoogleTest | `empty, set1, setn, allbits, allbits2, flipn, flip_on, equality_copy, trivial_operations, even_odd, operator_lt, find_first, find_last, find_next_all, find_next_npos, find_next_last, find_nth_one, find_nth_all, find_nth_sparse, unordered_set, set_range_one, set_range_all, set_range_part` |
| `BitfieldTest/2` | 23 | 23 | 0 | Original GoogleTest | `empty, set1, setn, allbits, allbits2, flipn, flip_on, equality_copy, trivial_operations, even_odd, operator_lt, find_first, find_last, find_next_all, find_next_npos, find_next_last, find_nth_one, find_nth_all, find_nth_sparse, unordered_set, set_range_one, set_range_all, set_range_part` |
| `BitfieldTest/3` | 23 | 23 | 0 | Original GoogleTest | `empty, set1, setn, allbits, allbits2, flipn, flip_on, equality_copy, trivial_operations, even_odd, operator_lt, find_first, find_last, find_next_all, find_next_npos, find_next_last, find_nth_one, find_nth_all, find_nth_sparse, unordered_set, set_range_one, set_range_all, set_range_part` |
| `BitfieldTest/4` | 23 | 23 | 0 | Original GoogleTest | `empty, set1, setn, allbits, allbits2, flipn, flip_on, equality_copy, trivial_operations, even_odd, operator_lt, find_first, find_last, find_next_all, find_next_npos, find_next_last, find_nth_one, find_nth_all, find_nth_sparse, unordered_set, set_range_one, set_range_all, set_range_part` |
| `BitfieldTest/5` | 23 | 23 | 0 | Original GoogleTest | `empty, set1, setn, allbits, allbits2, flipn, flip_on, equality_copy, trivial_operations, even_odd, operator_lt, find_first, find_last, find_next_all, find_next_npos, find_next_last, find_nth_one, find_nth_all, find_nth_sparse, unordered_set, set_range_one, set_range_all, set_range_part` |
| `BitfieldTest/6` | 23 | 23 | 0 | Original GoogleTest | `empty, set1, setn, allbits, allbits2, flipn, flip_on, equality_copy, trivial_operations, even_odd, operator_lt, find_first, find_last, find_next_all, find_next_npos, find_next_last, find_nth_one, find_nth_all, find_nth_sparse, unordered_set, set_range_one, set_range_all, set_range_part` |
| `BitfieldTest/7` | 23 | 23 | 0 | Original GoogleTest | `empty, set1, setn, allbits, allbits2, flipn, flip_on, equality_copy, trivial_operations, even_odd, operator_lt, find_first, find_last, find_next_all, find_next_npos, find_next_last, find_nth_one, find_nth_all, find_nth_sparse, unordered_set, set_range_one, set_range_all, set_range_part` |
| `BitfieldTest/8` | 23 | 23 | 0 | Original GoogleTest | `empty, set1, setn, allbits, allbits2, flipn, flip_on, equality_copy, trivial_operations, even_odd, operator_lt, find_first, find_last, find_next_all, find_next_npos, find_next_last, find_nth_one, find_nth_all, find_nth_sparse, unordered_set, set_range_one, set_range_all, set_range_part` |
| `BitfieldTest/9` | 23 | 23 | 0 | Original GoogleTest | `empty, set1, setn, allbits, allbits2, flipn, flip_on, equality_copy, trivial_operations, even_odd, operator_lt, find_first, find_last, find_next_all, find_next_npos, find_next_last, find_nth_one, find_nth_all, find_nth_sparse, unordered_set, set_range_one, set_range_all, set_range_part` |
| `BitfieldTest/10` | 23 | 23 | 0 | Original GoogleTest | `empty, set1, setn, allbits, allbits2, flipn, flip_on, equality_copy, trivial_operations, even_odd, operator_lt, find_first, find_last, find_next_all, find_next_npos, find_next_last, find_nth_one, find_nth_all, find_nth_sparse, unordered_set, set_range_one, set_range_all, set_range_part` |
| `BitUtils` | 24 | 24 | 0 | Original GoogleTest | `findAndClearLSB32_1, findAndClearLSB32_2, findAndClearLSB64_1, findAndClearLSB64_2, findAndClearMSB32_1, findAndClearMSB32_2, findAndClearMSB64_1, findAndClearMSB64_2, popcount32, popcount64, clz32, clz64, ctz32, ctz64, compress32, compress64, compress128, expand32, expand64, expand128, bf_op_1, bf_it_1, rank_in_mask32, rank_in_mask64` |
| `ng_charreach` | 19 | 19 | 0 | Original GoogleTest | `init, set, clear, copy, assignment, flip, count, string, alpha, alpha2, caseless, caseless2, bitwise, bit5, find_last, setRange, find_nth, find_empty, dot` |
| `DB` | 1 | 1 | 0 | Original GoogleTest | `flagsToPlatform` |
| `CRC` | 1 | 1 | 0 | Original GoogleTest | `alignments` |
| `depth` | 15 | 15 | 0 | Original GoogleTest | `ctor, convert_throw, is_finite, is_infinite, is_unreachable, is_reachable, add_finite, add_inf, add_unr, sub_finite, sub_inf, sub_unr, operators, u64a_operators, unordered_set` |
| `FDR_Loadval/0` | 2 | 2 | 0 | Original GoogleTest | `Normal, CautiousEverywhere` |
| `FDR_Loadval/1` | 2 | 2 | 0 | Original GoogleTest | `Normal, CautiousEverywhere` |
| `flat_set` | 20 | 20 | 0 | Original GoogleTest | `empty, clear, one_element, some_elements, dupe_elements, init_ctor, insert_ilist, custom_compare, erase_values, erase_iter, erase_iters, erase_empty_range, emplace, swap, iter, iter_interop, compare_ops, get_allocator, max_size, hash_value` |
| `flat_map` | 19 | 19 | 0 | Original GoogleTest | `empty, insert, clear, sorted, dupe_keys, subscript, init_list, custom_compare, emplace, swap, iter, erase_values, erase_iter, erase_iters, erase_empty_range, get_allocator, compare_ops, max_size, hash_value` |
| `graph_util` | 3 | 3 | 0 | Original GoogleTest | `parallel, dag, degrees` |
| `ue2_graph` | 67 | 67 | 0 | Original GoogleTest | `graph_concept, vertex_list_concept, edge_list_concept, incidence_concept, bidi_concept, mutable_concept, property_concept, add_vertex, add_and_remove_vertex, add_edge, add_remove_edge1, add_remove_edge2, add_edge_clear1, add_edge_clear2, add_edge_clear_out, add_edge_clear_in, add_remove_edge_iter, vertices_0, vertices_1, out_edges_1, out_edges_2, in_edges_1, in_edges_2, parallel_1, edges_0a, edges_0b, edges_0c, edges_1a, edges_1b, edges_1c, edges_1d, edges_2a, edges_2b, edges_2c, edges_3a, degree, adj, inv_adj, square_brackets_v, square_brackets_e, vertex_ordering_1, vertex_ordering_2, get_v_2_arg, get_v_2_arg_const, get_e_2_arg, get_e_2_arg_const, get_v_3_arg, get_v_3_arg_const, get_e_3_arg, get_e_3_arg_const, get_vertex_index, get_vertex_index_const, get_edge_index, get_edge_index_const, get_vertex_all, get_vertex_all_const, get_vertex_bundle, get_vertex_bundle_const, get_edge_all, get_edge_all_const, get_edge_bundle, get_edge_bundle_const, add_vertex_prop, add_edge_prop, reverse_graph, reverse_graph_const, default_param` |
| `graph_undirected` | 2 | 2 | 0 | Original GoogleTest | `simple_ue2_graph, simple_adjacency_list` |
| `insertion_ordered_map` | 6 | 6 | 0 | Original GoogleTest | `empty, insert, insert_iter, find_const, find_mutable, operator_brackets` |
| `insertion_ordered_set` | 4 | 4 | 0 | Original GoogleTest | `empty, insert, insert_iter, find_const` |
| `MultiBit` | 16 | 16 | 0 | Original GoogleTest | `Set1, Set2, Set3, Set4, Set5, Set8, Set16, It1, It2, It3, SparseIteratorBegin1, SparseIteratorBegin2, SparseIteratorNext1, SparseIteratorNext2, SparseIteratorNextSmall, SizeTooBig` |
| `MultiBitComp` | 5 | 5 | 0 | Original GoogleTest | `CompCompsizeSparse, CompCompsizeDense, CompIntegration1, CompIntegration2, CompIntegration3` |
| `NFAGraph` | 31 | 31 | 0 | Original GoogleTest | `CalcComp1, CalcComp2, RecalcComp1, RemoveEquivalence1, RemoveEquivalence2, RemoveEquivalence3, RemoveEquivalence4, RemoveEquivalence5, RemoveEquivalence6, RemoveEquivalence7, RemoveEquivalence_Reports1, RemoveEquivalence_Reports2, RemoveEquivalence_Reports3, RemoveEquivalence_Reports4, RemoveEquivalence_Reports5, RemoveRedundancy1, RemoveRedundancy2, RemoveRedundancy3, RemoveRedundancy4, RemoveRedundancy5, RemoveEdgeRedundancy1, RemoveEdgeRedundancy2, split1, split2, split3, split4, cyclicVerts1, cyclicVerts2, cyclicVerts3, cyclicVerts4, cyclicVerts5` |
| `Noodle` | 28 | 28 | 0 | Original GoogleTest | `nood1, nood2, noodLong, noodCutoverSingle, noodCutoverDouble, noodTerminateSingle, noodTerminateDouble, noodNoMatchSingle, noodNoMatchDouble, noodShortBufferSingle, noodShortBufferDouble, noodNulByteSingle, noodNulByteDouble, noodNulByteDoubleReverse, noodNonAlphaNoCase, noodDoubleCaseInsensitive, noodVariousSizesSingle, noodVariousSizesDouble, noodMatchAtEnd, noodMatchAtStart, noodSingleMatchLargeBuffer, noodDoubleMatchLargeBuffer, noodNulByteCutoverDouble, noodStreamingDouble, noodStreamingNoMatch, noodWithOffset, noodLongPatternCutover, noodDenseMatches` |
| `PackBits/0` | 4 | 4 | 0 | Original GoogleTest | `AllZeroes, AllOnes, SomeOnes, Holes` |
| `PackBits/1` | 4 | 4 | 0 | Original GoogleTest | `AllZeroes, AllOnes, SomeOnes, Holes` |
| `partial` | 12 | 12 | 0 | Original GoogleTest | `u32_1, u32_2, u32_3, u32_4, u64a_1, u64a_2, u64a_3, u64a_4, u64a_5, u64a_6, u64a_7, u64a_8` |
| `pqueue` | 27 | 27 | 0 | Original GoogleTest | `sort1, sort2, sort3, sort4, sort5, sort6, sort7, sort8, sort9, sort10, sort11, sort12, sort13, sort14, sort15, sort16, sort17, sort18, sort19, sort20, sort21, sort22, sort23, sort24, queue1, queue2, queue3` |
| `RoseMerge` | 1 | 1 | 0 | Rose leaf clustering | `uncalcLeaves_nonleaf` |
| `ValidateMask` | 6 | 6 | 0 | Original GoogleTest | `ValidMaskTests, AdvancedValidMaskTests, FullTests, ManualTest_0, ManualTest_1, ManualTest_2` |
| `ValidateMask32` | 3 | 3 | 0 | Original GoogleTest | `testMask32_1, testMask32_2, testMask32_3` |
| `RVermicelli` | 5 | 5 | 0 | Original GoogleTest | `ExecNoMatch1, Exec1, Exec2, Exec3, Exec4` |
| `RNVermicelli` | 5 | 5 | 0 | Original GoogleTest | `ExecNoMatch1, Exec1, Exec2, Exec3, Exec4` |
| `RDoubleVermicelli` | 5 | 5 | 0 | Original GoogleTest | `Exec1, Exec2, Exec3, Exec4, Exec5` |
| `SimdUtilsTest/0` | 22 | 22 | 0 | Original GoogleTest | `zero, ones, and1, and2, or1, or2, xor1, xor2, andnot1, andnot2, not1, not2, isnonzero, clearbit, testbit, setbit, diffrich, diffrich64, loadu, load_store, loadbytes_storebytes, lshift64` |
| `SimdUtilsTest/1` | 22 | 22 | 0 | Original GoogleTest | `zero, ones, and1, and2, or1, or2, xor1, xor2, andnot1, andnot2, not1, not2, isnonzero, clearbit, testbit, setbit, diffrich, diffrich64, loadu, load_store, loadbytes_storebytes, lshift64` |
| `SimdUtilsTest/2` | 22 | 22 | 0 | Original GoogleTest | `zero, ones, and1, and2, or1, or2, xor1, xor2, andnot1, andnot2, not1, not2, isnonzero, clearbit, testbit, setbit, diffrich, diffrich64, loadu, load_store, loadbytes_storebytes, lshift64` |
| `SimdUtilsTest/3` | 22 | 22 | 0 | Original GoogleTest | `zero, ones, and1, and2, or1, or2, xor1, xor2, andnot1, andnot2, not1, not2, isnonzero, clearbit, testbit, setbit, diffrich, diffrich64, loadu, load_store, loadbytes_storebytes, lshift64` |
| `SimdUtils` | 1 | 1 | 0 | Original GoogleTest | `diff256` |
| `SimdUtilsTest` | 15 | 15 | 0 | Original GoogleTest | `alignment, movq, set1_16x8, set1_4x32, lshiftbyte128, rshiftbyte128, variableByteShift128, max_u8_m128, min_u8_m128, sadd_u8_m128, sub_u8_m128, load_m128_from_u64a, movemask_128, pshufb_m128, Alignr128` |
| `SuperVectorUtilsTest` | 29 | 29 | 0 | Original GoogleTest | `Zero128c, Ones128c, Loadu128c, Load128c, Equal128c, NotEqual128c, Not128c, And128c, OPAnd128c, OR128c, XOR128c, OPXOR128c, OPANDNOT128c, Movemask128c, Eqmask128c, LShift128c, LShift64_128c, RShift64_128c, RShift128c, pshufb128c, LShift128_128c, RShift128_128c, OnesLShift_128c, OnesLShiftVsRShift_128c, LShift32_128c, RShift32_128c, Lshift64_128c, Rshift64_128c, Alignr128c` |
| `Sheng16` | 5 | 5 | 0 | Original GoogleTest | `std_compile_header, std_run_B, std_run_Q, std_run_Q2, history_run_Q2` |
| `Shuffle` | 8 | 8 | 0 | Original GoogleTest | `PackedExtract32_1, PackedExtract32_2, PackedExtract32_3, PackedExtract64_1, PackedExtract64_2, PackedExtract64_3, PackedExtract128_1, PackedExtract_templatized_128_1` |
| `Shufti` | 11 | 11 | 0 | Original GoogleTest | `BuildMask1, BuildMask2, BuildMask4, ExecNoMatch1, ExecNoMatch2, ExecNoMatch3, ExecMatch1, ExecMatch2, ExecMatch3, ExecMatch4, ExecMatch5` |
| `DoubleShufti` | 32 | 32 | 0 | Original GoogleTest | `BuildMask1, BuildMask2, BuildMask4, BuildMask5, BuildMask6, BuildMask7, ExecNoMatch1, ExecNoMatch1b, ExecNoMatch2, ExecNoMatch2b, ExecNoMatch3, ExecNoMatch3b, ExecMatchShort1, ExecMatch1, ExecMatch2, ExecMatch3, ExecMatch4, ExecMatch4b, ExecMatch5, ExecMatchMixed1, ExecMatchMixed2, ExecMatchMixed3, ExecNoMatchVectorEdge, ExecNoOverreadPageBoundary, ExecMatchVectorEdge, ExecNoMatchLastByte, ExecMatchLastByte, ExecNoMatchLastByteShortBufNullPair, ExecNoMatchLastByteNullPairVaryLen, ExecMatchNullPairShortBuf, ExecNoMatchLastByteShortBuf, ExecMatchMixedShortBuf` |
| `ReverseShufti` | 9 | 9 | 0 | Original GoogleTest | `ExecNoMatch1, ExecNoMatch2, ExecNoMatch3, ExecMatch1, ExecMatch2, ExecMatch3, ExecMatch4, ExecMatch5, ExecMatch6` |
| `state_compress` | 10 | 10 | 0 | Original GoogleTest | `u32, u64a, m128_1, m128_2, m256_1, m256_2, m384_1, m384_2, m512_1, m512_2` |
| `Truffle` | 32 | 32 | 0 | Original GoogleTest | `CompileDot, CompileChars, ExecNoMatch1, ExecNoMatch2, ExecNoMatch3, ExecMiniMatch0, ExecMiniMatch1, ExecMiniMatch2, ExecMiniMatch3, ExecMatchBig, ExecMatch1, ExecMatch2, ExecMatch3, ExecMatch4, ExecMatch5, ExecMatch6, ExecMatch7, CompileRanges, CompileEmpty, CompileSameNibbleDiffHigh, ExecSingleByte, ExecSingleByteNoMatch, ExecHighByteMatch, ExecHighByteNoMatchSameNibble, ExecNulCharMatch, ExecDotMatchAll, ExecMatchAtBufferEnd, ExecVaryingLengths, ExecAlignmentSweep, ExecMultipleCharsInClass, ExecAllSingleCharClasses, ExecBoundaryChars` |
| `ReverseTruffle` | 22 | 22 | 0 | Original GoogleTest | `ExecNoMatch1, ExecNoMatch2, ExecNoMatch3, ExecMiniMatch0, ExecMiniMatch1, ExecMiniMatch2, ExecMatch1, ExecMatch2, ExecMatch3, ExecMatch4, ExecMatch5, ExecSingleByte, ExecSingleByteNoMatch, ExecHighByteReverse, ExecNulReverse, ExecMatchAtBufferStart, ExecVaryingLengths, ExecLargeBuffer, ExecAlignmentSweep, ExecAllSingleCharClasses, ExecMultipleMatches, ExecBoundaryChars` |
| `Unaligned` | 3 | 3 | 0 | Original GoogleTest | `StoreLoad16, StoreLoad32, StoreLoad64` |
| `unicode_set` | 6 | 6 | 0 | Unicode sets | `basic_1, range_1, range_2, range_3, subset, set_op` |
| `Uniform` | 12 | 12 | 0 | Original GoogleTest | `Sizes, loadstore_u8, loadstore_u16, loadstore_u32, loadstore_u64a, loadstore_m128, loadstore_m256, loadstore_m512, testbit_u32, testbit_u64a, clearbit_u32, clearbit_u64a` |
| `string` | 18 | 18 | 0 | Original GoogleTest | `case_iter1, case_iter2, case_iter3a, case_iter3b, case_iter3c, selfOverlap, reverse0, reverse1, reverse2, iterator_op1, iterator_op2, eq, contains_cs, contains_nc, contains_empty, cat, erase, erase_nc` |
| `Vermicelli` | 6 | 6 | 0 | Original GoogleTest | `ExecNoMatch1, Exec1, Exec2, Exec3, Exec4, noodEarlyExit` |
| `DoubleVermicelli` | 5 | 5 | 0 | Original GoogleTest | `ExecNoMatch1, Exec1, Exec2, Exec3, Exec4` |
| `NVermicelli` | 5 | 5 | 0 | Original GoogleTest | `ExecNoMatch1, Exec1, Exec2, Exec3, Exec4` |
| `DoubleVermicelliMasked` | 5 | 5 | 0 | Original GoogleTest | `ExecNoMatch1, Exec1, Exec2, Exec3, Exec4` |
| `VermicelliExtra` | 14 | 14 | 0 | Original GoogleTest | `SmallMatchSingleByte, SmallNoMatchSingleByte, SmallMatchTwoBytes, SmallNoCaseMatch, SmallRangeSweep, ExactVecSizeNoMatch, ExactVecSizeMatchFirst, ExactVecSizeMatchLast, ExactVecSizePlusOne, PerPositionForward, PerPositionReverse, NonAlphaChars, AlignmentStress, ForwardReverseConsistency` |
| `NVermicelliExtra` | 8 | 8 | 0 | Original GoogleTest | `SmallSingleByte, SmallRangeSweep, NoCaseSmall, ExactVecSizeAllMatch, ExactVecSizeFirstDiff, ExactVecSizeLastDiff, PerPositionSweep, ForwardReverseConsistency` |
| `RVermicelliExtra` | 6 | 6 | 0 | Original GoogleTest | `SmallSingleByte, SmallThreeBytes, SmallRangeSweep, ExactVecSizeNoMatch, ExactVecSizeMatchFirst, ExactVecSizeMatchLast` |
| `RNVermicelliExtra` | 3 | 3 | 0 | Original GoogleTest | `SmallSingleByte, SmallRangeSweep, PerPositionSweep` |
| `DoubleVermicelliExtra` | 10 | 10 | 0 | Original GoogleTest | `TwoByteBuffer, TwoByteNoFullMatch, ThreeByteMatchMiddle, SmallRangeSweep, PartialMatchAtEnd, NoCaseSmall, ExactVecSize, ExactVecSizePlusOne, PerPositionSweep, CrossBoundarySweep` |
| `RDoubleVermicelliExtra` | 5 | 5 | 0 | Original GoogleTest | `ExecNoMatch1, TwoByteBuffer, SmallRangeSweep, MultipleMatchesReverse, PerPositionSweep` |
| `DoubleVermicelliMaskedExtra` | 4 | 4 | 0 | Original GoogleTest | `TwoByteBuffer, SmallRangeSweep, MaskPartialBits, PerPositionSweep` |
| `compare/compare` | 1024 | 1024 | 0 | Original GoogleTest | `my_our_is/0–255, my_to/0–255, their32/0–255, their64/0–255` |
| `Lbr/LbrTest` | 56 | 56 | 0 | Original GoogleTest | `MatchMin/0–13, MatchMax/0–13, InitCompressedState0/0–13, QueueExecToMatch/0–13` |
| `MultiBit/MultiBitTest` | 925 | 925 | 0 | Original GoogleTest | `BoundedIteratorSingle/0–36, BoundedIteratorAll/0–36, BoundedIteratorEven/0–36, BoundedIteratorOdd/0–36, Set/0–36, Iter/0–36, IterAll/0–36, AnyPrecise/0–36, Any/0–36, All/0–36, UnsetRange1/0–36, UnsetRange2/0–36, UnsetRange3/0–36, InitRangeAll/0–36, InitRangeNone/0–36, InitRangeOne/0–36, InitRangeChunked/0–36, InitRangePlanChunked/0–36, SparseIteratorBeginAll/0–36, SparseIteratorBeginThirds/0–36, SparseIteratorNextAll/0–36, SparseIteratorNextExactStrided/0–36, SparseIteratorNextNone/0–36, SparseIteratorUnsetAll/0–36, SparseIteratorUnsetHalves/0–36` |
| `MultiBitComp/MultiBitCompTest` | 78 | 78 | 0 | Original GoogleTest | `CompCompressDecompressSparse/0–38, CompCompressDecompressDense/0–38` |
| `ng_find_matches/MatchesTest` | 105 | 105 | 0 | Original GoogleTest | `Check/0–104` |
| `NFAGraph/LiteralSetCompressTest` | 2 | 2 | 0 | Original GoogleTest | `Run/0–1` |
| `PureRepeat/NFAPureRepeatTest` | 22 | 22 | 0 | Original GoogleTest | `Check/0–21` |
| `NFAWidth/NFAWidthTest` | 20 | 20 | 0 | Original GoogleTest | `Check/0–19` |
| `Parser/ParserTest` | 26 | 26 | 0 | parser | `clone/0–12, prefilter/0–12` |
| `Repeat/RepeatTest` | 820 | 820 | 0 | Original GoogleTest | `MatchSuccess/0–81, MatchNegSuccess/0–81, MatchFail/0–81, FillRing/0–81, FindTops/0–81, NextMatch/0–81, NextMatchFilledRepeat/0–81, TwoTops/0–81, Pack/0–81, LargeGap/0–81` |
| `SparseOptimal/SparseOptimalTest` | 10080 | 10080 | 0 | Original GoogleTest | `Simple1/0–671, TwoTopsNeg/0–671, Simple2a/0–671, Simple2b/0–671, Simple2c/0–671, Simple2d/0–671, Simple2e/0–671, Simple3a/0–671, Simple3b/0–671, Simple3c/0–671, Simple3d/0–671, Simple3e/0–671, LargeGap/0–671, ThreeTops/0–671, FillTops/0–671` |
| `ValidUtf8/ValidUtf8Test` | 42 | 42 | 0 | UTF-8 | `check/0–41` |
| **Total** | **14,162** | **14,162** | **0** | | |

## Additional debug fixtures

The FDR fixtures copy and scan Rust word tables with grouped confirmations, supplementary masks, flood handling and no-repeat checks. This exercises the stride-one FDR filter and portable Teddy filters at the requested bucket and mask widths. The production exact-literal SIMD paths have separate Rust tests. The upstream FDRFlood test body returns early for available Teddy hints. The fixture audit reruns all of these tests with the upstream strict branch enabled. The separate Rust test `masked_streams_all_layouts` checks masks and repeated bytes across all 17 layouts and all chunk boundaries.

| Original suite | Cases | Verified | Remaining | Coverage | Original tests |
| --- | ---: | ---: | ---: | --- | --- |
| `FDR` | 2 | 2 | 0 | Original GoogleTest | `FDRTermS, FDRTermB` |
| `FDR/FDRp` | 90 | 90 | 0 | Original GoogleTest | `Simple/0–8, SimpleSingle/0–8, MultiLocation/0–8, NoRepeat1/0–8, NoRepeat2/0–8, NoRepeat3/0–8, SmallStreaming/0–8, SmallStreaming2/0–8, moveByteStream/0–8, Stream1/0–8` |
| `FDR/FDRpp` | 27 | 27 | 0 | Original GoogleTest | `AlignAndTooEarly/0–26` |
| `FDR/FDRpa` | 36 | 36 | 0 | Original GoogleTest | `ShortWritings/0–35` |
| `FDRFlood/FDRFloodp` | 27 | 27 | 0 | Original GoogleTest | `NoMask/0–8, WithMask/0–8, StreamingMask/0–8` |
| `LimEx/LimExModelTest` | 35 | 35 | 0 | Original GoogleTest | `StateSize/0–4, QueueExec/0–4, CompressExpand/0–4, InitCompressedState0/0–4, QueueExecToMatch/0–4, QueueExecRose/0–4, CheckFinalState/0–4` |
| `LimExReverse/LimExReverseTest` | 5 | 5 | 0 | Original GoogleTest | `BlockExecReverse/0–4` |
| `LimExZombie/LimExZombieTest` | 5 | 5 | 0 | Original GoogleTest | `GetZombieStatus/0–4` |
| **Total** | **227** | **227** | **0** | | |

## Architecture-conditional replays

**132 of 132 passed** in a separate run. Test headers enable the original BMI2, AVX2, AVX-512, SVE and SVE2 fixture bodies after loading the host types. The Rust code uses portable operations and available host SIMD. This verifies table formats and behavior. It does not verify that a particular CPU instruction executed. This count can overlap with the release inventory on other platforms.

| Suite | Cases | Original tests |
| --- | ---: | --- |
| `MaskedMove` | 1 | `tymm` |
| `Shuffle` | 4 | `PackedExtract256_1, PackedExtract_templatized_256_1, PackedExtract512_1, PackedExtract_templatized_512_1` |
| `SuperVectorUtilsTest` | 56 | `Zero256c, Ones256c, Loadu256c, Load256c, Equal256c, NotEqual256c, Not256c, And256c, OPAnd256c, OR256c, XOR256c, OPXOR256c, OPANDNOT256c, Movemask256c, Eqmask256c, pshufb256c, LShift256c, LShift64_256c, LShift64_256c_LargeShift, RShift64_256c, RShift64_256c_LargeShift, RShift256c, LShift128_256c, RShift128_256c, OnesLShift_256c, RShiftImm256c, RShiftVsLShiftImm256c, Alignr256c, Zero512c, Ones512c, Loadu512c, Load512c, Equal512c, NotEqual512c, Not512c, And512c, OPAnd512c, OR512c, XOR512c, OPXOR512c, OPANDNOT512c, Movemask512c, Eqmask512c, pshufb512c, LShift512c, LShift64_512c, RShift64_512c, RShift64_512c_LargeShift, RShift512c, RShift128_512c, LShift128_512c, OnesLShift512c, LShiftImm512c, RShiftImm512c, LShiftVsRShiftImm512c, Alignr512c` |
| `BitUtils` | 1 | `pdep64` |
| `SimdUtilsTest` | 2 | `set32x8, set2x128` |
| `TruffleWide` | 17 | `CompileDot, CompileChars, ExecNoMatch1, ExecNoMatch2, ExecNoMatch3, ExecMiniMatch0, ExecMiniMatch1, ExecMiniMatch2, ExecMiniMatch3, ExecMatchBig, ExecMatch1, ExecMatch2, ExecMatch3, ExecMatch4, ExecMatch5, ExecMatch6, ExecMatch7` |
| `ReverseTruffleWide` | 11 | `ExecNoMatch1, ExecNoMatch2, ExecNoMatch3, ExecMiniMatch0, ExecMiniMatch1, ExecMiniMatch2, ExecMatch1, ExecMatch2, ExecMatch3, ExecMatch4, ExecMatch5` |
| `Vermicelli16` | 6 | `ExecNoMatch1, Exec1, Exec2, Exec3, Exec4, Exec5` |
| `NVermicelli16` | 6 | `ExecNoMatch1, Exec1, Exec2, Exec3, Exec4, Exec5` |
| `DoubleVermicelli16` | 5 | `ExecNoMatch1, ExecNoMatch2, ExecNoMatch3, Exec1, Exec2` |
| `DoubleVermicelliMasked16` | 6 | `ExecNoMatch1, Exec1, Exec2, Exec3, Exec4, Exec5` |
| `RVermicelli16` | 6 | `ExecNoMatch1, Exec1, Exec2, Exec3, Exec4, Exec5` |
| `RNVermicelli16` | 6 | `ExecNoMatch1, Exec1, Exec2, Exec3, Exec4, Exec5` |
| `Sheng32` | 5 | `std_compile_header, std_run_B, std_run_Q, std_run_Q2, history_run_Q2` |
