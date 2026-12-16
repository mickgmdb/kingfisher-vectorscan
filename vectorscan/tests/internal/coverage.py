#!/usr/bin/env python3
"""Update the verified case inventory after a full internal test run."""

import argparse
import difflib
import re
import subprocess
from pathlib import Path
from harness import add_target, directory
from inventory import inventory, read_xml

repo = Path(__file__).resolve().parents[3]
parser = argparse.ArgumentParser(description=__doc__)
add_target(parser)
parser.add_argument("--oracle", type=Path)
parser.add_argument("--debug-oracle", type=Path)
parser.add_argument(
    "--output", type=Path, default=repo / "vectorscan/INTERNAL_TESTS.md"
)
parser.add_argument(
    "--check",
    action="store_true",
    help="Fail on inventory drift instead of updating it",
)
parser.add_argument(
    "--strict", action="store_true", help="Require all reports and complete coverage"
)
args = parser.parse_args()
build = (args.oracle or directory(args.target)).resolve()
debug = (args.debug_oracle or directory(args.target, debug=True)).resolve()


def report(filename):
    root = read_xml(build / filename)
    if any(int(root.get(k, 0)) for k in ("errors", "failures", "disabled")):
        raise RuntimeError(f"{filename} did not pass.")
    if (
        root.tag != "testsuites"
        or not len(root)
        or int(root.get("tests")) != sum(len(s) for s in root)
    ):
        raise RuntimeError(f"Incomplete or empty test report in {filename}")
    if len({s.get("name") for s in root}) != len(root):
        raise RuntimeError(f"Duplicate suites in {filename}")
    return root


def names(suite):
    cases = {
        (case.get("name"), case.get("value_param"))
        for case in suite
        if case.get("status") == "run"
    }
    if len(cases) != int(suite.get("tests")):
        raise RuntimeError(f"Incomplete test report for {suite.get('name')}")
    return cases


root = report("unit-internal.xml")
reports = [report("unit-internal-rust.xml")]
for extra in (
    "unit-multibit-rust.xml",
    "unit-graph-rust.xml",
    "unit-containers-rust.xml",
):
    if args.strict or (build / extra).exists():
        reports.append(report(extra))
native = {s.get("name"): names(s) for s in root}
debug_suites = []
if args.strict or (debug / "unit-internal-extra.xml").exists():
    debug_suites = [
        s
        for s in report(debug / "unit-internal-extra.xml")
        if s.get("name") not in native
    ]
    native.update({s.get("name"): names(s) for s in debug_suites})
    if args.strict and not debug_suites:
        raise RuntimeError("Missing debug-only native tests")
    if args.strict or (debug / "unit-internal-debug-rust.xml").exists():
        reports.append(report(debug / "unit-internal-debug-rust.xml"))
rust_tests = subprocess.run(
    [
        "cargo",
        "test",
        *(
            ["--target", args.target, "--target-dir", build / "cargo"]
            if args.target
            else []
        ),
        "-p",
        "vectorscan",
        "--lib",
        "--",
        "--color",
        "never",
        "--format",
        "pretty",
        "rust::parser",
        "rust::role_aliasing",
        "rust::database::checksum",
        "rust::hwlm::table",
        "rust::shufti::wide",
    ],
    cwd=repo,
    text=True,
    stdout=subprocess.PIPE,
)
print(rust_tests.stdout, end="")
rust_tests.check_returncode()

# Never credit a translation if the native suite has grown or a Rust test has
# been renamed, skipped, filtered out or deleted. The parameterized Rust tests
# read each original input from the vendored fixtures and check input counts.
ran = set(re.findall(r"^test (\S+) \.\.\. ok$", rust_tests.stdout, re.M))
coverage = {}
supplemental = {
    "rust::database::checksum::tests::split_checksum_and_platform_flags",
    "rust::hwlm::table::tests::masked_streams_all_layouts",
    "rust::shufti::wide::tests::all_two_byte_masks",
    "rust::shufti::wide::tests::wide_masks_preserve_every_byte",
}
if supplemental - ran:
    raise RuntimeError(f"Missing supplemental Rust tests: {supplemental - ran}")


def translated(suite, label, tests):
    actual = {case for case, _ in native[suite]}
    if actual != set(tests):
        raise RuntimeError(f"Update the {suite} translation for {actual ^ set(tests)}")
    missing = set(tests.values()) - ran
    if missing:
        raise RuntimeError(f"Rust tests missing for {suite}: {missing}")
    coverage[suite] = label


translated(
    "Parser/ParserTest",
    "parser",
    {
        f"{kind}/{i}": f"rust::parser::fixtures::original_parser_{test}"
        for kind, test in (("clone", "clone"), ("prefilter", "prefilters"))
        for i in range(13)
    },
)
translated(
    "ValidUtf8/ValidUtf8Test",
    "UTF-8",
    {f"check/{i}": "rust::parser::fixtures::original_utf8_validate" for i in range(42)},
)
translated(
    "RoseMerge",
    "Rose leaf clustering",
    {"uncalcLeaves_nonleaf": "rust::role_aliasing::tests::uncalc_leaves_nonleaf"},
)
translated(
    "unicode_set",
    "Unicode sets",
    {
        name: "rust::parser::unicode_set::" + name
        for name in ("basic_1", "range_1", "range_2", "range_3", "subset", "set_op")
    },
)
for rust in reports:
    for suite in rust:
        name = suite.get("name")
        if name in coverage:
            raise RuntimeError(f"Duplicate Rust run for {name}")
        cases = names(suite)
        if cases != native[name]:
            differences = sorted(cases ^ native[name], key=str)[:10]
            raise RuntimeError(f"Mismatched cases for {name}: {differences}")
        coverage[name] = "Original GoogleTest"
if args.strict and native.keys() != coverage.keys():
    raise RuntimeError(f"Missing Rust coverage for {native.keys() - coverage.keys()}")
suites = []
for suite in [*root, *debug_suites]:
    name = suite.get("name")
    count = int(suite.get("tests"))
    cases = [test.get("name") for test in suite]
    assert len(cases) == count
    grouped = {}
    for n in cases:
        m = re.fullmatch(r"(.+)/(\d+)", n)
        if m:
            grouped.setdefault(m[1], []).append(int(m[2]))
        else:
            grouped[n] = []
    parts = []
    for n, ids in grouped.items():
        if ids and sorted(ids) == list(range(len(ids))):
            parts.append(f"{n}/0–{max(ids)}")
        elif ids:
            parts.extend(f"{n}/{i}" for i in ids)
        else:
            parts.append(n)
    suites.append((name, count, ", ".join(parts)))


def summary(suites):
    return sum(t[1] for t in suites), sum(c for n, c, _ in suites if n in coverage)


release = suites[: len(root)]
additional = suites[len(root) :]
total, passed = summary(release)
debug_total, debug_passed = summary(additional)
extra_line = (
    f"\nThe debug build enables **{debug_total:,} additional cases**. "
    f"**{debug_passed:,} verified, {debug_total-debug_passed:,} remaining.**\n"
    if additional
    else ""
)
if args.strict or (
    (debug / "unit-internal-extra.xml").exists()
    and (build / "unit-internal-wide-rust.xml").exists()
):
    stats = inventory(build, debug)
    extra_line += f"""
The registration check reconciled **{stats['declarations']:,} distinct test declarations in {len(stats['by_file'])} source files** with the release, additional debug and architecture-conditional reports. Of {stats['debug']:,} debug registrations, {stats['shared']:,} use the same inputs as release and {stats['debug_new']:,} are unique to debug. The release build adds {stats['release']-stats['shared']:,} registrations. The check uses parameter values with their multiplicities because the debug build renumbers inputs at {stats['shifted']:,} shared test names.

Counts track registered cases, including parameter combinations that upstream guards exclude from part or all of the test body. See the [fixture audit](INTERNAL_AUDIT.md) for the measured early returns, assertion checks and additional flood tests. Run `python3 vectorscan/tests/internal/audit.py --check` after the primary suite to repeat the audit.
"""
reference = (
    (build / "unit-internal.xml").relative_to(repo)
    if build.is_relative_to(repo)
    else build / "unit-internal.xml"
)
header = f"""# Vectorscan internal test coverage

The reference run in `{reference}` contains **{total:,} tests in {len(release)} suites**. The counts below refer to original cases. A single Rust test can run multiple original inputs. Only verified ports are credited. The public API tests are tracked separately. The reference suite reflects the configured architecture. In particular, AVX and SVE conditional tests are absent in the macOS arm64 run.

**{passed:,} verified, {total-passed:,} remaining.**
{extra_line}
## How to verify

Run `python3 vectorscan/tests/internal/ci.py --check` on macOS arm64 to build the native reference, run all Rust harnesses, and compare the complete inventory with this file. The runner requires Python 3.9+, Rust, CMake, Make, a C++ compiler and Boost headers. It stores individual logs next to the XML reports. Omit `--check` to regenerate the file. Use `--host` on another architecture to validate its own reference and write `target/oracle/INTERNAL_TESTS.md`. Each run requires fresh reports, checks all original case names and parameter values, and fails on missing suites. It also verifies that the Rust translations ran.

On Apple silicon with Rosetta and the Rust `x86_64-apple-darwin` target installed, run `python3 vectorscan/tests/internal/ci.py --host --target x86_64-apple-darwin`. It builds separate x86-64 C++ and Rust executables in `target/oracle-rosetta/{{Release,Debug}}` using an SSE4.2 baseline. The verified Rosetta and Ubuntu 24.04 arm64 runs each covered 14,162 release cases, 227 additional debug cases and 132 architecture-conditional replays against the corresponding native host inventory. Both harness configurations use optimized Rust code.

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
"""


def write_rows(suites):
    total, passed = summary(suites)
    rows = []
    for n, c, tests in suites:
        done = c if n in coverage else 0
        rows.append(
            f'| `{n}` | {c} | {done} | {c-done} | {coverage.get(n,"Pending")} | `{tests}` |'
        )
    rows.append(
        f"| **Total** | **{total:,}** | **{passed:,}** | **{total-passed:,}** | | |"
    )
    return "\n".join(rows) + "\n"


output = header + write_rows(release)
print(f"{passed:,}/{total:,} release internal cases verified.")
if additional:
    output += """
## Additional debug fixtures

The FDR fixtures copy and scan Rust word tables with grouped confirmations, supplementary masks, flood handling and no-repeat checks. This exercises the stride-one FDR filter and portable Teddy filters at the requested bucket and mask widths. The production exact-literal SIMD paths have separate Rust tests. The upstream FDRFlood test body returns early for available Teddy hints. The fixture audit reruns all of these tests with the upstream strict branch enabled. The separate Rust test `masked_streams_all_layouts` checks masks and repeated bytes across all 17 layouts and all chunk boundaries.

| Original suite | Cases | Verified | Remaining | Coverage | Original tests |
| --- | ---: | ---: | ---: | --- | --- |
""" + write_rows(additional)
    print(f"{debug_passed:,}/{debug_total:,} additional debug cases verified.")
if args.strict or (build / "unit-internal-wide-rust.xml").exists():
    # The native host can lack these feature flags. Check every included test
    # against the source declarations directly, separate from the host count.
    src = repo / "kingfisher-vectorscan-sys/vectorscan/unit/internal"
    expected = set()
    for unit in [
        "bitutils",
        "masked_move",
        "shuffle",
        "simd_utils",
        "supervector",
        "truffleWide",
        "vermicelli",
        "rvermicelli",
        "sheng",
    ]:
        text = (src / (unit + ".cpp")).read_text()
        for group, name in re.findall(r"^TEST\(\s*(\w+)\s*,\s*(\w+)\s*\)", text, re.M):
            if unit == "bitutils" and name != "pdep64":
                continue
            if unit == "simd_utils" and name not in ("set32x8", "set2x128"):
                continue
            if unit in ("supervector", "shuffle") and not re.search("256|512", name):
                continue
            if unit in ("vermicelli", "rvermicelli") and not group.endswith("16"):
                continue
            if unit == "sheng" and group == "Sheng16":
                continue
            expected.add((group, name))
    wide = report("unit-internal-wide-rust.xml")
    actual = {(s.get("name"), name) for s in wide for name, _ in names(s)}
    if actual != expected:
        raise RuntimeError(f"Unexpected or missing wide tests: {actual ^ expected}")
    output += f"""
## Architecture-conditional replays

**{len(actual):,} of {len(expected):,} passed** in a separate run. Test headers enable the original BMI2, AVX2, AVX-512, SVE and SVE2 fixture bodies after loading the host types. The Rust code uses portable operations and available host SIMD. This verifies table formats and behavior. It does not verify that a particular CPU instruction executed. This count can overlap with the release inventory on other platforms.

| Suite | Cases | Original tests |
| --- | ---: | --- |
"""
    for suite in wide:
        tests = ", ".join(t.get("name") for t in suite)
        output += f'| `{suite.get("name")}` | {len(suite)} | `{tests}` |\n'
    print(f"{len(actual):,}/{len(expected):,} architecture-conditional cases replayed.")
if args.check:
    previous = args.output.read_text()
    if previous != output:
        print(
            "".join(
                difflib.unified_diff(
                    previous.splitlines(keepends=True),
                    output.splitlines(keepends=True),
                    fromfile=str(args.output),
                    tofile="current host",
                )
            )
        )
        raise SystemExit(
            "Internal test inventory differs. Run python3 vectorscan/tests/internal/ci.py on macOS arm64."
        )
else:
    args.output.write_text(output)
