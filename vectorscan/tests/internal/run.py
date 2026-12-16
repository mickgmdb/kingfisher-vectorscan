#!/usr/bin/env python3
"""Build the original internal GoogleTest fixtures and run them against Rust."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from harness import Harness, root, run, strict_flood

here = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument(
    "--cross-target",
    help="Build Rust for this Linux target using a cross-configured --oracle tree",
)
execution = parser.add_mutually_exclusive_group()
execution.add_argument(
    "--build-only", action="store_true", help="Link the fixture binary without running it"
)
execution.add_argument(
    "--runner", help="Run the linked tests with a command such as 'qemu-x86_64 -cpu max'"
)
mode = parser.add_mutually_exclusive_group()
mode.add_argument(
    "--wide",
    action="store_true",
    help="Replay wide vector fixtures using host-portable Rust implementations",
)
mode.add_argument(
    "--debug", action="store_true", help="Run non-release internal fixtures"
)
parser.add_argument(
    "--strict-flood",
    action="store_true",
    help="With --debug, replay the FDRFlood cases with every Teddy assertion enabled",
)
harness = Harness(parser)
args, gtest = harness.args, harness.gtest
build, obj = harness.build, harness.obj
if args.strict_flood and not args.debug:
    parser.error("--strict-flood requires --debug")
if args.debug and not (args.cross_target or args.strict_flood or args.build_only):
    run(
        build / "bin/unit-internal",
        "--gtest_filter=FDR.*:FDR/*.*:FDRFlood/*.*:LimEx*/*.*",
        "--gtest_output=xml:" + str(build / "unit-internal-extra.xml"),
    )

# Reuse CMake's feature defines, C++ ABI flags and the exact original tests.
# No native engine or native accelerator library is linked into the result.
suite = "internal-wide" if args.wide else "internal"
if args.strict_flood:
    suite = "internal-strict"
out = build / ("rust-" + suite)
out.mkdir(exist_ok=True)
run(harness.compiler, *harness.flags, "-c", here / "bridge.cpp", "-o", out / "bridge.o")
# LBR uses the Rust parser's HIR and the real hs_populate_platform API.
harness.rustlib(
    here / "bridge.rs",
    out / "bridge.a",
    *(["--cfg", "debug_fixtures"] if args.debug else []),
    *(["--cfg", "wide_fixtures"] if args.wide else []),
    crates=["vectorscan-capi", "vectorscan"],
    features=["vectorscan/internal-tests", "vectorscan-capi/internal-tests"],
    dependencies=["regex_syntax"],
)
fixtures = [
    "main",
    "shufti",
    "truffle",
    "vermicelli",
    "vermicelli_extra",
    "rvermicelli",
]
if args.debug or args.wide:
    fixtures = ["main"]
objects = [obj / "internal" / (name + ".cpp.o") for name in fixtures]
objects.append(obj / "gtest/gtest-all.cc.o")
if args.cross_target:
    # The cross C++ compiler supplies the target's vector and calling ABI.
    # Ask CMake for the test objects alone, without executing a host oracle.
    run(
        "make",
        "-C",
        build / "unit",
        "-j",
        str(args.jobs),
        *(path.relative_to(obj) for path in objects),
    )
# Inline helpers are resolved by substituting declaration-only headers.
# The test sources and all expected values remain unchanged.
simd = [
    "compare",
    "unaligned",
    "simd_utils",
    "supervector",
    "pack_bits",
    "bitutils",
    "partial",
    "state_compress",
    "uniform_ops",
    "shuffle",
    "bitfield",
    "charreach",
    "rose_mask",
    "rose_mask_32",
    "fdr_loadval",
    "util_string",
]
if "internal/masked_move.cpp.o" in harness.link.read_text():
    simd.append("masked_move")
extra = [
    "repeat",
    "lbr",
    "database",
    "noodle",
    "sheng",
    "nfagraph_width",
    "nfagraph_repeat",
    "nfagraph_find_matches",
]


if args.debug:
    simd = []
    extra = ["fdr_flood"] if args.strict_flood else ["fdr", "fdr_flood", "limex_nfa"]


if args.wide:
    simd = ["masked_move", "shuffle", "supervector", "bitutils", "simd_utils"]
    extra = ["truffleWide", "vermicelli", "rvermicelli", "sheng"]
    if not any(arg.startswith("--gtest_filter") for arg in gtest):
        gtest.append(
            "--gtest_filter=MaskedMove.*:Shuffle.*256*:Shuffle.*512*:"
            "SuperVectorUtilsTest.*256*:SuperVectorUtilsTest.*512*:"
            "*TruffleWide.*:*Vermicelli*16.*:Sheng32.*:Sheng64.*:"
            "BitUtils.pdep64:SimdUtilsTest.set32x8:SimdUtilsTest.set2x128"
        )


def compile_fixture(name):
    includes = here / "include"
    if name in simd:
        includes /= "simd"
    elif name in ("fdr", "fdr_flood"):
        includes /= "fdr"
    elif name.startswith("nfagraph_"):
        includes /= "nfagraph"
    elif name in ("lbr", "database", "noodle", "sheng", "limex_nfa"):
        includes /= name
    prepend = []
    if args.wide:
        if name in simd:
            adapter = here / "include/wide/vector.h"
        elif name == "sheng":
            adapter = includes / "wide.h"
        else:
            adapter = here / "include/wide/arm.h"
        prepend = ["-include", adapter]
    src = root / "kingfisher-vectorscan-sys/vectorscan/unit/internal" / (name + ".cpp")
    if args.strict_flood:
        src = strict_flood(src, out)
    output = out / (name + ".o")
    run(
        harness.compiler,
        "-I",
        includes,
        *prepend,
        *harness.flags,
        # simd_utils.cpp checks 128-bit shifts with assert, not ASSERT_EQ.
        *(["-UNDEBUG"] if name == "simd_utils" else []),
        "-c",
        src,
        "-o",
        output,
    )
    return output


with ThreadPoolExecutor(max_workers=min(args.jobs, 6)) as workers:
    objects.extend(workers.map(compile_fixture, simd + extra))
harness.run(suite, [*objects, out / "bridge.o", out / "bridge.a"])
