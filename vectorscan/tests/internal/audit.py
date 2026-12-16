#!/usr/bin/env python3
"""Replay upstream early returns on the original and Rust-backed fixtures.

Run ci.py first. Only the copies in the audit directory carry instrumentation.
The ordinary compatibility runs still compile all original tests unchanged.
"""

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import difflib
from fnmatch import fnmatchcase
import os
from pathlib import Path
import re
import subprocess
import sys
from harness import add_target, compiler_settings, directory, root, source, strict_flood
from inventory import inventory, report_names

here = Path(__file__).resolve().parent
src = source / "unit/internal"
parser = argparse.ArgumentParser(description=__doc__)
add_target(parser)
mode = parser.add_mutually_exclusive_group()
mode.add_argument("--host", action="store_true", help="Write the results under target/")
mode.add_argument("--check", action="store_true", help="Compare with INTERNAL_AUDIT.md")
args = parser.parse_args()
if args.target and not args.host:
    parser.error("Cross-target inventories use --host")
release = directory(args.target)
debug = directory(args.target, debug=True)
registrations = inventory(release, debug)
audit = release.parent / ("audit" if args.target else "oracle-audit")
audit.mkdir(exist_ok=True)
env = {k: v for k, v in os.environ.items() if not k.startswith("GTEST_")}
link_flags = ["-arch", "x86_64"] if args.target else []
libs = (
    ["-framework", "CoreFoundation", "-framework", "Security", "-liconv"]
    if sys.platform == "darwin"
    else ["-ldl", "-lpthread", "-lm"]
)

filters = {
    "bitfield": "BitfieldTest/*.set_range_part",
    "repeat": "Repeat/*.*:SparseOptimal/*.*",
    "multi_bit": ":".join(
        "MultiBit/*." + n + "/*"
        for n in [
            "UnsetRange2",
            "SparseIteratorBeginThirds",
            "SparseIteratorNextExactStrided",
            "SparseIteratorUnsetHalves",
        ]
    ),
    "simd_utils": "SimdUtilsTest.lshiftbyte128:SimdUtilsTest.rshiftbyte128",
    "fdr": "FDR.*:FDR/*.*",
    "fdr_flood": "FDRFlood/*.*",
    "limex_nfa": "LimEx*/*.*",
    "truffleWide": "*TruffleWide.*",
    "sheng": "Sheng32.*",
}
trace = audit / "trace.cpp"
trace.write_text("""
#include "gtest/gtest.h"
#include <cstdio>
extern "C" void audit_return(const char *file, int line) {
    const auto *info = ::testing::UnitTest::GetInstance()->current_test_info();
    std::fprintf(stderr, "[EARLY] %s:%d %s.%s\\n", file, line, info->test_case_name(), info->name());
}
""")

# Record the original file and line even for macro bodies expanded elsewhere.
sites = {}
for fixture in sorted(src.glob("*.cpp")):
    text = fixture.read_text()
    if re.search(r"\b(?:DISABLED_\w+|GTEST_SKIP)\b", text):
        raise RuntimeError(f"Inspect explicitly skipped tests in {fixture.name}")
    if re.search(r"\breturn\s*;", text) and fixture.stem not in filters:
        raise RuntimeError(f"Audit new early returns in {fixture.name}")
    if fixture.stem not in filters:
        continue

    def record(m):
        line = 1 + text.count("\n", 0, m.start())
        # Every current bare return has a local if guard, including the
        # three macros. Keep its original condition visible in the report.
        prefix = text[: m.start()]
        guards = re.findall(r"\bif\s*\(([^{};]+?)\)\s*\{", prefix)
        if not guards:
            raise RuntimeError(f"Inspect unguarded exit at {fixture}:{line}")
        sites[f"{fixture.stem}:{line}"] = " ".join(guards[-1].split())
        return f'{{ audit_return("{fixture.stem}", {line}); return; }}'

    traced = re.sub(r"\breturn\s*;", record, text)
    (audit / fixture.name).write_text(
        'extern "C" void audit_return(const char *, int);\n'
        + f'#line 1 "{fixture}"\n'
        + traced
    )


def replay(build, kind, names, native=False):
    label = f'{kind}-{"native" if native else "rust"}'
    obj = build / "unit/CMakeFiles/unit-internal.dir"
    compiler, flags = compiler_settings(obj)
    out = audit / label
    out.mkdir(exist_ok=True)

    def compile_one(name):
        adapter = []
        if not native and name != "trace":
            includes = here / "include"
            if name in ("bitfield", "simd_utils"):
                includes /= "simd"
            if name in ("fdr", "fdr_flood"):
                includes /= "fdr"
            if name in ("sheng", "limex_nfa"):
                includes /= name
            if name == "multi_bit":
                includes = here.parent / "multibit/include"
            adapter = ["-I", includes]
            if kind == "wide":
                header = (
                    includes / "wide.h" if name == "sheng" else includes / "wide/arm.h"
                )
                adapter += ["-include", header]
        target = out / (name + ".o")
        extra = ["-UNDEBUG"] if name == "simd_utils" else []
        source_file = audit / (name + ".cpp")
        if name == "fdr_flood" and kind == "strict":
            source_file = strict_flood(source_file, out)
        subprocess.run(
            [
                compiler,
                *adapter,
                *flags,
                *extra,
                "-I",
                src,
                "-c",
                source_file,
                "-o",
                target,
            ],
            check=True,
        )
        return target

    with ThreadPoolExecutor(max_workers=4) as pool:
        objects = list(pool.map(compile_one, ["trace", *names]))
    objects += [obj / "internal/main.cpp.o", obj / "gtest/gtest-all.cc.o"]
    if native:
        objects += [build / "lib/libhs.a", build / "lib/libcorpusomatic.a"]
    elif kind == "multibit":
        objects += [build / "rust-multibit/bridge.a"]
    else:
        adapter = build / ("rust-internal-wide" if kind == "wide" else "rust-internal")
        objects += [adapter / "bridge.o", adapter / "bridge.a"]
    binary = out / "replay"
    subprocess.run([compiler, *link_flags, *objects, *libs, "-o", binary], check=True)
    (out / "test.xml").unlink(missing_ok=True)
    selected = ":".join(filters[name] for name in names)
    with (out / "test.log").open("w") as log, (out / "early.log").open("w") as early:
        subprocess.run(
            [
                binary,
                "--gtest_filter=" + selected,
                "--gtest_output=xml:test.xml",
            ],
            stdout=log,
            stderr=early,
            check=True,
            cwd=out,
            env=env,
        )
    executed = {".".join(key) for key in report_names(out / "test.xml")}
    reference = {
        "debug": "unit-internal-extra.xml",
        "strict": "unit-internal-extra.xml",
        "wide": "unit-internal-wide-rust.xml",
    }.get(kind, "unit-internal.xml")
    expected = set()
    registered = {".".join(key) for key in report_names(build / reference)}
    for pattern in selected.split(":"):
        matched = {name for name in registered if fnmatchcase(name, pattern)}
        if not matched:
            raise RuntimeError(f"Empty fixture selection {pattern}")
        expected.update(matched)
    if executed != expected:
        raise RuntimeError(
            f"Different tests selected for {label}: {executed ^ expected}"
        )
    returns = Counter(
        re.findall(
            r"^\[EARLY\] (\S+) (\S+)$", (out / "early.log").read_text(), re.MULTILINE
        )
    )
    if not executed or any(test not in executed for _, test in returns):
        raise RuntimeError(f"Incomplete replay for {label}")
    print(
        label,
        len(executed),
        "cases",
        len({case for _, case in returns}),
        "with returns",
        flush=True,
    )
    return executed, returns


results = {}
for build, kind, names in [
    (release, "release", ["bitfield", "repeat", "simd_utils"]),
    (release, "multibit", ["multi_bit"]),
    (debug, "debug", ["fdr", "fdr_flood", "limex_nfa"]),
    (debug, "strict", ["fdr_flood"]),
]:
    original = replay(build, kind, names, native=True)
    port = replay(build, kind, names)
    if original != port:
        raise RuntimeError(
            f"{kind} fixture paths differ. Original only {list((original[1]-port[1]).items())[:10]}. "
            f"Rust only {list((port[1]-original[1]).items())[:10]}."
        )
    results[kind] = port
wide, returns = replay(release, "wide", ["truffleWide", "sheng"])
if returns or results["strict"][1]:
    raise RuntimeError("A supplemental replay skipped part of its fixture.")


def distinct_cases(hits):
    return len({case for _, case in hits})


def document():
    # The ordinary FDRFlood run counts once. Its strict replay exercises
    # omitted paths without inflating either registration total.
    hits = results["release"][1] + results["multibit"][1]
    early_debug = results["debug"][1]
    all_returns = hits + early_debug
    by_site = Counter()
    for (site, _), count in all_returns.items():
        by_site[site] += count
    if by_site.keys() - sites.keys():
        raise RuntimeError("Unknown return location in trace")
    strict = results["strict"][0]
    if any(case not in strict for _, case in early_debug):
        raise RuntimeError("Inspect uncovered early return in debug builds")
    by_file = registrations["by_file"]
    categories = ["release", "debug", "replay"]
    output = f"""# Internal fixture audit

[Internal test coverage](INTERNAL_TESTS.md) counts the tests registered by GoogleTest. This audit checks the source declarations, the inputs shared across builds and the paths that return before a fixture finishes. It does not measure line coverage or verify which machine instructions a CPU executed.

## Run the audit

1. Run `python3 vectorscan/tests/internal/ci.py --check` on macOS arm64 to build both implementations and check their reports.
2. Run `python3 vectorscan/tests/internal/audit.py --check` to compile instrumented copies and compare these results. Omit `--check` to regenerate the reports. For another host, pass `--host` to both commands. For x86-64 under Rosetta, also pass `--target x86_64-apple-darwin` to each command.
3. Inspect `test.xml`, `test.log` and `early.log` for each replay under `target/oracle-audit` or `target/oracle-rosetta/audit`. The ordinary suite uses unmodified upstream sources.

## Observed early returns

The native and Rust runs reached identical return sites for identical test IDs, with identical visit counts. In release, **{distinct_cases(hits):,} cases** returned early at least once across **{sum(hits.values()):,} calls**. In the additional debug suites, **{distinct_cases(early_debug):,} cases** returned early. These counts include exits inside helper functions. A test can perform some checks before returning or call several guarded helpers.

| Replay | Cases run | Cases with an early return | Implementations |
| --- | ---: | ---: | --- |
"""
    for key, label in [
        ("release", "Repeat, bitfield and byte shifts"),
        ("multibit", "MultiBit guarded operations"),
        ("debug", "Additional debug fixtures"),
        ("strict", "FDRFlood strict replay"),
    ]:
        cases, calls = results[key]
        output += f"| {label} | {len(cases):,} | {distinct_cases(calls):,} | Native and Rust |\n"
    output += f"""| Wide Truffle and Sheng32 | {len(wide):,} | {distinct_cases(returns):,} | Rust |

The strict replay exercises **all {len(strict)} FDRFlood cases** by enabling the existing `NO_TEDDY_FAIL_ALLOWED` branch in separate fixture copies. It spells the smart pointer check as `fdr.get() != nullptr` because the bundled GoogleTest cannot implicitly convert the pointer. The ordinary branch exits when a Teddy description and a compiled object are both present.

The release harness and this audit compile `simd_utils.cpp` with `-UNDEBUG` so the original `assert` calls in `lshiftbyte128` and `rshiftbyte128` check each byte at each shift distance. The LimEx 64-bit scratch slot uses the same 16-byte padding as the original queue, while serialized state excludes this padding. The compressed-state fixture now reaches its checks on both implementations.

The remaining exits reflect repeat model and spacing constraints, small bitfields and upstream stride restrictions. The three Simple3 helpers can return on the same test ID. The wide replay enables the feature guards on portable Rust implementations. No disabled test names or explicit GoogleTest skips appeared in the upstream internal sources.

| Upstream source line | Guard | Calls |
| --- | --- | ---: |
"""
    for site, guard in sites.items():
        file, line = site.split(":")
        guard = guard.replace("|", "\\|")
        output += f"| `{file}.cpp:{line}` | `{guard}` | {by_site[site]:,} |\n"
    output += f"""
## Original declarations

The scanner found **{registrations['declarations']:,} test declarations in {len(by_file)} files** under `unit/internal`. Each declaration appears once, under the first report that exercised it. Typed and parameterized declarations can produce many test cases. The debug build registers {registrations['debug']:,} cases, with {registrations['shared']:,} inputs already represented in release. The comparison preserves duplicate parameters and matches their values even when an index changes.

| Source | Release | Additional debug | Additional feature replay |
| --- | ---: | ---: | ---: |
"""
    for filename, counts in sorted(by_file.items()):
        values = " | ".join(str(counts[k]) for k in categories)
        output += f"| `{filename}` | {values} |\n"
    total = " | ".join(str(sum(v[k] for v in by_file.values())) for k in categories)
    return output + f"| **Total** | {total} |\n"


output = document()
path = (release if args.host else root / "vectorscan") / "INTERNAL_AUDIT.md"
if args.check:
    previous = path.read_text()
    if output != previous:
        print(
            "".join(
                difflib.unified_diff(previous.splitlines(True), output.splitlines(True))
            )
        )
        raise SystemExit("Fixture audit differs from the recorded run.")
else:
    path.write_text(output)
