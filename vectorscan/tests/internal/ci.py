#!/usr/bin/env python3
"""Run every internal fixture and regenerate or verify INTERNAL_TESTS.md."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import subprocess
import sys
from harness import add_target, directory

here = Path(__file__).resolve().parent
repo = here.parents[2]
parser = argparse.ArgumentParser(description=__doc__)
add_target(parser)
mode = parser.add_mutually_exclusive_group()
mode.add_argument(
    "--check",
    action="store_true",
    help="Check the committed macOS arm64 inventory without changing it",
)
mode.add_argument(
    "--host",
    action="store_true",
    help="Validate the target and keep its inventory in the release build directory",
)
args = parser.parse_args()
if args.target and not args.host:
    parser.error("Cross-target inventories use --host")
release = directory(args.target)
debug = directory(args.target, debug=True)
target_flags = ["--target", args.target] if args.target else []

# Do not inherit a local GoogleTest filter, shard, shuffle order or XML path.
env = {k: v for k, v in os.environ.items() if not k.startswith("GTEST_")}


def run(report, *command, extra=()):
    """Require fresh reports even when reusing a cached CMake build."""
    reports = (report, *extra)
    for path in reports:
        path.parent.mkdir(exist_ok=True, parents=True)
        path.unlink(missing_ok=True)
    log = report.with_suffix(".log")
    print(f"Running {report.stem} (see {log.relative_to(repo)})", flush=True)
    with log.open("w") as output:
        result = subprocess.run(
            command,
            cwd=repo,
            env=env,
            stdout=output,
            stderr=subprocess.STDOUT,
        )
    if result.returncode or any(not path.is_file() for path in reports):
        lines = log.read_text(errors="replace").splitlines()
        print("\n".join(lines[-100:]), file=sys.stderr)
        raise SystemExit(f"Failed to produce {report}, see {log}")
    print("\n".join(log.read_text(errors="replace").splitlines()[-2:]), flush=True)


def run_fixture(name, *flags, harness="internal", directory=release, extra=()):
    report = directory / f"unit-{name}-rust.xml"
    run(
        report,
        sys.executable,
        here.parent / harness / "run.py",
        *target_flags,
        *flags,
        f"--gtest_output=xml:{report}",
        extra=extra,
    )


# Validate the compiled property tables against the vendored Unicode data.
subprocess.run(
    [sys.executable, repo / "scripts/generate-ucp.py", "--check"],
    cwd=repo,
    env=env,
    check=True,
)
# The first run configures CMake if needed and builds the native baseline.
run_fixture("internal")
baseline = release / "unit-internal.xml"
# The native binary is now complete. It can run alongside the remaining
# Rust fixtures, which share the CMake object tree and build in sequence.
with ThreadPoolExecutor(max_workers=1) as worker:
    native = worker.submit(
        run, baseline, release / "bin/unit-internal", f"--gtest_output=xml:{baseline}"
    )
    for suite in ("multibit", "graph", "containers"):
        run_fixture(suite, harness=suite)
    run_fixture(
        "internal-debug",
        "--debug",
        directory=debug,
        extra=(debug / "unit-internal-extra.xml",),
    )
    run_fixture("internal-wide", "--wide")
    native.result()
coverage = [sys.executable, here / "coverage.py", "--strict", *target_flags]
if args.check:
    coverage.append("--check")
elif args.host:
    coverage += ["--output", release / "INTERNAL_TESTS.md"]
subprocess.run(coverage, cwd=repo, env=env, check=True)
