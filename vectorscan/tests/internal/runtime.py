#!/usr/bin/env python3
"""Measure engine code reached by Rust differential tests and C API integration tests.

Requires rustup's llvm-tools and a native reference configured for the sys crate.
Run from a checkout with the vendored corpora. Results go in target/engine-coverage.
"""

from collections import defaultdict
import json
import os
from pathlib import Path
import subprocess
import tempfile
from harness import root

engine = root / "vectorscan/src/rust"
out = root / "target/engine-coverage"
out.mkdir(exist_ok=True, parents=True)
capi = ["allocation", "native_database"]
suites = ["differential", "extended", "hscollider", "stream_groups", "native_archives", *capi]


def command(*args, **kwargs):
    return subprocess.check_output(args, cwd=root, **kwargs).decode()


def tools():
    host = next(
        line.split()[1]
        for line in command("rustc", "-vV").splitlines()
        if line.startswith("host:")
    )
    base = (
        Path(command("rustc", "--print", "sysroot").strip())
        / "lib/rustlib"
        / host
        / "bin"
    )
    if not all((base / name).is_file() for name in ("llvm-cov", "llvm-profdata")):
        raise SystemExit(f"Rust llvm-tools required under {base}")
    return base


def compile_tests():
    # Isolate build scripts' profiles from the scanner processes. Cargo reports
    # the exact hashes and locations of all executables for this invocation.
    with tempfile.TemporaryDirectory(dir=out) as temp:
        env = os.environ.copy()
        env.pop("CARGO_ENCODED_RUSTFLAGS", None)
        env.update(
            RUSTFLAGS="-C instrument-coverage",
            CARGO_PROFILE_RELEASE_DEBUG="1",
            LLVM_PROFILE_FILE=str(Path(temp) / "%m-%p.profraw"),
        )
        messages = command(
            "cargo",
            "test",
            "--release",
            "--target-dir",
            out,
            "-p",
            "kingfisher-vectorscan",
            "-p",
            "vectorscan-capi",
            "--features",
            "kingfisher-vectorscan/native,kingfisher-vectorscan/rust",
            *[arg for name in suites for arg in ("--test", name)],
            "--no-run",
            "--message-format=json-render-diagnostics",
            env=env,
        )
    binaries = {}
    for msg in map(json.loads, messages.splitlines()):
        if msg.get("executable") and msg["profile"]["test"]:
            binaries[msg["target"]["name"]] = msg["executable"]
    if set(binaries) != set(suites):
        raise RuntimeError(f"Missing or unexpected test binaries: {sorted(binaries)}")
    return binaries


def measure(name, binary, llvm):
    # Each test executable specializes generic functions differently. Keep
    # separate profiles and combine source locations only after export.
    raw = out / (name + ".profraw")
    merged = out / (name + ".profdata")
    raw.unlink(missing_ok=True)
    log = out / (name + ".log")
    with log.open("w") as output:
        status = subprocess.run(
            [binary, "--color", "never", "--format", "pretty"],
            cwd=root / ("vectorscan-capi" if name in capi else "kingfisher-vectorscan"),
            env={**os.environ, "LLVM_PROFILE_FILE": str(raw)},
            stdout=output,
            stderr=subprocess.STDOUT,
        )
    lines = log.read_text(errors="replace").splitlines()
    passed = sum(
        line.startswith("test ") and line.endswith(" ... ok") for line in lines
    )
    summary = f"test result: ok. {passed} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;"
    if (
        status.returncode
        or not passed
        or not any(line.startswith(summary) for line in lines)
    ):
        raise RuntimeError(f"Incomplete run for {name}, see {log}")
    print(f"{name} passed {passed} tests", flush=True)
    command(llvm / "llvm-profdata", "merge", "-sparse", raw, "-o", merged)
    data = json.loads(
        command(llvm / "llvm-cov", "export", f"-instr-profile={merged}", binary)
    )
    recorded = defaultdict(set)
    hit = defaultdict(set)
    for unit in data["data"]:
        for fn in unit["functions"]:
            files = [Path(f).resolve() for f in fn["filenames"]]
            for start, col, end, last, count, index, _, kind in fn["regions"]:
                if kind != 0 or not files[index].is_relative_to(engine):
                    continue
                path = files[index].relative_to(engine)
                region = (start, col, end, last)
                recorded[path].add(region)
                if count:
                    hit[path].add(region)
    if not hit:
        raise RuntimeError(f"No engine code reached by {name}")
    return recorded, hit


def main():
    report = out / "RUNTIME.md"
    report.unlink(missing_ok=True)
    llvm = tools()
    binaries = compile_tests()
    measurements = [measure(name, binaries[name], llvm) for name in suites]
    result = """# Rust source regions exercised through the public scanner

This local measurement uses the native differential suites and the Rust C API allocator and database integration tests. Each column counts distinct executed source regions reported by LLVM under `vectorscan/src/rust`. The final counts combine equal source ranges across specializations and test binaries. Files without mapped regions include test-only and conditionally compiled modules.

A zero means this workload did not reach an instrumented region in that file. This report cannot establish that a feature is missing or fully implemented. Release optimizations and the target affect the regions available. Unit tests, standalone C++ fixtures, and the native reference do not contribute Rust hits.

"""
    result += "| Source | " + " | ".join(suites) + " | Reached | Mapped |\n"
    result += "| --- |" + " ---: |" * (len(suites) + 2) + "\n"
    mapped = reached = 0
    for source in sorted(engine.rglob("*.rs")):
        path = source.relative_to(engine)
        total = set.union(*(recorded[path] for recorded, _ in measurements))
        hits = [hit[path] for _, hit in measurements]
        covered = set.union(*hits)
        mapped += bool(total)
        reached += bool(covered)
        cells = " | ".join(str(len(v)) for v in [*hits, covered, total])
        result += f"| `{path}` | {cells} |\n"
    report.write_text(result)
    print(f"{reached}/{mapped} mapped files reached. See {report}")


if __name__ == "__main__":
    main()
