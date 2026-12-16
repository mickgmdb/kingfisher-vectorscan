#!/usr/bin/env python3
"""Measure Kingfisher's offline detection API on its bundled examples.

The paired runs include a cache write, reload, first scan and warm scans.
Peak memory includes both the original and reloaded databases. No validation
features, external services or user inputs are used. Set HYPERSCAN_ROOT to
an installation of the reference engine before running this comparison.
"""

import argparse
import json
import os
from pathlib import Path
import shutil
from statistics import median
import subprocess
import tempfile

from benchmark_peak import measure
from kingfisher import TARGET, cargo, prepare, read_events


def parse(output):
    lines = output.splitlines()
    if len(lines) != 3:
        raise ValueError("Incomplete Kingfisher timings")
    tag, build, reload_ns = lines[0].split()
    if tag != "initial" or min(int(build), int(reload_ns)) <= 0:
        raise ValueError("Invalid database timings")
    stats = {"compile_store_ms": int(build) / 1e6, "reload_ms": int(reload_ns) / 1e6}
    for line, key in zip(lines[1:], ("examples", "plain")):
        tag, label, *fields = line.split()
        count, length, hits, first, runs, elapsed = map(int, fields)
        expected = (621, 357) if key == "examples" else (1, 0)
        if (tag, label) != ("timing", key) or (count, hits) != expected:
            raise ValueError(f"Unexpected {key} scan counts")
        if min(length, first, runs, elapsed) <= 0:
            raise ValueError(f"Invalid {key} timings")
        stats[key + "_bytes"] = length
        stats[key + "_first_ms"] = first / 1e6
        stats[key + "_warm_ms"] = elapsed / runs / 1e6
        stats[key + "_MiB_s"] = length * runs * 1e9 / (elapsed * 1048576)
    return stats


def build(work, target):
    # Kingfisher checks every parent of its cache directory. An otherwise
    # valid checkout can be under a group-writable build directory.
    with tempfile.TemporaryDirectory(prefix="kingfisher-check-") as cache_root:
        return build_and_verify(work, target, Path(cache_root))


def build_and_verify(work, target, cache_root):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_NET_OFFLINE="true")
    suffix = ".exe" if os.name == "nt" else ""
    binaries = {}
    expected = None
    keys = set()
    for backend in ("rust", "native"):
        features = ["--features", "native"] if backend == "native" else []
        result = cargo(
            work, env, "build", "--release", "--message-format=json-render-diagnostics",
            "-p", "kingfisher-parity", *features,
        )
        artifacts = (json.loads(line) for line in result.stdout.splitlines())
        (source,) = (
            item["executable"]
            for item in artifacts
            if item["reason"] == "compiler-artifact"
            and item["target"]["name"] == "kingfisher-parity"
            and item["executable"]
        )
        binary = work / (backend + suffix)
        shutil.copy2(source, binary)
        binaries[backend] = binary
        cache = cache_root / (backend + "-rules")
        cache.mkdir(mode=0o700)
        env["KF_RULE_CACHE_DIR"] = str(cache)
        # Verify exactly the file used for the trials before the other
        # backend can overwrite Cargo's output. Keep input text private.
        run = subprocess.run(
            [str(binary)], cwd=work, env=env, text=True, check=True,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        events = read_events(run.stdout)
        if expected is not None and expected != events:
            raise ValueError("Kingfisher callback or finding sequences differ")
        expected = events
        totals = [sum(map(len, events[k])) for k in ("callback", "finding")]
        if totals != [588, 357]:
            raise ValueError("Unexpected Kingfisher catalog totals")
        (file,) = cache.glob("*.vscdb")
        keys.add(file.name)
    if len(keys) != 2:
        raise ValueError("Kingfisher backend cache keys collide")
    print("Both backends matched 588 callbacks and 357 findings in order.", flush=True)
    return binaries


def trial(work, binary):
    with tempfile.TemporaryDirectory(prefix="kingfisher-trial-") as cache:
        output, peak, cpu = measure([str(binary), cache], include_cpu=True)
        result = parse(output)
        (file,) = Path(cache).glob("*.vscdb")
        result.update(cache_bytes=file.stat().st_size, peak_bytes=peak)
        return result, cpu


def compare(work, binaries, trials):
    samples = []
    for i in range(trials):
        order = ("native", "rust") if i % 2 else ("rust", "native")
        for attempt in range(1, 5):
            pair = {name: trial(work, binaries[name]) for name in order}
            rust, native = pair["rust"][0], pair["native"][0]
            if any(rust[k] != native[k] for k in ("examples_bytes", "plain_bytes")):
                raise ValueError("Inputs differ between workers")
            cpu = min(p[1] for p in pair.values())
            print(f"trial={i + 1} attempt={attempt} first={order[0]} min_cpu={cpu:.4f} "
                  f"accepted={cpu >= 0.93}", flush=True)
            if cpu >= 0.93:
                for name, data in (("rust", rust), ("native", native)):
                    values = " ".join(f"{k}={v:.4f}" for k, v in data.items())
                    print(f"sample={i + 1} backend={name} {values}", flush=True)
                samples.append((rust, native))
                break
        else:
            raise ValueError("Insufficient CPU for paired Kingfisher trials")
    for key in samples[0][0]:
        rust, native = (median(row[i][key] for row in samples) for i in (0, 1))
        ratios = [a[key] / b[key] for a, b in samples]
        print(
            f"{key} rust={rust:.4f} native={native:.4f} "
            f"paired_median={median(ratios):.4f} "
            f"min={min(ratios):.4f} max={max(ratios):.4f}"
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkout", type=Path, required=True, help="local Kingfisher project")
    parser.add_argument("--trials", type=int, default=6)
    args = parser.parse_args()
    if args.trials < 1:
        parser.error("--trials must be positive")
    if not os.environ.get("HYPERSCAN_ROOT"):
        parser.error("set HYPERSCAN_ROOT to the native Vectorscan installation")
    TARGET.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="kingfisher-benchmark-", dir=TARGET) as name:
        work = Path(name)
        prepare(work, args.checkout)
        binaries = build(work, TARGET / "kingfisher-build")
        compare(work, binaries, args.trials)


if __name__ == "__main__":
    main()
