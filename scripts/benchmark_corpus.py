#!/usr/bin/env python3
"""Compare prebuilt Rust and native corpus and stream_sets examples on one runner."""

import argparse
import math
import os
from pathlib import Path
from statistics import median
import subprocess

from benchmark_process import measure


# CLI mode, expected number of measured inputs. The stream cases vary chunk size.
SCENARIOS = {
    "block": ("330", 3),
    "block-matches": ("varied", 5),
    "stream": ("125", 10),
    "stream-matches": ("varied", 9),
    "stream-first": ("0", 10),
    "stream-passes": ("passes", 9),
}
BACKENDS = ("native", "rust")
FIRST_WARM = ("first_MiB_s", "warm_MiB_s")
PASSES = tuple(f"pass{i}_MiB_s" for i in range(1, 6)) + ("steady_MiB_s",)


def parse(scenario, backend, output):
    lines = output.splitlines()
    if not lines or lines[0].startswith("vectorscan-rust ") != (backend == "rust"):
        raise ValueError(f"Expected {backend} binary for {scenario}")
    layout, metrics = {}, {}
    count = 0
    for line in lines:
        if "=" not in line:
            continue
        fields = dict(word.split("=", 1) for word in line.split() if "=" in word)
        name = line.split()[0]
        if "patterns" in fields:
            layout["patterns"] = int(fields["patterns"])
        if "compile_ms" in fields:
            metrics["compile_ms"] = float(fields["compile_ms"])
            metrics["database_bytes"] = int(fields["database_bytes"])
        elif "stream_bytes" in fields:
            layout["open"] = int(fields["open"])
            metrics["retained_bytes"] = int(fields["retained_bytes"])
        elif name == "corpus":
            layout["examples"] = int(fields["examples"])
        else:
            case = "/".join([name] + [fields[k] for k in ("block", "chunk") if k in fields])
            if case in layout:
                raise ValueError(f"Duplicate case {case}")
            # Timed loops run a different number of iterations. Block misses
            # report aggregate hits and must have zero across all iterations.
            events = int(fields["hits" if scenario == "block" else "events"])
            if events < 0 or (scenario == "block" and events):
                raise ValueError(f"Unexpected event count for {case}")
            layout[case] = (events, fields.get("bytes"), fields.get("blocks"), fields.get("streams"))
            count += 1
            if scenario == "stream-passes":
                keys = PASSES + ("worker_first", "worker_second", "worker_steady")
            else:
                one_rate = scenario == "stream-matches" or name in ("changes", "fresh")
                storage = "scratch_bytes" if scenario.startswith("block") else "worker_bytes"
                keys = (("MiB_s",) if one_rate else FIRST_WARM) + (storage,)
            for key in keys:
                metrics[f"{case}/{key}"] = float(fields[key])
    if (count != SCENARIOS[scenario][1] or layout.get("patterns", 0) <= 0
            or "compile_ms" not in metrics or any(not math.isfinite(x) or x <= 0 for x in metrics.values())):
        raise ValueError(f"Incomplete or invalid {scenario} output from {backend}")
    return layout, metrics


def compare(scenario, binaries, args):
    mode = SCENARIOS[scenario][0]
    params = [args.corpus, mode] if scenario.startswith("block") else [mode, args.corpus, "corpus"]
    reference = None
    samples = []
    for trial in range(3 * args.trials):
        pair, fractions = {}, {}
        order = BACKENDS[::1 if trial % 2 == 0 else -1]
        for backend in order:
            output, fractions[backend] = measure([binaries[backend], *params])
            layout, pair[backend] = parse(scenario, backend, output)
            if reference is None:
                reference = (layout, pair[backend].keys())
            if reference != (layout, pair[backend].keys()):
                raise ValueError(f"Cases or event counts changed for {scenario} {backend}")
        accepted = min(fractions.values()) >= args.min_cpu
        print(f"{scenario} trial={trial + 1} first={order[0]} "
              f"native_cpu={fractions['native']:.3f} rust_cpu={fractions['rust']:.3f} "
              f"accepted={accepted}", flush=True)
        if accepted:
            samples.append(pair)
            if len(samples) == args.trials:
                break
    if len(samples) != args.trials:
        raise ValueError(f"Insufficient CPU time for {scenario}")
    regressions = 0
    for key in samples[0]["native"]:
        native, rust = (median(p[b][key] for p in samples) for b in BACKENDS)
        worse = rust < native if key.endswith("MiB_s") else rust > native
        regressions += worse
        print(f"{scenario} {key} native={native:.3f} rust={rust:.3f} regression={worse}")
    return regressions


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=Path("target/compare"))
    parser.add_argument("--corpus", type=Path, default=Path("target/corpus"))
    parser.add_argument("--scenario", choices=SCENARIOS, action="append")
    parser.add_argument("--trials", type=int, default=5)
    parser.add_argument("--min-cpu", type=float, default=0.93,
                        help="minimum child CPU fraction for both runs (default 0.93, 0 disables)")
    parser.add_argument("--enforce", action="store_true", help="fail if any median regresses")
    args = parser.parse_args()
    if args.trials < 1 or not 0 <= args.min_cpu <= 1:
        parser.error("use positive trials and a CPU fraction between 0 and 1")
    suffix = ".exe" if os.name == "nt" else ""
    scenarios = args.scenario or SCENARIOS
    regressions = 0
    for kind in ("block", "stream"):
        selected = [s for s in scenarios if s.startswith(kind)]
        if not selected:
            continue
        binaries = {b: (args.bin_dir / f"{kind}-{b}{suffix}").resolve() for b in BACKENDS}
        params = [args.corpus, "compare"] if kind == "block" else ["compare", args.corpus, "corpus"]
        subprocess.run([binaries["native"], *params], check=True)
        for scenario in selected:
            regressions += compare(scenario, binaries, args)
    print(f"regressions={regressions}")
    return int(args.enforce and regressions > 0)


if __name__ == "__main__":
    raise SystemExit(main())
