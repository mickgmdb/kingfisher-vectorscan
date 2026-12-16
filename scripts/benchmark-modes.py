#!/usr/bin/env python3
"""Alternate two prebuilt C ABI modes examples and print paired medians."""

import argparse
import math
from pathlib import Path
from statistics import median
import subprocess

from benchmark_process import measure as run_timed


def command(binary, args, duration):
    cmd = [str(binary.resolve()), str(duration), str(args.max_fragment)]
    if args.literal:
        cmd.append("literal")
    elif args.bank:
        cmd.append(args.bank)
    return cmd


def measure(backend, binary, args):
    output, fraction = run_timed(command(binary, args, args.ms))
    lines = output.splitlines()
    if not lines or (" Rust " in lines[0]) != (backend == "rust"):
        raise SystemExit(f"Expected {backend} binary at {binary}")
    rates = {}
    som = None
    for line in output.splitlines():
        if " som=" in line:
            som = line.split()[1].split("=")[1]
        if " warm_MiB_s=" in line:
            mode, case, count, _, warm = line.split()
            rate = float(warm.split("=")[1])
            if not math.isfinite(rate) or rate <= 0:
                raise SystemExit(f"Invalid rate from {binary}")
            rates[mode, som, case, count] = rate
    if len(rates) != 18:
        raise SystemExit(f"Unexpected modes output from {binary}")
    return fraction, rates


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", type=Path, default=Path("target/compare/native"))
    parser.add_argument("--rust", type=Path, default=Path("target/compare/rust"))
    parser.add_argument("--ms", type=int, default=220)
    parser.add_argument("--max-fragment", type=int, default=512)
    bank = parser.add_mutually_exclusive_group()
    bank.add_argument("--literal", action="store_true")
    bank.add_argument("--bank", choices=["shared", "leftfix"])
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--enforce", action="store_true", help="fail if any warm median regresses")
    parser.add_argument(
        "--min-cpu",
        type=float,
        default=0.9,
        help="minimum ratio of child CPU time to elapsed time for both runs",
    )
    args = parser.parse_args()
    if min(args.ms, args.max_fragment, args.trials) < 1 or not 0 <= args.min_cpu <= 1:
        parser.error("use positive counts and a CPU fraction between 0 and 1")
    selection = f"bank={args.bank}" if args.bank else f"literal={args.literal}"
    print(
        f"{selection} max_fragment={args.max_fragment} "
        f"ms={args.ms} min_cpu={args.min_cpu}"
    )
    paths = {"native": args.native, "rust": args.rust}
    # Each dump includes the complete sorted block events, with duplicates.
    # The modes example checks all vectored and streaming splits against it.
    events = [subprocess.check_output(command(binary, args, 0)) for binary in paths.values()]
    if not events[0] or events[0] != events[1]:
        raise SystemExit("Native and Rust callback tuples differ")
    pairs = []
    for trial in range(3 * args.trials):
        order = ["native", "rust"] if trial % 2 == 0 else ["rust", "native"]
        pair = {}
        fractions = {}
        for backend in order:
            fractions[backend], pair[backend] = measure(backend, paths[backend], args)
        if pair["native"].keys() != pair["rust"].keys() or (
            pairs and pairs[0]["native"].keys() != pair["native"].keys()
        ):
            raise SystemExit("Mode or callback counts differ")
        accepted = min(fractions.values()) >= args.min_cpu
        print(
            f"trial={trial + 1} first={order[0]} "
            f"native_cpu={fractions['native']:.3f} rust_cpu={fractions['rust']:.3f} "
            f"accepted={accepted}",
            flush=True,
        )
        if accepted:
            pairs.append(pair)
            if len(pairs) == args.trials:
                break
    if len(pairs) < args.trials:
        raise SystemExit("Insufficient CPU time for a full comparison")
    print("mode som input events native_MiB_s rust_MiB_s")
    regressions = 0
    for key in pairs[0]["native"]:
        rates = [
            median(pair[backend][key] for pair in pairs) for backend in ("native", "rust")
        ]
        print(*key, *(f"{rate:.2f}" for rate in rates))
        regressions += rates[1] < rates[0]
    print(f"regressions={regressions}")
    return int(args.enforce and regressions > 0)


if __name__ == "__main__":
    raise SystemExit(main())
