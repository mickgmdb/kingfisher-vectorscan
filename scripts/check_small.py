"""Validate complete TSV runs from the small example and compare paired measurements."""
import argparse
import itertools
import math
from pathlib import Path
import statistics
import subprocess

from benchmark_process import measure

SIZES = "native_db rust_db native_scratch rust_scratch".split()
ORDINARY = ["id", *SIZES] + (
    "native_us rust_us rust_peak_B text_native_MiBs text_rust_MiBs "
    "case_native_MiBs case_rust_MiBs text_hits case_hits flags patterns"
).split()
QUEUED = ["bank", "roles", "input", "hits", *SIZES, "native_MiBs", "rust_MiBs"]
QUEUE_CASES = set(itertools.product(
    ("upper", "mixed", "alphanumeric", "disjoint", "distinct"),
    ("2", "4", "8", "16", "64"),
    ("short", "overlap", "spaces", "column", "row"),
))
CASES = {
    "small": {(str(i),) for i in range(35)},
    "gough": {(str(i),) for i in range(12)},
    "queued": QUEUE_CASES,
}
RUN_ARGS = {"small": ["125"], "gough": ["100", "--gough"], "queued": ["60", "--queued"]}


def compare(suite, output):
    queued = suite == "queued"
    header = QUEUED if queued else ORDINARY
    lines = output.splitlines()
    if not lines or lines[0].split("\t") != header:
        raise ValueError(f"Unexpected header for {suite}")
    pending = CASES[suite].copy()
    rates, failures = [], []
    for number, line in enumerate(lines[1:], 2):
        fields = line.split("\t")
        if len(fields) != len(header) or not all(fields):
            raise ValueError(f"Malformed {suite} row on line {number}")
        key = tuple(fields[:3] if queued else fields[:1])
        if key not in pending:
            raise ValueError(f"Unexpected or duplicate {suite} case {key}")
        pending.remove(key)
        name = "/".join((suite, *key))
        row = dict(zip(header, fields))
        for field in SIZES + (["hits"] if queued else ["text_hits", "case_hits", "rust_peak_B"]):
            if not row[field].isdecimal() or (field in SIZES and not int(row[field])):
                raise ValueError(f"Invalid {name} {field}")
        pairs = [("", "db"), ("", "scratch")]
        if not queued:
            pairs.append(("", "us"))
        for prefix in ([""] if queued else ["text_", "case_"]):
            pairs.append((prefix, "MiBs"))
        for prefix, unit in pairs:
            metric = prefix + unit
            parse = int if unit in ("db", "scratch") else float
            native = parse(row[f"{prefix}native_{unit}"])
            rust = parse(row[f"{prefix}rust_{unit}"])
            if parse is float and not all(math.isfinite(x) and x > 0 for x in (native, rust)):
                raise ValueError(f"Invalid {name} {metric} measurement")
            if unit == "MiBs":
                rates.append(rust / native)
                slower = rust < native
            else:
                slower = rust > native
            if slower:
                failures.append(f"{name}/{metric} native={native} rust={rust}")
    if pending:
        raise ValueError(f"Missing {len(pending)} {suite} cases including {min(pending)}")
    return rates, failures


def run_suite(binary, name, folder):
    for attempt in range(1, 4):
        output, cpu = measure([str(binary.resolve()), *RUN_ARGS[name]])
        # Check every result for correctness. Only CPU contention is
        # retryable. In particular, never retry a slower measurement.
        result = compare(name, output)
        accepted = math.isfinite(cpu) and cpu >= 0.93
        print(f"{name} attempt={attempt} cpu={cpu:.3f} accepted={accepted}", flush=True)
        if accepted:
            if folder:
                with (folder / f"{name}.tsv").open("x", encoding="utf-8", newline="") as file:
                    file.write(output)
            return result
    raise ValueError(f"Insufficient CPU time for {name} in three attempts")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in CASES:
        parser.add_argument("--" + name, type=Path, metavar="TSV")
    parser.add_argument("--run", type=Path, metavar="BINARY",
                        help="Run the small example with a 93%% CPU time threshold")
    parser.add_argument("--suite", action="append", choices=CASES,
                        help="Select a suite for --run (repeatable, default all)")
    parser.add_argument("--save", type=Path, metavar="DIR",
                        help="Create a new directory for accepted TSV files from --run")
    parser.add_argument("--enforce", action="store_true", help="Exit nonzero on any regression")
    args = parser.parse_args()
    files = [(name, getattr(args, name)) for name in CASES if getattr(args, name)]
    if args.run:
        if files:
            parser.error("Choose either --run or saved TSV inputs")
        if not args.run.is_file():
            parser.error(f"Missing executable {args.run}")
        if args.save:
            try:
                args.save.mkdir(parents=True)
            except OSError as error:
                parser.error(str(error))
        files = [(name, None) for name in CASES if not args.suite or name in args.suite]
    elif args.suite or args.save:
        parser.error("--suite and --save require --run")
    elif not files:
        parser.error("Supply --run or at least one complete TSV file")
    failed = False
    for name, path in files:
        try:
            if path is None:
                rates, failures = run_suite(args.run, name, args.save)
            else:
                rates, failures = compare(name, path.read_text(encoding="utf-8"))
        except (OSError, ValueError, subprocess.CalledProcessError) as error:
            parser.error(str(error))
        for failure in failures:
            print(failure)
        print(f"{name} rates_at_parity={sum(x >= 1 for x in rates)}/{len(rates)} "
              f"median_ratio={statistics.median(rates):.3f} minimum_ratio={min(rates):.3f} "
              f"regressions={len(failures)}")
        failed |= bool(failures)
    return int(args.enforce and failed)


if __name__ == "__main__":
    raise SystemExit(main())
