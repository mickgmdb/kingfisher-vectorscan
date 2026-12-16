"""Compare requested allocation sizes on one runner. Exact tuple tests run separately."""
import argparse
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
FIELDS = "handle resident serial restored scratch initial used stream active mapping mapped_active process extra mapped_extra".split()
HEADER = ["case", "mode", "n", *FIELDS, "events", "sum"]
BANKS = ("numeric", "grouped", "alias", "prefix", "suffix", "dense", "multi")
CASES = [("tiny", 1), ("tagged", 3)] + [
    (name, n) for name in BANKS for n in (48, 64, 128, 192, 512)
]
KEYS = [(name, mode, n) for name, n in CASES for mode in ("b", "s")]
CORPUS = [("corpus", mode, 606) for mode in ("b", "s")]


def measure(feature, corpus=None):
    # Cargo unifies features within a build. Link only one engine per process.
    command = [
        "cargo", "run", "--locked", "--quiet", "--release", "-p", "kingfisher-vectorscan-sys",
        "--no-default-features", "--features", feature, "--example", "memory",
    ]
    if corpus is not None:
        command.extend(["--", str(corpus.resolve())])
    return subprocess.run(command, cwd=ROOT, check=True, text=True, stdout=subprocess.PIPE).stdout


def parse(engine, output, keys=KEYS):
    lines = output.splitlines()
    if not lines or lines[0].split() != HEADER:
        raise ValueError(f"{engine} memory example returned an unexpected header")
    rows = {}
    for number, line in enumerate(lines[1:], 2):
        values = line.split()
        if len(values) != len(HEADER) or not all(v.isdecimal() for v in values[2:]):
            raise ValueError(f"{engine} returned a malformed row on line {number}")
        key = values[0], values[1], int(values[2])
        if key in rows or key not in keys:
            raise ValueError(f"{engine} returned a duplicate or unexpected case {key}")
        rows[key] = dict(zip(HEADER[3:], map(int, values[3:])))
    missing = set(keys) - rows.keys()
    if missing:
        raise ValueError(f"{engine} did not report {sorted(missing)}")
    return rows


def compare(native_output, rust_output, keys=KEYS, enforce=False):
    native = parse("native", native_output, keys)
    rust = parse("rust", rust_output, keys)
    print("Deltas are requested bytes in Rust minus native on this runner.")
    print("The process column reports one-time growth separately from per-worker costs.")
    print("case mode n", *FIELDS, "events")
    excess = []
    for key in keys:
        a, b = native[key], rust[key]
        for metric in ("events", "sum"):
            if a[metric] != b[metric]:
                raise ValueError(f"{key} {metric} differs (native {a[metric]}, Rust {b[metric]})")
        print(*key, *(f"{b[name] - a[name]:+d}" for name in FIELDS), b["events"])
        # The mapped worker includes the shared decoded program. Compare
        # the entire mapping plus one bound worker, including an open
        # stream in stream mode. The owned case has a different lifetime.
        for storage, worker in (("resident", "active"), ("mapping", "mapped_active")):
            delta = b[storage] + b[worker] - a[storage] - a[worker]
            if delta > 0:
                excess.append(f"{key} {storage} + {worker} exceeded native by {delta} bytes")
        # An additional live worker reuses the same database. Measure
        # its incremental cost independently of any first-worker saving.
        for metric in ("extra", "mapped_extra"):
            delta = b[metric] - a[metric]
            if delta > 0:
                excess.append(f"{key} {metric} exceeded native by {delta} bytes")
    if enforce and excess:
        raise ValueError("\n".join(excess))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", type=Path, help="also check the 606-rule Kingfisher corpus")
    parser.add_argument("--enforce", action="store_true",
                        help="check owned and mapped totals and the cost of a second live worker")
    args = parser.parse_args()
    compare(
        measure("native", args.corpus),
        measure("rust", args.corpus),
        KEYS + CORPUS if args.corpus else KEYS,
        enforce=args.enforce,
    )
