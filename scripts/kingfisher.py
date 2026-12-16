#!/usr/bin/env python3
"""Run Kingfisher's published library tests and catalog offline.

Requires Rust 1.99+ and cached kingfisher-core 3.0.0, kingfisher-rules
4.0.1, kingfisher-scanner 5.0.1 and their dependencies. Run
'python3 scripts/kingfisher.py' for the pure Rust backend.
Set HYPERSCAN_ROOT to an installed Vectorscan prefix and add --compare-native
to compare callback and finding metadata with the native backend. Also
checks early termination and fresh versus cached scanner behavior.
Use --checkout PATH for the three SDK crates at a local Kingfisher HEAD.
No validation features, external services, or user inputs are used.
"""

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "target"
CRATES = ("kingfisher-core-3.0.0", "kingfisher-rules-4.0.1", "kingfisher-scanner-5.0.1")
PATCH = """\
[patch.crates-io]
kingfisher-vectorscan = { path = "../../kingfisher-vectorscan" }
kingfisher-vectorscan-sys = { path = "../../kingfisher-vectorscan-sys" }
"""
PACKAGE = """\
[package]
name = "kingfisher-parity"
version = "0.0.0"
edition = "2024"
publish = false

[[bin]]
name = "kingfisher-parity"
path = "kingfisher.rs"

"""
OPTIONS = """\
[features]
native = ["kingfisher-vectorscan/native"]

[profile.test]
debug = 0
opt-level = 1
"""
MANIFEST = """\
[workspace]
members = ["kingfisher-core-3.0.0", "kingfisher-rules-4.0.1", "kingfisher-scanner-5.0.1"]
resolver = "2"

""" + PATCH + """\
kingfisher-core = { path = "kingfisher-core-3.0.0" }
kingfisher-rules = { path = "kingfisher-rules-4.0.1" }
kingfisher-scanner = { path = "kingfisher-scanner-5.0.1" }

""" + PACKAGE + """\
[dependencies]
anyhow = "1.0"
kingfisher-rules = "=4.0.1"
kingfisher-scanner = "=5.0.1"
kingfisher-vectorscan = "=0.1.4"

""" + OPTIONS


def prepare_checkout(work, checkout):
    """Use a private copy of the SDK and its lockfile, without modifying HEAD."""
    git = ["git", "-C", str(checkout)]
    rev = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
    print(f"Kingfisher checkout {rev}", flush=True)
    members = ["crates/kingfisher-" + name for name in ("core", "rules", "scanner")]
    archive = work / "sdk.zip"
    subprocess.run(
        [*git, "archive", "--format=zip", "-o", str(archive), rev,
         "Cargo.toml", "Cargo.lock", *members],
        check=True,
    )
    with zipfile.ZipFile(archive) as files:
        files.extractall(work)
    upstream = (work / "Cargo.toml").read_text(encoding="utf-8")

    # Retain the workspace dependencies, package defaults and global
    # optimizer settings. Exclude the CLI and language bindings.
    start = upstream.index("[workspace.package]")
    end = upstream.index("[package]", start)
    profile = upstream.index("[profile.release]")
    overrides = upstream.index("[profile.release.package.", profile)
    manifest = (
        '[workspace]\nmembers = [".", "'
        + '", "'.join(members)
        + '"]\nresolver = "2"\n'
        + upstream[start:end]
        + PATCH
        + PACKAGE
        + """[dependencies]
anyhow.workspace = true
kingfisher-rules = { path = "crates/kingfisher-rules" }
kingfisher-scanner = { path = "crates/kingfisher-scanner" }
kingfisher-vectorscan.workspace = true

"""
        + OPTIONS
        + upstream[profile:overrides]
    )
    (work / "Cargo.toml").write_text(manifest, encoding="utf-8")
    shutil.copyfile(ROOT / "scripts/kingfisher.rs", work / "kingfisher.rs")


def prepare(work, checkout=None):
    if checkout is not None:
        return prepare_checkout(work, checkout)
    home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    for name in CRATES:
        src = next((home / "registry/src").glob(f"index.crates.io-*/{name}"), None)
        if not src:
            raise SystemExit(f"Offline Cargo cache missing {name}")
        shutil.copytree(src, work / name)

    shutil.copyfile(work / "kingfisher-scanner-5.0.1/Cargo.lock", work / "Cargo.lock")
    shutil.copyfile(ROOT / "scripts/kingfisher.rs", work / "kingfisher.rs")
    (work / "Cargo.toml").write_text(MANIFEST)


def cargo(work, env, *args):
    # Test failures can include entire examples. Only surface structured
    # summaries and compiler diagnostics, never arbitrary test output.
    result = subprocess.run(
        ["cargo", "--offline", *args],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        errors="replace",
    )
    if result.returncode and (
        args[0] != "test" or "test result: FAILED" not in result.stdout
    ):
        errors = [
            s for s in result.stderr.splitlines() if re.match(r"error(?:\[E\d+\])?:", s)
        ]
        raise SystemExit(f"cargo {args[0]} failed. " + " ".join(errors[:3]))
    return result


def read_events(text):
    events = {"callback": [], "finding": []}
    for line in text.splitlines():
        fields = line.split()
        if not fields:
            continue
        kind, *values = fields
        if kind == "input" and values == [str(len(events["callback"]))]:
            for groups in events.values():
                groups.append([])
        elif (
            kind in events
            and events[kind]
            and len(values) == (4 if kind == "callback" else 3)
            and all(v.isdecimal() for v in values)
        ):
            events[kind][-1].append(tuple(map(int, values)))
        else:
            raise SystemExit("Invalid comparison record")
    if len(events["callback"]) != 621:
        raise SystemExit("Incomplete Kingfisher catalog run")
    return events


def run(work, native, args):
    label = "native" if native else "rust"
    features = ["--features", "native"] if native else []
    cache = work / label
    cache.mkdir(mode=0o700)
    env = dict(
        os.environ,
        KF_RULE_CACHE_DIR=str(cache),
        TMPDIR=str(work),
        CARGO_TARGET_DIR=str(TARGET / "kingfisher-build"),
        CARGO_NET_OFFLINE="true",
    )
    extra = (
        [
            "--features",
            "kingfisher-scanner/context,kingfisher-scanner/extraction,kingfisher-scanner/git",
        ]
        if args.extra
        else []
    )
    tree = cargo(
        work,
        env,
        "tree",
        "--workspace",
        "--prefix",
        "none",
        "--edges",
        "normal,build",
        "--format",
        "{p}|{f}",
        *features,
        *extra,
    ).stdout
    sys_features = {
        feature
        for line in tree.splitlines() if line.startswith("kingfisher-vectorscan-sys ")
        for feature in line.partition("|")[2].split(" ")[0].split(",")
    }
    if ("native" in sys_features) != native or "rust" not in sys_features:
        raise SystemExit(f"Unexpected sys features for {label}: {sys_features}")
    print(f"{label} backend, sys features {sorted(sys_features)}", flush=True)

    success = True
    if not args.examples_only:
        tests = cargo(
            work,
            env,
            "test",
            "--workspace",
            "--lib",
            "--no-fail-fast",
            *features,
            *extra,
            "--",
            # The pinned rules crate ignores one local microbenchmark.
            # Run it as a functional test with the broader offline suite.
            *(["--include-ignored"] if args.extra else []),
            "--test-threads=4",
        )
        success = tests.returncode == 0
        for line in tests.stdout.splitlines():
            if line.startswith("test result:") or re.fullmatch(
                r"test [\w:]+ \.\.\. FAILED", line
            ):
                print(line, flush=True)
    if args.tests_only:
        return success, {}
    # Keep catalog entries separate from any upstream test artifacts.
    catalog = cache / "catalog"
    catalog.mkdir(mode=0o700)
    env["KF_RULE_CACHE_DIR"] = str(catalog)
    result = cargo(
        work, env, "run", "--profile", "test", "-p", "kingfisher-parity", *features
    )
    if len(list(catalog.glob("*.vscdb"))) != 1:
        raise SystemExit("Expected one stored rule database")
    events = read_events(result.stdout)
    total = {k: sum(map(len, groups)) for k, groups in events.items()}
    print(
        f"{label} cache round trip, 606 exact rules, 621 examples from 83 rules, "
        f"{total['callback']} callbacks, {total['finding']} findings",
        flush=True,
    )
    return success and total == {"callback": 588, "finding": 357}, events


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--compare-native", action="store_true", help="also run the native backend"
    )
    parser.add_argument(
        "--extra",
        action="store_true",
        help="also test scanner context, archives, extraction, local Git support and the ignored rules benchmark",
    )
    parser.add_argument(
        "--checkout", type=Path, help="test the SDK at a local Kingfisher Git HEAD"
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--examples-only", action="store_true", help="skip upstream unit tests"
    )
    group.add_argument(
        "--tests-only", action="store_true", help="skip catalog comparison"
    )
    args = parser.parse_args()
    if args.compare_native and not os.environ.get("HYPERSCAN_ROOT"):
        parser.error("--compare-native requires HYPERSCAN_ROOT for offline linking")
    TARGET.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="kingfisher-", dir=TARGET) as tmp:
        work = Path(tmp)
        prepare(work, args.checkout)
        success, rust = run(work, False, args)
        if args.compare_native:
            passed, native = run(work, True, args)
            success &= passed
            if not args.tests_only:
                keys = {
                    entry.name
                    for backend in ("rust", "native")
                    for entry in (work / backend / "catalog").glob("*.vscdb")
                }
                if len(keys) != 2:
                    raise SystemExit("Rule cache keys collide across backends")
                print("Rust and native rule cache keys are distinct")
            for kind, groups in rust.items():
                pairs = list(zip(groups, native[kind]))
                differing = sum(sorted(a) != sorted(b) for a, b in pairs)
                order = sum(a != b for a, b in pairs) - differing
                print(
                    f"{kind} comparison, {differing} inputs differ, {order} differ only in order"
                )
                both = [(a[0], b[0]) for a, b in pairs if a and b]
                first = sum(a != b for a, b in both)
                end = sum(a[2] != b[2] for a, b in both)
                print(
                    f"{kind} first result differs for {first} of {len(both)} matching inputs, "
                    f"{end} have a different end offset"
                )
                success &= differing == 0
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
