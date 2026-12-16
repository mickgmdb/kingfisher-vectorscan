#!/usr/bin/env python3
"""Run the original Vectorscan collection tests against Rust implementations."""

import argparse
from pathlib import Path
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "internal"))
from harness import Harness, source, run

harness = Harness(argparse.ArgumentParser(description=__doc__))
build = harness.build
src = source / "unit/internal"
out = build / "rust-containers"
out.mkdir(exist_ok=True)
harness.rustlib(here / "bridge.rs", out / "bridge.a")
objects = list(harness.gtest_objects)
for name in ["pqueue", "flat_set", "flat_map", "insertion_ordered"]:
    output = out / (name + ".o")
    run(
        harness.compiler,
        "-I",
        here / "include",
        *harness.flags,
        "-c",
        src / (name + ".cpp"),
        "-o",
        output
    )
    objects.append(output)
harness.run("containers", [*objects, out / "bridge.a"], xml=True)
