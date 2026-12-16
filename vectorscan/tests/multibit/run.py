#!/usr/bin/env python3
"""Execute the original multibit C++ tests against the pure Rust storage code."""

import argparse
from pathlib import Path
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "internal"))
from harness import Harness, source, run

harness = Harness(argparse.ArgumentParser(description=__doc__))
build = harness.build
src = source / "unit/internal"
out = build / "rust-multibit"
out.mkdir(exist_ok=True)
harness.rustlib(here / "bridge.rs", out / "bridge.a")
objects = list(harness.gtest_objects)
for name in ["multi_bit", "multi_bit_compress"]:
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
harness.run("multibit", [*objects, out / "bridge.a"], xml=True)
