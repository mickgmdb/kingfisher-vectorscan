#!/usr/bin/env python3
"""Compile all original Chimera tests and link only the optional Rust engine."""
import os
from pathlib import Path
import shlex
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
target_dir = Path(os.getenv("CARGO_TARGET_DIR", root / "target")).resolve()
build = root / "target/oracle"
src = root / "kingfisher-vectorscan-sys/vectorscan"
if not (build / "config.h").exists():
    subprocess.run([sys.executable, root/"scripts/rust-unit.py", "--build-only"],check=True)
subprocess.run(["cargo","build","--release","-p","vectorscan-capi","--features","chimera","--target-dir",target_dir],check=True,cwd=root)
unit = build / "unit/CMakeFiles/unit-hyperscan.dir"
libs = ["-framework", "Security", "-framework", "CoreFoundation", "-liconv"] if sys.platform=="darwin" else ["-ldl", "-lpthread", "-lm"]
exe = build / "bin/unit-chimera-rust"
flags = next(line for line in (unit/"flags.make").read_text().splitlines() if line.startswith("CXX_DEFINES = "))
subprocess.run(["c++", "-std=c++17", "-O2", "-DNDEBUG", *shlex.split(flags.partition(" = ")[2]),
                "-I",build,"-I",src,"-I",src/"unit","-I",src/"src",
                *sorted((src/"unit/chimera").glob("*.cpp")),unit/"gtest/gtest-all.cc.o",
                target_dir / "release/libvectorscan_capi.a",*libs,"-o",exe],check=True,cwd=build)
sys.exit(subprocess.call([exe,"--gtest_output=xml:unit-chimera-rust.xml",*sys.argv[1:]],cwd=build))
