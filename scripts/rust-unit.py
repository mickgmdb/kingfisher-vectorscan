#!/usr/bin/env python3
"""Build the original Vectorscan public tests and link them to Rust alone."""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
target_dir = Path(os.getenv("CARGO_TARGET_DIR", root / "target")).resolve()
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--oracle", type=Path, default=root / "target/oracle")
parser.add_argument("--output", default="unit-rust")
parser.add_argument("--build-only", action="store_true")
args, gtest = parser.parse_known_args()
build = args.oracle.resolve()
source = root / "kingfisher-vectorscan-sys/vectorscan"
link = build / "unit/CMakeFiles/unit-hyperscan.dir/link.txt"
if not link.exists():
    subprocess.run([
        "cmake", "-S", source, "-B", build, "-G", "Unix Makefiles",
        "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_POLICY_VERSION_MINIMUM=3.5",
        "-DBUILD_STATIC_LIBS=ON", "-DBUILD_UNIT=ON",
        *["-D" + key + "=OFF" for key in (
            "BUILD_SHARED_LIBS", "FAT_RUNTIME", "BUILD_TOOLS", "BUILD_EXAMPLES",
            "BUILD_BENCHMARKS", "BUILD_DOC", "WARNINGS_AS_ERRORS",
            "BUILD_SVE", "BUILD_SVE2", "BUILD_SVE2_BITPERM")],
    ], check=True)
subprocess.run(["cmake", "--build", build, "--target", "unit-hyperscan", "-j", "8"], check=True)
subprocess.run(["cargo", "build", "--release", "-p", "vectorscan-capi", "--features", "internal-tests", "--target-dir", target_dir], cwd=root, check=True)
# The link command contains every original object and test utility. Keep the
# native comparison binary intact and fail if the expected inputs change.
command = shlex.split(link.read_text())
command.remove("../lib/libhs.a")
command[command.index("-o")+1] = str(build/"bin"/args.output)
command.append(str(target_dir / "release/libvectorscan_capi.a"))
if sys.platform=="darwin":
    command.extend(["-framework","CoreFoundation","-framework","Security","-liconv"])
else:
    command.extend(["-ldl","-lpthread","-lm"])
subprocess.run(command, cwd=build/"unit", check=True)
if not args.build_only:
    sys.exit(subprocess.call([build/"bin"/args.output, *gtest], cwd=build))
