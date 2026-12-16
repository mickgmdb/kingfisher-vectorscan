#!/usr/bin/env python3
"""Cross-build the original public GoogleTests against the Rust static library.

Run in the workspace root. Set CXX (including target flags if needed),
BOOST_ROOT and Cargo's target linker. Use --build-only to move the executable
to another machine, with the original source tree in the same relative path.
Use --chimera for the original optional Chimera suite, without PCRE linkage.
"""
import argparse
import concurrent.futures
import os
from pathlib import Path
import shlex
import subprocess
import sys

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("target")
parser.add_argument("--jobs", "-j", type=int, default=4)
parser.add_argument("--build-only", action="store_true")
parser.add_argument("--runner", default="")
parser.add_argument("--chimera", action="store_true")
args, gtest = parser.parse_known_args()
source = Path("kingfisher-vectorscan-sys/vectorscan")
target = args.target
windows = "windows" in target
darwin = "apple" in target
suite = "chimera" if args.chimera else "public"
features = "chimera" if args.chimera else "internal-tests"
out = Path(os.getenv("CARGO_TARGET_DIR", "target")) / target / suite
out.mkdir(parents=True, exist_ok=True)
subprocess.run(["cargo", "rustc", "--lib", "--crate-type", "staticlib", "--release", "--target", target, "-p", "vectorscan-capi", "--features", features], check=True)
library = out.parent / "release/libvectorscan_capi.a"
name = "unit-chimera-rust" if args.chimera else "unit-rust"
exe = out / (name + ".exe" if windows else name)
machine = target.split("-")[0]
arch = {"aarch64": "AARCH64", "x86_64": "X86_64", "i686": "IA32",
        "armv7": "ARM32", "powerpc64le": "PPC64EL", "powerpc64": "PPC64"}[machine]
bits = 32 if machine in ("armv7","i686") else 64
# The tests need the platform flags, version and a few annotations and
# constants. Avoid including implementation-specific SIMD headers.
(out / "config.h").write_text(f"""#pragma once
#define ARCH_{bits}_BIT
#define ARCH_{arch}
#define RELEASE_BUILD
#define UE2COMMON_H
#define really_inline inline
#define UNUSED __attribute__((unused))
#define DEBUG_PRINTF(...)
#define MAX_OFFSET 0xffffffffffffffffULL
typedef unsigned long long u64a;
""")
(out / "hs_version.h").write_text("""#pragma once
#define HS_VERSION_STRING "5.4.13 Rust"
#define HS_VERSION_32BIT 84151552
#define HS_MAJOR 5
#define HS_MINOR 4
#define HS_PATCH 13
""")
cxx = shlex.split(os.environ.get("CXX", "c++"))
flags = ["-std=c++17", "-O2", "-DNDEBUG", "-DGTEST_HAS_PTHREAD=0",
         "-DGTEST_LANG_CXX11=1", f"-DSRCDIR={source}", "-include", str(out/"config.h"),
         f"-I{out}", f"-I{source}/src", f"-I{source}", f"-I{source}/unit"]
if "BOOST_ROOT" in os.environ:
    flags += ["-isystem", str(Path(os.environ["BOOST_ROOT"]) / "include")]
if windows:
    flags += ["-DNOMINMAX", "-D_CRT_SECURE_NO_WARNINGS"]
files = [source / "unit/gtest/gtest-all.cc"]
if args.chimera:
    files.extend(sorted((source / "unit/chimera").glob("*.cpp")))
else:
    files.extend([source / "util/expressions.cpp", source / "util/ExpressionParser.cpp"])
    files.extend(sorted((source / "unit/hyperscan").glob("*.cpp")))



def compile_source(path):
    dest = out / (path.name + ".o")
    subprocess.run([*cxx, *flags, "-c", path, "-o", dest], check=True)
    return dest


with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
    objects = list(pool.map(compile_source, files))
if windows:
    libs = ["-lkernel32", "-lntdll", "-luserenv", "-lws2_32", "-ldbghelp",
            "-ladvapi32", "-lbcrypt", "-lapi-ms-win-core-synch-l1-2-0"]
elif darwin:
    libs = ["-framework", "Security", "-framework", "CoreFoundation", "-liconv"]
elif "netbsd" in target:
    libs = ["-lpthread", "-lm", "-lexecinfo", "-lgcc_s"]
else:
    libs = ["-ldl", "-lpthread", "-lm"]
subprocess.run([*cxx, *objects, library, *libs, *shlex.split(os.getenv("LDFLAGS", "")),
                "-o", exe], check=True)
if not args.build_only:
    sys.exit(subprocess.call([*shlex.split(args.runner), exe, *gtest]))
