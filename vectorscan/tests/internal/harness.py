"""Shared CMake and Rust build settings for the internal GoogleTest fixtures."""

import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys

root = Path(__file__).resolve().parents[3]
source = root / "kingfisher-vectorscan-sys/vectorscan"
rosetta = "x86_64-apple-darwin"


def run(*args):
    subprocess.run(args, cwd=root, check=True)


def strict_flood(src, output):
    """Enable all Teddy assertions in a separate copy of the flood fixture."""
    text = src.read_text()
    # GoogleTest's AssertionResult needs the smart pointer's explicit bool.
    for before, after in [
        ("#define NO_TEDDY_FAIL_ALLOWED 0", "#define NO_TEDDY_FAIL_ALLOWED 1"),
        ("ASSERT_TRUE(fdr)", "ASSERT_TRUE(fdr.get() != nullptr)"),
    ]:
        if text.count(before) != 1:
            raise RuntimeError("Review the FDRFlood strict-mode branch")
        text = text.replace(before, after)
    dest = output / src.name
    dest.write_text(text)
    return dest


def add_target(parser):
    parser.add_argument(
        "--target",
        choices=[rosetta],
        help="Cross-build x86-64 tests on Apple silicon and execute using Rosetta",
    )


def directory(target, debug=False):
    if target:
        return root / "target/oracle-rosetta" / ("Debug" if debug else "Release")
    return root / ("target/oracle-debug" if debug else "target/oracle")


def compiler_settings(obj):
    """Read the CMake compiler and flags used by the vendored test objects."""
    flags = {}
    for line in (obj / "flags.make").read_text().splitlines():
        if " = " in line:
            name, value = line.split(" = ", 1)
            flags[name] = shlex.split(value)
    # The vendored CMake build can prepend a compiler cache to the link
    # command. Adapter jobs call the C++ compiler directly with their own
    # flags. Passing those flags to ccache alone would omit the compiler.
    command = shlex.split((obj / "link.txt").read_text())
    if Path(command[0]).name in ("ccache", "sccache"):
        command = command[1:]
    compiler = command[0]
    return compiler, flags["CXX_DEFINES"] + flags["CXX_INCLUDES"] + flags["CXX_FLAGS"]


class Harness:
    """Compile the original test objects, then reuse the C++ ABI flags in adapters."""

    def __init__(self, parser: argparse.ArgumentParser):
        add_target(parser)
        parser.add_argument("--oracle", type=Path)
        parser.add_argument(
            "--jobs",
            type=int,
            default=min(os.cpu_count() or 1, 8),
            help="Maximum parallel CMake and C++ compilation jobs",
        )
        args, self.gtest = parser.parse_known_args()
        debug = getattr(args, "debug", False)
        self.args = args
        self.build = (args.oracle or directory(args.target, debug)).resolve()
        self.obj = self.build / "unit/CMakeFiles/unit-internal.dir"
        self.link = self.obj / "link.txt"
        self.rust_flags = []
        self.link_flags = []
        self.runner = shlex.split(getattr(args, "runner", None) or "")
        cmake_flags = []
        cross = getattr(args, "cross_target", None)
        if cross:
            if (
                args.target
                or not args.oracle
                or not (args.build_only or self.runner)
                or not self.link.exists()
            ):
                parser.error(
                    "--cross-target requires --build-only or --runner and an "
                    "existing --oracle tree configured with the cross compiler"
                )
            self.rust_flags = ["--target", cross]
        if args.target:
            if sys.platform != "darwin":
                parser.error("--target requires macOS")
            self.rust_flags = ["--target", args.target]
            self.link_flags = ["-arch", "x86_64"]
            cmake_flags = [
                "-DCMAKE_SYSTEM_NAME=Darwin",
                "-DCMAKE_SYSTEM_PROCESSOR=x86_64",
                "-DCMAKE_OSX_ARCHITECTURES=x86_64",
                "-DCMAKE_C_FLAGS=-march=x86-64-v2",
                "-DCMAKE_CXX_FLAGS=-march=x86-64-v2 -include immintrin.h",
                "-DBUILD_AVX2=OFF",
                "-DBUILD_AVX512=OFF",
                "-DBUILD_AVX512VBMI=OFF",
            ]
        if not self.link.exists():
            run(
                "cmake",
                "-S",
                source,
                "-B",
                self.build,
                "-G",
                "Unix Makefiles",
                "-DCMAKE_BUILD_TYPE=" + ("Debug" if debug else "Release"),
                "-DCMAKE_POLICY_VERSION_MINIMUM=3.5",
                "-DBUILD_STATIC_LIBS=ON",
                "-DBUILD_UNIT=ON",
                *[
                    "-D" + name + "=OFF"
                    for name in (
                        "BUILD_SHARED_LIBS",
                        "FAT_RUNTIME",
                        "BUILD_TOOLS",
                        "BUILD_EXAMPLES",
                        "BUILD_BENCHMARKS",
                        "BUILD_DOC",
                        "WARNINGS_AS_ERRORS",
                        "BUILD_SVE",
                        "BUILD_SVE2",
                        "BUILD_SVE2_BITPERM",
                    )
                ],
                *cmake_flags,
            )
        if not cross:
            run(
                "cmake",
                "--build",
                self.build,
                "--target",
                "unit-internal",
                "-j",
                str(args.jobs),
            )
        self.compiler, self.flags = compiler_settings(self.obj)
        if cross:
            self.link_flags = [
                flag for flag in self.flags if flag.startswith("--sysroot=")
            ]
        self.libs = (
            ["-framework", "CoreFoundation", "-framework", "Security", "-liconv"]
            if sys.platform == "darwin"
            else ["-ldl", "-lpthread", "-lm"]
        )
        self.gtest_objects = [
            self.obj / "internal/main.cpp.o",
            self.obj / "gtest/gtest-all.cc.o",
        ]

    def rustlib(self, src, dest, *extra, crates=(), features=(), dependencies=()):
        """Build a single Rust archive with the matching crate artifacts."""
        flags = []
        if crates:
            out = self.build / "cargo"
            artifacts = subprocess.check_output(
                [
                    "cargo",
                    "build",
                    "--release",
                    *self.rust_flags,
                    "--target-dir",
                    out,
                    *[arg for name in crates for arg in ("-p", name)],
                    *(["--features", ",".join(features)] if features else []),
                    "--message-format=json-render-diagnostics",
                ],
                cwd=root,
                text=True,
            )
            deps = {}
            depdirs = set()
            # Use Cargo's actual library and host proc-macro locations. New
            # Cargo layouts can split dependencies across private build dirs.
            for message in map(json.loads, artifacts.splitlines()):
                if message["reason"] != "compiler-artifact":
                    continue
                for filename in message["filenames"]:
                    path = Path(filename)
                    if path.suffix == ".rlib":
                        deps[message["target"]["name"]] = filename
                    if path.suffix in (".rlib", ".rmeta", ".so", ".dylib", ".dll"):
                        depdirs.add(path.parent)
            for depdir in sorted(depdirs):
                flags.extend(["-L", f"dependency={depdir}"])
            for crate in (*crates, *dependencies):
                name = crate.replace("-", "_")
                flags.extend(["--extern", name + "=" + deps[name]])
        run(
            "rustc",
            "--edition=2021",
            "--crate-type=staticlib",
            "-O",
            *self.rust_flags,
            *extra,
            *flags,
            src,
            "-o",
            dest,
        )

    def run(self, name, objects, *, xml=False):
        binary = self.build / "bin" / ("unit-" + name + "-rust")
        run(self.compiler, *self.link_flags, *objects, *self.libs, "-o", binary)
        if getattr(self.args, "build_only", False):
            print(binary)
            return
        args = list(self.gtest)
        if xml and not any(arg.startswith("--gtest_output=") for arg in args):
            args.append("--gtest_output=xml:" + binary.name + ".xml")
        sys.exit(subprocess.call([*self.runner, binary, *args], cwd=self.build))
