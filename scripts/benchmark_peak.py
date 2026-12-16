#!/usr/bin/env python3
"""Compare whole-process peak resident bytes for fresh corpus workers.

Use the same prebuilt binaries and corpus as benchmark_corpus.py. Each peak
includes startup, compilation, inputs and scans. stream-passes runs individual
streams. stream-first combines 64 interleaved streams with short scan trials.
The optional stream scenario combines the same opens with longer trials.

Unix uses per-child wait4. Windows polls the OS peak working set at a
nominal 5 ms interval and tries again at exit. If the exited process no
longer exposes its counters, a peak in the last interval can be missed.
"""
import argparse
import os
from pathlib import Path
from statistics import median
import subprocess
import sys
import time

from benchmark_corpus import BACKENDS, SCENARIOS, parse


DEFAULT = ("block", "block-matches", "stream-passes", "stream-matches", "stream-first")
INTERLEAVED = ("stream", "stream-first")


def windows_counter(child):
    import ctypes
    from ctypes import wintypes

    class ProcessMemoryCounters(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            # WorkingSetSize, four pool quotas and two page-file counters.
            ("remaining", ctypes.c_size_t * 7),
        ]

    query = ctypes.WinDLL("psapi", use_last_error=True).GetProcessMemoryInfo
    query.argtypes = [wintypes.HANDLE, ctypes.POINTER(ProcessMemoryCounters), wintypes.DWORD]
    query.restype = wintypes.BOOL
    counters = ProcessMemoryCounters()
    counters.cb = ctypes.sizeof(counters)

    def sample():
        if query(int(child._handle), ctypes.byref(counters), counters.cb):
            return counters.PeakWorkingSetSize
        error = ctypes.get_last_error()
        if child.poll() is None:
            raise ctypes.WinError(error)
        return 0

    return sample


def windows_measure(child):
    sample = windows_counter(child)
    peak = 0
    while True:
        peak = max(peak, sample())
        try:
            # Drain stdout even if it exceeds the capacity of the pipe.
            output, _ = child.communicate(timeout=0.005)
            return output, max(peak, sample())
        except subprocess.TimeoutExpired:
            continue


def measure(command, *, include_cpu=False):
    start = time.monotonic()
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          text=True, encoding="utf-8", errors="replace") as child:
        if os.name == "nt":
            output, peak = windows_measure(child)
        else:
            # Drain the pipe before waiting. Popen.wait()/communicate() would
            # reap the child and discard its individual resource counters.
            output = child.stdout.read()
            _, status, usage = os.wait4(child.pid, 0)
            child.returncode = os.waitstatus_to_exitcode(status)
            peak = usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)
        if child.returncode:
            raise subprocess.CalledProcessError(child.returncode, command)
        if peak <= 0:
            raise ValueError("No positive peak memory measurement for worker")
        if not include_cpu:
            return output, peak
        if os.name == "nt":
            from benchmark_process import windows_fraction

            fraction = windows_fraction(child)
        else:
            fraction = (usage.ru_utime + usage.ru_stime) / (time.monotonic() - start)
        return output, peak, fraction


def params(scenario, corpus, mode):
    return [corpus, mode] if scenario.startswith("block") else [mode, corpus, "corpus"]


def compare(scenario, binaries, args):
    argv = params(scenario, args.corpus, SCENARIOS[scenario][0])
    label = scenario + (" open=64 combined=true" if scenario in INTERLEAVED else "")
    samples = {backend: [] for backend in BACKENDS}
    reference = None
    for trial in range(args.trials):
        order = BACKENDS if trial % 2 == 0 else BACKENDS[::-1]
        for backend in order:
            output, peak = measure([binaries[backend], *argv])
            try:
                layout, metrics = parse(scenario, backend, output)
            except (KeyError, ValueError):
                # A malformed result may include input data. Keep it private.
                raise ValueError(f"Invalid {backend} output for {scenario}") from None
            if scenario in INTERLEAVED and layout.get("open") != 64:
                raise ValueError(f"Expected 64 open streams for {scenario} {backend}")
            if reference is None:
                reference = (layout, metrics.keys())
            if reference != (layout, metrics.keys()):
                raise ValueError(f"Cases or event counts changed for {scenario} {backend}")
            samples[backend].append(peak)
        print(f"{label} trial={trial + 1} first={order[0]} "
              f"native_peak_bytes={samples['native'][-1]} rust_peak_bytes={samples['rust'][-1]}",
              flush=True)
    native, rust = (median(samples[b]) for b in BACKENDS)
    print(f"{label} median_peak_bytes native={native} rust={rust} regression={rust > native}",
          flush=True)
    return rust > native


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bin-dir", type=Path, default=Path("target/compare"))
    parser.add_argument("--corpus", type=Path, default=Path("target/corpus"))
    parser.add_argument("--scenario", choices=SCENARIOS, action="append",
                        help="repeat to select cases (default all except stream)")
    parser.add_argument("--trials", type=int, default=5, help="pairs per scenario (default 5)")
    parser.add_argument("--enforce", action="store_true", help="fail if any Rust median exceeds native")
    args = parser.parse_args(argv)
    if args.trials < 1:
        parser.error("use a positive number of trials")
    suffix = ".exe" if os.name == "nt" else ""
    source = "PeakWorkingSetSize sampled_ms=5" if suffix else "wait4.ru_maxrss"
    print(f"scope=process source={source} units=bytes", flush=True)
    regressions = 0
    for kind in ("block", "stream"):
        selected = [s for s in args.scenario or DEFAULT if s.startswith(kind)]
        if not selected:
            continue
        binaries = {b: (args.bin_dir / f"{kind}-{b}{suffix}").resolve() for b in BACKENDS}
        # Check callbacks and restored databases separately from measured workers.
        subprocess.run([binaries["native"], *params(kind, args.corpus, "compare")],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for scenario in selected:
            regressions += compare(scenario, binaries, args)
    print(f"regressions={regressions}")
    return int(args.enforce and regressions > 0)


if __name__ == "__main__":
    raise SystemExit(main())
