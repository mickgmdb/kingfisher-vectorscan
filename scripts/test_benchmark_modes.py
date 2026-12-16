"""Check the C API benchmark's callback and speed gates."""
import contextlib
import importlib.util
import io
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "benchmark_modes", Path(__file__).with_name("benchmark-modes.py")
)
modes = importlib.util.module_from_spec(spec)
spec.loader.exec_module(modes)


def output(backend, rate):
    version = "5.4.13 Rust " if backend == "rust" else "5.4.13 2026-12-13"
    lines = [f"{version} patterns=1 max_fragment=512"]
    for som in ("false", "true"):
        for mode in ("block", "vector", "stream"):
            lines.append(f"{mode} som={som} compile_ms=1.00")
            for count, name in enumerate(("miss", "sparse", "dense")):
                lines.append(f"{mode} {name} events={count} first_MiB_s=10 warm_MiB_s={rate}")
    return "\n".join(lines)


class ModeBenchmark(unittest.TestCase):
    def run_comparison(self, results, events=(b"hit", b"hit")):
        with patch.object(sys, "argv", ["benchmark-modes.py", "--trials", "1", "--enforce"]), \
                patch.object(modes.subprocess, "check_output", side_effect=events), \
                patch.object(modes, "run_timed", side_effect=results), \
                contextlib.redirect_stdout(io.StringIO()):
            return modes.main()

    def test_full_events_before_timing(self):
        with self.assertRaisesRegex(SystemExit, "tuples differ"):
            self.run_comparison([], (b"hit hit", b"hit"))

    def test_wrong_backend(self):
        with self.assertRaisesRegex(SystemExit, "Expected native"):
            self.run_comparison([(output("rust", 20), 1)])

    def test_invalid_rate(self):
        with self.assertRaisesRegex(SystemExit, "Invalid rate"):
            self.run_comparison([(output("native", "NaN"), 1)])

    def test_reject_slow_cpu_and_enforce_medians(self):
        native = output("native", 10), 1
        rejected = [native, (output("rust", 20), 0.8)]
        self.assertEqual(self.run_comparison([*rejected, (output("rust", 8), 1), native]), 1)
        self.assertEqual(self.run_comparison([native, (output("rust", 10), 1)]), 0)
