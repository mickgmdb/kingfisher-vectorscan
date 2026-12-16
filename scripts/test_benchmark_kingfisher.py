"""Validate SDK measurements, pairing and the count and input checks."""

import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import benchmark_kingfisher as bench
import benchmark_peak


OUTPUT = """initial 2000000 1000000
timing examples 621 42054 357 15000000 100 500000000
timing plain 1 110592 0 200000 1024 1000000000
"""


class KingfisherTests(unittest.TestCase):
    def test_units(self):
        row = bench.parse(OUTPUT)
        self.assertEqual(row["compile_store_ms"], 2)
        self.assertEqual(row["reload_ms"], 1)
        self.assertEqual(row["examples_first_ms"], 15)
        self.assertEqual(row["examples_warm_ms"], 5)
        self.assertEqual(row["plain_MiB_s"], 108)

    def test_incomplete_or_inconsistent(self):
        for bad in (
            OUTPUT.split("timing plain")[0],
            OUTPUT + OUTPUT,
            OUTPUT.replace("621", "620"),
            OUTPUT.replace("357", "356"),
            OUTPUT.replace("100 500000000", "0 500000000"),
            OUTPUT.replace("plain", "examples"),
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                bench.parse(bad)

    def test_caches_are_private_and_outside_the_build_tree(self):
        with tempfile.TemporaryDirectory() as name:
            work = Path(name)
            paths = []

            def check_cache(cache):
                path = Path(cache)
                self.assertTrue(path.is_dir())
                self.assertFalse(path.is_relative_to(work))
                if sys.platform != "win32":
                    self.assertEqual(path.stat().st_mode & 0o077, 0)
                paths.append(path)

            def verify(source, target, cache_root):
                check_cache(cache_root)

            def measure(args, include_cpu):
                check_cache(args[1])
                (Path(args[1]) / "rules.vscdb").write_bytes(b"cache")
                return OUTPUT, 128, 1

            with patch.object(bench, "build_and_verify", side_effect=verify):
                bench.build(work, work / "target")
            with patch.object(bench, "measure", side_effect=measure):
                stats, _ = bench.trial(work, work / "rust")
            self.assertEqual(stats["cache_bytes"], 5)
            self.assertEqual(len(set(paths)), 2)
            self.assertTrue(all(not cache.exists() for cache in paths))

    def test_retries_whole_pair_and_alternates(self):
        binaries = {"native": "N", "rust": "R"}
        rows = [(bench.parse(OUTPUT), cpu) for cpu in (0.89, 1, 1, 1, 1, 1)]
        with patch.object(bench, "trial", side_effect=rows) as worker:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                bench.compare(Path("."), binaries, 2)
        self.assertEqual([c.args[1] for c in worker.call_args_list], list("RNRNNR"))
        self.assertIn("accepted=False", out.getvalue())
        self.assertEqual(out.getvalue().count("sample="), 4)
        self.assertIn("paired_median=1.0000", out.getvalue())

    def test_paired_ratios_are_computed_before_median(self):
        rows = [({"examples_bytes": 1, "plain_bytes": 1, "time": t}, 1)
                for t in (4, 1, 10, 10)]
        with patch.object(bench, "trial", side_effect=rows):
            with contextlib.redirect_stdout(io.StringIO()) as out:
                bench.compare(Path("."), {"rust": "R", "native": "N"}, 2)
        self.assertIn("time rust=7.0000 native=5.5000 paired_median=2.5000", out.getvalue())

    def test_rejects_different_workloads(self):
        data = bench.parse(OUTPUT)
        other = dict(data, plain_bytes=0)
        with patch.object(bench, "trial", side_effect=[(data, 1), (other, 1)]):
            with self.assertRaisesRegex(ValueError, "Inputs differ"):
                bench.compare(Path("."), {"rust": "R", "native": "N"}, 1)

    def test_peak_and_cpu_for_the_same_process(self):
        out, peak, cpu = benchmark_peak.measure(
            [sys.executable, "-c", "print(sum(range(1000000)))"], include_cpu=True
        )
        self.assertEqual(out.strip(), "499999500000")
        self.assertGreater(peak, 0)
        self.assertGreater(cpu, 0)


if __name__ == "__main__":
    unittest.main()
