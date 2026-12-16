"""Check corpus benchmark integrity without linking either backend."""
import contextlib
import io
import subprocess
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import benchmark_corpus as bench


def sample(backend="native", rate=10, size=1024):
    version = "vectorscan-rust 0.1.4" if backend == "rust" else "5.4.13 2026-12-13"
    return f"{version} patterns=606 compile_ms=1.0 database_bytes={size}\n" + "".join(
        f"{case} first_MiB_s={rate} warm_MiB_s=20 scratch_bytes=45 hits=0\n"
        for case in ("logs", "source", "printable")
    )


class CorpusBenchmark(unittest.TestCase):
    def test_invalid_results(self):
        text = sample()
        for broken in (
            "", sample("rust"), sample(rate="NaN"), sample(rate=-1),
            text.replace("source ", "logs "), text.replace("hits=0", "hits=1"),
            text.split("source ")[0],
        ):
            with self.subTest(broken=broken), self.assertRaises(ValueError):
                bench.parse("block", "native", broken)

    def compare(self, calls, cpu):
        args = SimpleNamespace(trials=1, corpus="data", min_cpu=0.93)
        with patch.object(bench, "measure", side_effect=list(zip(calls, cpu))) as run, \
                contextlib.redirect_stdout(io.StringIO()):
            result = bench.compare("block", {b: b for b in bench.BACKENDS}, args)
        return result, [call.args[0][0] for call in run.call_args_list]

    def test_reject_entire_pair_and_alternate(self):
        count, order = self.compare(
            [sample(), sample("rust", 1), sample("rust", 11), sample()],
            [0.9, 1, 1, 1],
        )
        self.assertEqual(order, ["native", "rust", "rust", "native"])
        self.assertEqual(count, 0)

    def test_speed_and_size_regressions(self):
        count, _ = self.compare([sample(), sample("rust", 9, 1025)], [1, 1])
        self.assertEqual(count, 4)

    def test_mismatch_is_fatal_even_in_rejected_pair(self):
        with self.assertRaisesRegex(ValueError, "counts changed"):
            self.compare([sample(), sample("rust").replace("606", "607")], [0.1, 1])

    def test_process_cpu(self):
        # Cover GetProcessTimes on a real Windows child as well as getrusage.
        output, fraction = bench.measure([
            sys.executable, "-c",
            "import time\nend = time.process_time() + 0.1\n"
            "while time.process_time() < end: pass\nprint('done')",
        ])
        self.assertEqual(output.strip(), "done")
        self.assertGreater(fraction, 0)

    def test_child_failure(self):
        with self.assertRaises(subprocess.CalledProcessError):
            bench.measure([sys.executable, "-c", "raise SystemExit(7)"])
