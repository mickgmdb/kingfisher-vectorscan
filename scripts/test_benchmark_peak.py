"""Test the OS worker counter, command selection and peak-memory gates."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

import benchmark_peak as bench
from test_benchmark_corpus import sample


def streams(backend, opened=64, events=3):
    version = "vectorscan-rust 0.1.4" if backend == "rust" else "5.4.13"
    return (
        f"{version}\ncorpus patterns=606 examples=621\n"
        "compile_ms=1 database_bytes=1024\n"
        f"stream_bytes=1 open={opened} retained_bytes=64 worker_bytes=20\n"
    ) + "".join(
        f"input{i} chunk=64 events={events} first_MiB_s=5 warm_MiB_s=6 worker_bytes=20\n"
        for i in range(10)
    )


class PeakBenchmark(unittest.TestCase):
    def run_peak(self, scenario, measurements, enforce=True):
        argv = ["--scenario", scenario, "--trials", str(len(measurements) // 2),
                "--corpus", "local bank"]
        if enforce:
            argv.append("--enforce")
        out = io.StringIO()
        with patch.object(bench.subprocess, "run") as preflight, \
                patch.object(bench, "measure", side_effect=measurements) as run, \
                contextlib.redirect_stdout(out):
            result = bench.main(argv)
        self.assertTrue(preflight.call_args.kwargs["check"])
        return (result, out.getvalue(), preflight.call_args.args[0],
                [c.args[0] for c in run.call_args_list])

    def test_alternation_and_medians(self):
        measurements = [
            (sample(), 1024), (sample("rust"), 1536),
            (sample("rust"), 512), (sample(), 1024),
            (sample(), 65536), (sample("rust"), 1536),
        ]
        code, out, command, runs = self.run_peak("block", measurements)
        self.assertEqual(command[1:], [Path("local bank"), "compare"])
        self.assertEqual(runs[0][1:], [Path("local bank"), "330"])
        self.assertEqual([r[0].stem for r in runs],
                         ["block-native", "block-rust", "block-rust", "block-native",
                          "block-native", "block-rust"])
        self.assertIn("median_peak_bytes native=1024 rust=1536 regression=True", out)
        self.assertEqual(code, 1)
        self.assertEqual(self.run_peak("block", measurements, enforce=False)[0], 0)
        self.assertEqual(self.run_peak("block", [(sample(), 10), (sample("rust"), 10)])[0], 0)

    def test_interleaved_counters_and_commands(self):
        native = (streams("native"), 800)
        code, out, command, runs = self.run_peak("stream-first", [native, (streams("rust"), 400)])
        self.assertEqual(command[1:], ["compare", Path("local bank"), "corpus"])
        self.assertEqual(runs[1][1:], ["0", Path("local bank"), "corpus"])
        self.assertIn("open=64 combined=true", out)
        self.assertEqual(code, 0)
        for invalid in (streams("rust", opened=32), streams("rust", events=4), streams("native")):
            with self.assertRaises(ValueError):
                self.run_peak("stream-first", [native, (invalid, 400)])

    def test_private_output(self):
        bad = sample().replace("606", "private-content")
        with self.assertRaises(ValueError) as caught:
            self.run_peak("block", [(bad, 42), (sample("rust"), 42)])
        self.assertNotIn("private-content", str(caught.exception))

    @unittest.skipUnless(hasattr(os, "wait4"), "requires wait4")
    def test_wait4_child_and_units(self):
        with patch.object(subprocess, "Popen") as spawn, patch.object(os, "wait4") as wait:
            child = spawn.return_value.__enter__.return_value
            child.pid = 13
            child.stdout.read.return_value = "ok"
            usage = Mock(ru_maxrss=100)
            wait.return_value = (13, 0, usage)
            for system, expected in (("darwin", 100), ("linux", 102400)):
                with patch.object(sys, "platform", system):
                    self.assertEqual(bench.measure(["worker"]), ("ok", expected))
                wait.assert_called_with(13, 0)
            usage.ru_maxrss = 0
            with self.assertRaises(ValueError):
                bench.measure(["worker"])

    def test_windows_preserves_the_last_live_peak(self):
        for final, expected in [(0, 400), (500, 500)]:
            child = Mock()
            child.communicate.side_effect = [
                subprocess.TimeoutExpired("worker", 0.005), ("ok", None)
            ]
            sample = Mock(side_effect=[100, 400, final])
            with patch.object(bench, "windows_counter", return_value=sample):
                self.assertEqual(bench.windows_measure(child), ("ok", expected))

    def test_real_child_failure(self):
        with self.assertRaises(subprocess.CalledProcessError) as caught:
            bench.measure([sys.executable, "-c", "raise SystemExit(7)"])
        self.assertEqual(caught.exception.returncode, 7)

    def test_individual_peaks_in_bytes(self):
        # Touch every page, keep the child alive across Windows polls, and
        # write more than a pipe buffer before exiting.
        program = (
            "import sys,time\n"
            "data = b'x' * int(sys.argv[1])\n"
            "time.sleep(0.08)\n"
            "print('z' * 200000)\n"
        )
        size = 32 * 1024 * 1024
        output, large = bench.measure([sys.executable, "-c", program, str(size)])
        _, small = bench.measure([sys.executable, "-c", program, "0"])
        self.assertEqual(len(output.strip()), 200000)
        self.assertGreaterEqual(large, size)
        self.assertLess(large, 64 * size)
        self.assertGreater(large, small)


if __name__ == "__main__":
    unittest.main()
