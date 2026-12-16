"""Tests of the small example benchmark checks, without invoking either scanner."""
import contextlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import check_small as small


def sample(name, **overrides):
    header = small.QUEUED if name == "queued" else small.ORDINARY
    lines = ["\t".join(header)]
    for key in sorted(small.CASES[name]):
        row = dict.fromkeys(header, "10")
        row.update(zip(header, key))
        row.update(overrides)
        lines.append("\t".join(row.values()))
    return "\r\n".join(lines)


class CheckSmall(unittest.TestCase):
    def test_run_saves_only_the_first_qualified_measurement(self):
        slow = sample("queued", rust_MiBs="5")
        with tempfile.TemporaryDirectory() as temp, contextlib.redirect_stdout(io.StringIO()):
            folder = Path(temp) / "results"
            commands = ["check_small.py", "--run", __file__, "--suite", "queued",
                        "--save", str(folder), "--enforce"]
            with patch("sys.argv", commands), patch.object(small, "measure") as run:
                run.side_effect = [(sample("queued"), 0.92), (slow, 0.93), (sample("queued"), 1)]
                self.assertEqual(small.main(), 1)
                self.assertEqual(run.call_count, 2)
                run.assert_called_with([str(Path(__file__).resolve()), "60", "--queued"])
                self.assertEqual(list(folder.iterdir()), [folder / "queued.tsv"])
                self.assertEqual((folder / "queued.tsv").read_bytes(), slow.encode())
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    small.main()
                self.assertEqual(run.call_count, 2)

    def test_low_cpu_and_malformed_output(self):
        with patch.object(small, "measure") as run, contextlib.redirect_stdout(io.StringIO()):
            run.return_value = (sample("gough"), 0.5)
            with self.assertRaisesRegex(ValueError, "Insufficient CPU"):
                small.run_suite(Path(__file__), "gough", None)
            self.assertEqual(run.call_count, 3)
            run.return_value = ("truncated", 0.5)
            with self.assertRaisesRegex(ValueError, "header"):
                small.run_suite(Path(__file__), "gough", None)
            self.assertEqual(run.call_count, 4)

    def test_run_does_not_mix_live_and_saved_measurements(self):
        for extra in (["--run", __file__, "--small", __file__], ["--suite", "small"]):
            with patch("sys.argv", ["check_small.py", *extra]), patch.object(small, "measure") as run:
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    small.main()
                run.assert_not_called()

    def test_complete_banks(self):
        for name, count in (("small", 70), ("gough", 24), ("queued", 125)):
            rates, failures = small.compare(name, sample(name))
            self.assertEqual(rates, [1.0] * count)
            self.assertFalse(failures)

    def test_both_directions_and_unpaired_peak(self):
        data = sample("small", native_db="11", rust_scratch="12", text_rust_MiBs="5",
                      case_rust_MiBs="11", rust_peak_B="900", rust_us="10.1")
        rates, failures = small.compare("small", data)
        self.assertEqual(rates[:2], [0.5, 1.1])
        self.assertEqual(len(failures), 35 * 3)
        self.assertEqual([x.split()[0] for x in failures[:3]],
                         ["small/0/scratch", "small/0/us", "small/0/text_MiBs"])

    def test_no_false_pass_on_incomplete_or_invalid_measurements(self):
        data = sample("queued")
        first = data.splitlines()[1]
        for bad in ("", data.replace("hits", "other"), data.rsplit("\n", 1)[0],
                    data + "\n" + first, data.replace(first, "short"), sample("small"),
                    sample("queued", rust_MiBs="nan"), sample("queued", native_MiBs="0"),
                    sample("queued", hits="-1"), sample("queued", rust_db="1.5"),
                    sample("queued", roles="0")):
            with self.subTest(output=bad[:32]), self.assertRaises(ValueError):
                small.compare("queued", bad)

    def test_enforce_checks_every_input_file(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stdout(io.StringIO()):
            paths = []
            for name in ("small", "queued"):
                path = Path(directory) / name
                path.write_text(sample(name, rust_db="11" if name == "small" else "10"))
                paths += ["--" + name, str(path)]
            for extra, expected in (([], 0), (["--enforce"], 1)):
                with patch("sys.argv", ["check_small.py", *paths, *extra]):
                    self.assertEqual(small.main(), expected)


if __name__ == "__main__":
    unittest.main()
