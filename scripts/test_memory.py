"""Exercise the memory example comparison without building either engine."""
import contextlib
import io
import subprocess
import unittest
from unittest.mock import patch

import check_memory as memory


def sample(keys=memory.KEYS, size=256, events=2, checksum=2**64 - 1):
    result = io.StringIO()
    print(*memory.HEADER, file=result)
    for key in keys:
        print(*key, *([size] * len(memory.FIELDS)), events, checksum, file=result)
    return result.getvalue()


class MemoryTests(unittest.TestCase):
    def test_measure_builds_separate_backends_and_propagates_failure(self):
        with patch("check_memory.subprocess.run") as run:
            run.return_value.stdout = "data"
            for feature in ("native", "rust"):
                self.assertEqual(memory.measure(feature), "data")
                args, options = run.call_args
                command, = args
                self.assertIn("--no-default-features", command)
                self.assertEqual(command[command.index("--features") + 1], feature)
                self.assertEqual(command[command.index("--example") + 1], "memory")
                self.assertTrue(options["check"])
            run.side_effect = subprocess.CalledProcessError(1, "cargo")
            with self.assertRaises(subprocess.CalledProcessError):
                memory.measure("rust")

    def test_case_order_and_byte_variation_are_runner_specific(self):
        for size, delta in [(0, "-256"), (256, "+0"), (1024, "+768")]:
            with contextlib.redirect_stdout(io.StringIO()) as output:
                memory.compare(sample(), sample(reversed(memory.KEYS), size))
            rows = output.getvalue().splitlines()
            self.assertEqual(len(rows) - 3, 74)
            self.assertEqual(rows[3].split(), ["tiny", "b", "1", *([delta] * len(memory.FIELDS)), "2"])

    def test_rejects_incomplete_duplicate_or_invalid_output(self):
        good = sample()
        for text in (
            "", good.replace("handle", "unknown"), sample([]), sample(memory.KEYS[:-1]),
            sample(memory.KEYS + memory.KEYS[:1]), good.replace("tiny b", "tiny x"),
            good.replace(" 256", "", 1), sample(size=-1), sample(size="unknown"),
        ):
            with self.subTest(text=text[:40]), self.assertRaises(ValueError):
                memory.compare(text, text)

    def test_event_count_and_checksum_are_checked_independently(self):
        for metric, other in [("events", sample(events=3)), ("sum", sample(checksum=0))]:
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(ValueError, metric):
                memory.compare(sample(), other)

    def test_budget_combines_each_database_with_its_worker(self):
        keys = memory.KEYS + memory.CORPUS
        native = sample(keys)
        rows = native.splitlines()
        fields = rows[-1].split()
        # Decoded tables move to the mapped worker on first bind.
        for storage, worker in [("resident", "active"), ("mapping", "mapped_active")]:
            fields[memory.HEADER.index(storage)] = "128"
            fields[memory.HEADER.index(worker)] = "384"
        with contextlib.redirect_stdout(io.StringIO()):
            def check():
                rows[-1] = " ".join(fields)
                memory.compare(native, "\n".join(rows), keys, enforce=True)
            check()
            for worker in ("active", "mapped_active"):
                fields[memory.HEADER.index(worker)] = "385"
                with self.assertRaisesRegex(ValueError, f"{worker} exceeded native by 1"):
                    check()
                fields[memory.HEADER.index(worker)] = "384"
            with self.assertRaisesRegex(ValueError, "did not report"):
                memory.compare(native, sample(), keys, enforce=True)

    def test_extra_worker_cannot_spend_savings_on_first_worker(self):
        keys = memory.CORPUS
        native = sample(keys)
        for worker in ("extra", "mapped_extra"):
            rows = sample(keys, size=128).splitlines()
            fields = rows[1].split()
            fields[memory.HEADER.index(worker)] = "257"
            rows[1] = " ".join(fields)
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(
                ValueError, f"{worker} exceeded native by 1"
            ):
                memory.compare(native, "\n".join(rows), keys, enforce=True)
