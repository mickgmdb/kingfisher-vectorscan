"""Check compiler discovery for the original internal test adapters."""

from pathlib import Path
import runpy
import shlex
import tempfile
import unittest


root = Path(__file__).resolve().parents[1]
compiler_settings = runpy.run_path(root / "vectorscan/tests/internal/harness.py")[
    "compiler_settings"
]


class CompilerSettingsTests(unittest.TestCase):
    def test_adapter_uses_real_compiler_with_original_flags(self):
        compiler = "/opt/compiler tools/bin/g++"
        with tempfile.TemporaryDirectory() as tmp:
            obj = Path(tmp)
            (obj / "flags.make").write_text(
                "CXX_DEFINES = -DNDEBUG\n"
                "CXX_INCLUDES = -I'include directory'\n"
                "CXX_FLAGS = -O3 -std=c++17\n"
            )
            for launcher in ([], ["ccache"], ["/usr/local/bin/sccache"]):
                with self.subTest(launcher=launcher):
                    link = [*launcher, compiler, "-O3", "unit.o", "-o", "unit"]
                    (obj / "link.txt").write_text(shlex.join(link))
                    self.assertEqual(
                        compiler_settings(obj),
                        (compiler, ["-DNDEBUG", "-Iinclude directory", "-O3", "-std=c++17"]),
                    )


if __name__ == "__main__":
    unittest.main()
