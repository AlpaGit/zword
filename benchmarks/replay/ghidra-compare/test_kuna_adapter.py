"""Tests of kuna_adapter's reading of a `kuna decompile-project` export (no Kuna run).

Run: python3 -m unittest test_kuna_adapter (from this directory)."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kuna_adapter as K  # noqa: E402

# The shape Kuna 1.1017 prints: a decompiled function, then two it gave up on, each a header
# with the reason on the same line and no body (python3.12, 2026-12-10), then one more.
C_TEXT = """#include "elf-x64-python3.12.h"

// Function: sub_494b00 @ 0x494b00
int sub_494b00(int a0)
{
  return a0 + 1;
}

// Function: sub_494c12 @ 0x494c12  (error: per-function decompile budget exceeded (10 s) in action oppool1 (busiest rule propagatecopy))

// Function: sub_494c47 @ 0x494c47  (error: unknown scope in unit)

// Function: sub_494c64 @ 0x494c64
void sub_494c64(void)
{
  return;
}
"""
README = "| Functions | 4 total, 2 decompiled, 2 failed |\n"
STDOUT = "wrote /out/proj: ...; functions: 2 ok, 2 failed; code: 96.1% lifted\n"


class ExportCounts(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.proj = Path(self.tmp.name)
        (self.proj / "elf-x64-python3.12.c").write_text(C_TEXT)
        (self.proj / "README.md").write_text(README)

    def tearDown(self):
        self.tmp.cleanup()

    def test_a_failed_function_is_a_block_of_its_own_with_its_reason(self):
        blocks = K.split_functions(C_TEXT)
        self.assertEqual([a for a, _n, _t in blocks], ["0x494b00", "0x494c12", "0x494c47", "0x494c64"])
        # The function before a failed one keeps only its own text.
        self.assertNotIn("0x494c12", blocks[0][2])
        self.assertTrue(K.is_body(blocks[0][2]))
        self.assertEqual(blocks[1][2], "// error: per-function decompile budget exceeded (10 s) in action oppool1 "
                                       "(busiest rule propagatecopy)")
        self.assertFalse(K.is_body(blocks[1][2]))

    def test_budget_stops_are_counted_among_the_failures(self):
        counts = K.export_counts(self.proj, "elf-x64-python3.12", STDOUT)
        self.assertEqual((counts["functions"], counts["decompiled"], counts["failures"]), (4, 2, 2))
        self.assertEqual(counts["readme"], {"total": 4, "decompiled": 2, "failed": 2})
        self.assertEqual((counts["c_blocks"], counts["c_bodies"]), (4, 2))
        # One failure is Kuna's per-function budget, the other is not.
        self.assertEqual(counts["budget_stops"], 1)
        self.assertNotIn("timeouts", counts)


if __name__ == "__main__":
    unittest.main()
