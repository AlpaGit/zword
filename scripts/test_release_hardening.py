"""Unit tests for the bench-switch check of scripts/release_hardening.py (synthetic input)."""

from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_hardening import BENCH_SWITCH_MARKER, inspect  # noqa: E402


def hardened_pe():
    """The headers of a PE32+ image with ASLR, high-entropy ASLR, DEP and relocations."""
    pe_offset = 0x40
    optional = pe_offset + 24
    data = bytearray(optional + 240)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, pe_offset)
    data[pe_offset:pe_offset + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, pe_offset + 4, 0x8664, 0, 0, 0, 0, 240, 0x0022)
    struct.pack_into("<H", data, optional, 0x20B)
    struct.pack_into("<H", data, optional + 70, 0x0020 | 0x0040 | 0x0100)
    struct.pack_into("<I", data, optional + 108, 16)
    struct.pack_into("<II", data, optional + 112 + 8 * 5, 0x1000, 0x10)
    return bytes(data)


class BenchSwitchTests(unittest.TestCase):
    def check(self, data, **options):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "zword.exe"
            path.write_bytes(data)
            return inspect(path, **options)

    def test_executable_without_switch_names_passes(self):
        facts, failures = self.check(hardened_pe())
        self.assertIs(facts["no_bench_switches"], True)
        self.assertIn("no_bench_switches", facts["required"])
        self.assertEqual(failures, [])

    def test_executable_with_a_switch_name_fails(self):
        data = hardened_pe() + BENCH_SWITCH_MARKER + b"AUTO_CAPSULE_STORE\0"
        facts, failures = self.check(data)
        self.assertIs(facts["no_bench_switches"], False)
        self.assertEqual(failures, ["no_bench_switches"])

    def test_benchmark_build_passes_only_when_allowed(self):
        data = hardened_pe() + BENCH_SWITCH_MARKER + b"AUTO_CAPSULE_STORE\0"
        facts, failures = self.check(data, allow_bench_switches=True)
        self.assertIs(facts["no_bench_switches"], False)
        self.assertNotIn("no_bench_switches", facts["required"])
        self.assertEqual(failures, [])


if __name__ == "__main__":
    unittest.main()
