"""Checksum-result regression tests; no Windows images or VM required.

Run: python -m unittest -v test_kernel_checksum
The patch engine is isolated with a controlled report. Real checksum tests use
synthetic PE data, and none of the generated files are executed.
"""

import contextlib
import io
import pathlib
import struct
import sys
import tempfile
import unittest
from unittest import mock

import pefile

import winpopbit
from src.patchers import kernel_cx16


def synthetic_pe():
    data = bytearray(0x400)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    opt = 0x98
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<II", data, opt + 16, 0x1000, 0x1000)
    struct.pack_into("<Q", data, opt + 24, 0x140000000)
    struct.pack_into("<II", data, opt + 32, 0x1000, 0x200)
    struct.pack_into("<II", data, opt + 56, 0x2000, 0x200)
    struct.pack_into("<H", data, opt + 68, 3)
    struct.pack_into("<I", data, opt + 108, 16)
    section = opt + 0xF0
    data[section:section + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", data, section + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", data, section + 36, 0x60000020)
    data[0x200:] = b"\x90" * 0x200
    return bytes(data)


class KernelChecksumTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = pathlib.Path(temporary.name)
        self.src = self.root / "input.exe"
        self.dst = self.root / "output.exe"
        self.src.write_bytes(b"synthetic input")
        self.payload = b"synthetic patched output"
        validation = mock.patch.object(kernel_cx16, "validate_pe_input", return_value=True)
        validation.start()
        self.addCleanup(validation.stop)
        self.report = dict(
            cpuid_table_patched=True, lax_table_patched=False,
            prefetchw_sites=0, cx16_sites_patched=0,
            lahf_emulation_status="installed", lahf_emulation_reason="test fixture",
        )
        engine = mock.patch.object(kernel_cx16, "patch_kernel_cx16_bytes",
                                   side_effect=self.engine)
        self.engine_mock = engine.start()
        self.addCleanup(engine.stop)
        self.stdout = io.StringIO()

    def engine(self, data, **kwargs):
        return bytearray(self.payload), dict(self.report)

    def patch_file(self, output=None):
        with contextlib.redirect_stdout(self.stdout):
            return kernel_cx16.patch_kernel_cx16_file(
                str(self.src), str(output or self.dst))

    def test_failed_checksum_overrides_each_secondary_success(self):
        keys = ("cpuid_table_patched", "lax_table_patched",
                "prefetchw_sites", "cx16_sites_patched")
        for active in keys:
            with self.subTest(active=active):
                self.report.update({key: int(key == active) for key in keys})
                with mock.patch.object(kernel_cx16, "fix_pe_checksum", return_value=False) as checksum:
                    self.assertFalse(self.patch_file())
                checksum.assert_called_once()
                candidate = pathlib.Path(checksum.call_args.args[0])
                self.assertEqual(candidate.parent, self.root)
                self.assertNotEqual(candidate, self.dst)
                self.assertFalse(candidate.exists())

    def test_failure_identifies_output_without_success_message(self):
        with mock.patch.object(kernel_cx16, "fix_pe_checksum", return_value=False):
            self.assertFalse(self.patch_file())
        text = self.stdout.getvalue()
        self.assertIn("[-] Failed to update PE checksum for output:", text)
        self.assertIn(str(self.dst), text)
        self.assertNotIn("[+] Written:", text)
        self.assertFalse(self.dst.exists())
        self.assertEqual(self.src.read_bytes(), b"synthetic input")

    def test_in_place_checksum_failure_preserves_input(self):
        with mock.patch.object(kernel_cx16, "fix_pe_checksum", return_value=False):
            self.assertFalse(self.patch_file(output=self.src))
        self.assertEqual(self.src.read_bytes(), b"synthetic input")
        self.assertNotIn("[+] Written:", self.stdout.getvalue())

    def test_successful_checksum_preserves_existing_patch_result(self):
        for patched in (True, False):
            with self.subTest(patched=patched):
                self.report.update(cpuid_table_patched=patched,
                                   lahf_emulation_status="installed" if patched else "failed")
                with mock.patch.object(kernel_cx16, "fix_pe_checksum", return_value=True):
                    self.assertIs(self.patch_file(), patched)
        self.assertIn("[+] Written:", self.stdout.getvalue())

    def test_checksum_runs_after_output_is_written(self):
        def checksum(path):
            self.assertEqual(pathlib.Path(path).read_bytes(), self.payload)
            return True

        with mock.patch.object(kernel_cx16, "fix_pe_checksum", side_effect=checksum) as check:
            self.assertTrue(self.patch_file())
        check.assert_called_once()
        candidate = pathlib.Path(check.call_args.args[0])
        self.assertEqual(candidate.parent, self.root)
        self.assertNotEqual(candidate, self.dst)
        self.assertFalse(candidate.exists())

    def test_real_checksum_updates_only_checksum_field(self):
        self.payload = synthetic_pe()
        with pefile.PE(data=self.payload) as before:
            self.assertFalse(before.verify_checksum())
        self.assertTrue(self.patch_file())
        with pefile.PE(str(self.dst)) as after:
            self.assertTrue(after.verify_checksum())
        output = self.dst.read_bytes()
        self.assertEqual(len(output), len(self.payload))
        changed = {i for i, (a, b) in enumerate(zip(self.payload, output)) if a != b}
        self.assertTrue(changed)
        self.assertLessEqual(changed, set(range(0xD8, 0xDC)))

    def test_real_checksum_failure_is_propagated(self):
        self.assertFalse(self.patch_file())
        self.assertIn("[-] Failed to update PE checksum for output:", self.stdout.getvalue())
        self.assertNotIn("[+] Written:", self.stdout.getvalue())
        self.assertFalse(self.dst.exists())

    def test_cli_exit_code_tracks_checksum_result(self):
        for checksum_ok, expected in ((False, 1), (True, 0)):
            with self.subTest(checksum_ok=checksum_ok):
                argv = ["winpopbit.py", "patch", "kernel_cx16",
                        "-i", str(self.src), "-o", str(self.dst)]
                with mock.patch.object(sys, "argv", argv), \
                     mock.patch.object(kernel_cx16, "fix_pe_checksum", return_value=checksum_ok), \
                     contextlib.redirect_stdout(self.stdout), \
                     self.assertRaises(SystemExit) as exit_result:
                    winpopbit.main()
                self.assertEqual(exit_result.exception.code, expected)
        self.engine_mock.assert_called()


if __name__ == "__main__":
    unittest.main()
