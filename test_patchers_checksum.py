"""Checksum-result tests for six file wrappers, using controlled patch engines.

Run: python -m unittest -v test_patchers_checksum
Only synthetic PE data is written; generated images are never executed.

The checksum is updated on a sibling candidate before publishing output.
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
from src.patchers import hal_nx, kernel_nx, kernel_sse42, provtool, winload, winload_nx


CASES = (
    (kernel_sse42, "kernel_sse42", "patch_kernel_file", "patch_kernel_bytes"),
    (kernel_nx, "kernel_nx", "patch_kernel_nx_file", "patch_kernel_nx_bytes"),
    (hal_nx, "hal_nx", "patch_hal_nx_file", "patch_hal_nx_bytes"),
    (winload, "winload", "patch_winload_file", "patch_winload_bytes"),
    (winload_nx, "winload_nx", "patch_winload_nx_file", "patch_winload_nx_bytes"),
    (provtool, "provtool_exit", "patch_provtool_file", "patch_provtool_bytes"),
)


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


class PatchersChecksumTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = pathlib.Path(temporary.name)
        self.src, self.dst = self.root / "input.exe", self.root / "output.exe"
        self.src.write_bytes(b"synthetic input")
        self.payload = b"synthetic patched output"
        self.stdout = io.StringIO()

    @contextlib.contextmanager
    def fixture(self, case):
        module, _, wrapper_name, engine_name = case
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(module, "validate_pe_input", return_value=True))
            engine = stack.enter_context(mock.patch.object(
                module, engine_name,
                side_effect=lambda *args, **kwargs: (bytearray(self.payload), True)))
            stack.enter_context(contextlib.redirect_stdout(self.stdout))
            yield module, getattr(module, wrapper_name), engine

    def assert_candidate_checked(self, checksum, destination):
        checksum.assert_called_once()
        candidate = pathlib.Path(checksum.call_args.args[0])
        self.assertEqual(candidate.parent, self.root)
        self.assertNotEqual(candidate, destination)
        self.assertFalse(candidate.exists())
        self.assertEqual(list(self.root.glob(".winpopbit-*")), [])

    def failed_checksum(self, case):
        with self.fixture(case) as (module, wrapper, engine):
            def checksum(path):
                self.assertEqual(pathlib.Path(path).read_bytes(), self.payload)
                return False

            with mock.patch.object(module, "fix_pe_checksum", side_effect=checksum) as check:
                self.assertFalse(wrapper(str(self.src), str(self.dst)))
            self.assert_candidate_checked(check, self.dst)
            engine.assert_called_once()
        text = self.stdout.getvalue()
        self.assertIn("[-] Failed to update PE checksum for output:", text)
        self.assertIn(str(self.dst), text)
        self.assertNotIn("[+] Written patched binary", text)
        self.assertNotIn("Checksum successfully", text)
        self.assertFalse(self.dst.exists())
        self.assertEqual(self.src.read_bytes(), b"synthetic input")

    def successful_real_checksum(self, case):
        self.payload = synthetic_pe()
        with pefile.PE(data=self.payload) as before:
            self.assertFalse(before.verify_checksum())
        with self.fixture(case) as (_, wrapper, engine):
            self.assertTrue(wrapper(str(self.src), str(self.dst)))
            engine.assert_called_once()
        output = self.dst.read_bytes()
        with pefile.PE(data=output) as after:
            self.assertTrue(after.verify_checksum())
        self.assertEqual(len(output), len(self.payload))
        changed = {i for i, (a, b) in enumerate(zip(self.payload, output)) if a != b}
        self.assertTrue(changed)
        self.assertLessEqual(changed, set(range(0xD8, 0xDC)))
        self.assertIn("[+] Written patched binary", self.stdout.getvalue())
        self.assertIn("Checksum successfully", self.stdout.getvalue())
        self.assertEqual(self.src.read_bytes(), b"synthetic input")

    def implicit_in_place_failure(self, case):
        with self.fixture(case) as (module, wrapper, _):
            with mock.patch.object(module, "fix_pe_checksum", return_value=False) as check:
                self.assertFalse(wrapper(str(self.src)))
            self.assert_candidate_checked(check, self.src)
        self.assertEqual(self.src.read_bytes(), b"synthetic input")
        self.assertNotIn("[+] Written patched binary", self.stdout.getvalue())

    def cli_exit_codes(self, case):
        for checksum_ok, expected in ((False, 1), (True, 0)):
            with self.subTest(checksum_ok=checksum_ok):
                argv = ["winpopbit.py", "patch", case[1],
                        "-i", str(self.src), "-o", str(self.dst)]
                with self.fixture(case) as (module, _, _):
                    with mock.patch.object(sys, "argv", argv), \
                         mock.patch.object(module, "fix_pe_checksum", return_value=checksum_ok), \
                         self.assertRaises(SystemExit) as exit_result:
                        winpopbit.main()
                self.assertEqual(exit_result.exception.code, expected)

    def missing_input(self, case):
        absent = self.root / "absent.exe"
        with self.fixture(case) as (module, wrapper, engine):
            with mock.patch.object(module, "fix_pe_checksum") as check:
                self.assertFalse(wrapper(str(absent), str(self.dst)))
            check.assert_not_called()
            engine.assert_not_called()
        self.assertFalse(self.dst.exists())

    def real_checksum_failure(self, case):
        with self.fixture(case) as (_, wrapper, _):
            self.assertFalse(wrapper(str(self.src), str(self.dst)))
        self.assertIn("[-] Failed to update PE checksum for output:", self.stdout.getvalue())
        self.assertNotIn("[+] Written patched binary", self.stdout.getvalue())
        self.assertFalse(self.dst.exists())

def make_test(case, scenario):
    def test(self):
        getattr(self, scenario)(case)
    return test


for case in CASES:
    for scenario in ("failed_checksum", "successful_real_checksum", "implicit_in_place_failure",
                     "cli_exit_codes", "missing_input", "real_checksum_failure"):
        setattr(PatchersChecksumTests, "test_" + case[1] + "_" + scenario,
                make_test(case, scenario))


if __name__ == "__main__":
    unittest.main()
