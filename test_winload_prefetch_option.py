"""Test winload's file-level verify_prefetchw option on synthetic PE data.

Run: python -m unittest -v test_winload_prefetch_option
CI-filter and boot-option patching are disabled in these tests. The real file
wrapper, byte wrapper and checksum helper run without Windows images or VMs.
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
from src.patchers import winload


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


class WinloadPrefetchOptionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)
        self.src, self.dst = self.root / "input.exe", self.root / "output.exe"
        self.original = synthetic_pe()
        self.src.write_bytes(self.original)
        self.stdout = io.StringIO()

    def check_output(self, path):
        output = path.read_bytes()
        with pefile.PE(data=output) as image:
            self.assertTrue(image.verify_checksum())
        self.assertEqual(len(output), len(self.original))
        changed = {i for i, (a, b) in enumerate(zip(self.original, output)) if a != b}
        self.assertTrue(changed)
        self.assertLessEqual(changed, set(range(0xD8, 0xDC)))

    def run_option(self, expected, **options):
        self.assertFalse(hasattr(winload, "verify_prefetchw"))
        with mock.patch.object(winload, "neutralize_prefetchw", return_value=[]) as prefetch, \
             contextlib.redirect_stdout(self.stdout):
            result = winload.patch_winload_file(
                str(self.src), str(self.dst), patch_ci_filter=False,
                patch_boot_options=False, **options)
        self.assertTrue(result)
        prefetch.assert_called_once_with(bytearray(self.original), verify=expected)
        self.assertIs(type(prefetch.call_args.kwargs["verify"]), bool)
        self.check_output(self.dst)
        self.assertEqual(self.src.read_bytes(), self.original)

    def test_default_is_false_without_module_global(self):
        self.run_option(False)

    def test_explicit_true_is_forwarded(self):
        self.run_option(True, verify_prefetchw=True)

    def test_explicit_false_is_forwarded(self):
        self.run_option(False, verify_prefetchw=False)

    def test_existing_four_positional_arguments_still_work(self):
        with mock.patch.object(winload, "neutralize_prefetchw", return_value=[]) as prefetch, \
             contextlib.redirect_stdout(self.stdout):
            self.assertTrue(winload.patch_winload_file(str(self.src), str(self.dst), False, False))
        prefetch.assert_called_once_with(bytearray(self.original), verify=False)
        self.check_output(self.dst)

    def test_parameter_takes_precedence_over_module_global(self):
        with mock.patch.object(winload, "verify_prefetchw", False, create=True), \
             mock.patch.object(winload, "neutralize_prefetchw", return_value=[]) as prefetch, \
             contextlib.redirect_stdout(self.stdout):
            self.assertTrue(winload.patch_winload_file(
                str(self.src), str(self.dst), False, False, verify_prefetchw=True))
        prefetch.assert_called_once_with(bytearray(self.original), verify=True)

    def cli_option(self, option, expected):
        argv = ["winpopbit.py", "patch", "winload", "-i", str(self.src),
                "-o", str(self.dst), "-O", "patch_ci_filter=false",
                "-O", "patch_boot_options=false"]
        if option is not None:
            argv += ["-O", "verify_prefetchw=" + option]
        with mock.patch.object(sys, "argv", argv), \
             mock.patch.object(winload, "neutralize_prefetchw", return_value=[]) as prefetch, \
             contextlib.redirect_stdout(self.stdout), \
             self.assertRaises(SystemExit) as result:
            winpopbit.main()
        self.assertEqual(result.exception.code, 0)
        prefetch.assert_called_once_with(bytearray(self.original), verify=expected)
        self.check_output(self.dst)

    def test_cli_default(self):
        self.cli_option(None, False)

    def test_cli_true(self):
        self.cli_option("true", True)

    def test_cli_false(self):
        self.cli_option("false", False)

    def test_checksum_failure_remains_failure(self):
        with mock.patch.object(winload, "neutralize_prefetchw", return_value=[]), \
             mock.patch.object(winload, "fix_pe_checksum", return_value=False), \
             contextlib.redirect_stdout(self.stdout):
            self.assertFalse(winload.patch_winload_file(
                str(self.src), str(self.dst), False, False, verify_prefetchw=True))
        self.assertIn("[-] Failed to update PE checksum for output:", self.stdout.getvalue())
        self.assertNotIn("[+] Written", self.stdout.getvalue())
        self.assertFalse(self.dst.exists())
        self.assertEqual(self.src.read_bytes(), self.original)

    def test_missing_input_does_not_start_processing(self):
        with mock.patch.object(winload, "neutralize_prefetchw") as prefetch, \
             mock.patch.object(winload, "fix_pe_checksum") as checksum, \
             contextlib.redirect_stdout(self.stdout):
            self.assertFalse(winload.patch_winload_file(
                str(self.root / "absent.exe"), str(self.dst), verify_prefetchw=True))
        prefetch.assert_not_called()
        checksum.assert_not_called()
        self.assertFalse(self.dst.exists())

    def test_default_in_place_output(self):
        with mock.patch.object(winload, "neutralize_prefetchw", return_value=[]) as prefetch, \
             contextlib.redirect_stdout(self.stdout):
            self.assertTrue(winload.patch_winload_file(
                str(self.src), patch_ci_filter=False, patch_boot_options=False))
        prefetch.assert_called_once_with(bytearray(self.original), verify=False)
        self.check_output(self.src)

    def test_real_prefetch_helper_on_image_without_prefetch_instructions(self):
        with contextlib.redirect_stdout(self.stdout):
            self.assertTrue(winload.patch_winload_file(
                str(self.src), str(self.dst), False, False, verify_prefetchw=True))
        self.check_output(self.dst)
        self.assertEqual(self.src.read_bytes(), self.original)


if __name__ == "__main__":
    unittest.main()
