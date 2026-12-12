"""Test input-read errors before patching, output creation or checksumming.

Run: python -m unittest -v test_kernel_input_read
Only test-owned temporary files are used. The successful patch engine and
checksum results are controlled; missing-path CLI tests run real subprocesses.
"""

import builtins
import contextlib
import io
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import winpopbit
from src.patchers import kernel_cx16


class FailingReader:
    def __init__(self, stream, error):
        self.stream = stream
        self.error = error
        self.close_count = 0

    def read(self):
        self.stream.read(1)
        raise self.error

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close_count += 1
        self.stream.close()


class KernelInputReadTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)
        self.src, self.dst = self.root / "input.bin", self.root / "output.bin"
        self.original = b"synthetic\0\xffinput"
        self.src.write_bytes(self.original)
        self.payload = b"synthetic patched output"
        validation = mock.patch.object(kernel_cx16, "validate_pe_input", return_value=True)
        self.validation = validation.start()
        self.addCleanup(validation.stop)
        report = dict(lahf_emulation_status="installed", lahf_emulation_reason="test fixture",
                      cpuid_table_patched=False, lax_table_patched=False,
                      prefetchw_sites=0, cx16_sites_patched=0)
        engine = mock.patch.object(kernel_cx16, "patch_kernel_cx16_bytes",
                                   return_value=(bytearray(self.payload), report))
        self.engine = engine.start()
        self.addCleanup(engine.stop)
        checksum = mock.patch.object(kernel_cx16, "fix_pe_checksum", return_value=True)
        self.checksum = checksum.start()
        self.addCleanup(checksum.stop)
        self.stdout = io.StringIO()

    def call_wrapper(self, src=None, dst=None, **options):
        with contextlib.redirect_stdout(self.stdout):
            return kernel_cx16.patch_kernel_cx16_file(
                str(src or self.src), str(dst or self.dst), **options)

    def assert_read_failure(self, path):
        self.validation.assert_not_called()
        self.engine.assert_not_called()
        self.checksum.assert_not_called()
        self.assertIn("[-] Failed to read input file", self.stdout.getvalue())
        self.assertIn(str(path), self.stdout.getvalue())
        self.assertNotIn("[+] Written:", self.stdout.getvalue())

    def failing_reader(self, error=None):
        reader = FailingReader(builtins.open(self.src, "rb"),
                               error or OSError("simulated input read failure"))
        self.addCleanup(reader.stream.close)
        return reader

    def test_missing_input_returns_false(self):
        missing = self.root / "absent.bin"
        self.assertFalse(self.call_wrapper(src=missing))
        self.assert_read_failure(missing)
        self.assertFalse(self.dst.exists())

    def test_directory_input_returns_false(self):
        self.assertFalse(self.call_wrapper(src=self.root))
        self.assert_read_failure(self.root)
        self.assertFalse(self.dst.exists())
        self.assertTrue(self.root.is_dir())

    def test_permission_denied_while_opening_returns_false(self):
        with mock.patch.object(kernel_cx16, "open", side_effect=PermissionError("access denied"), create=True) as opening:
            self.assertFalse(self.call_wrapper())
        opening.assert_called_once_with(str(self.src), "rb")
        self.assert_read_failure(self.src)
        self.assertFalse(self.dst.exists())
        self.assertEqual(self.src.read_bytes(), self.original)

    def test_mid_read_error_closes_input_and_returns_false(self):
        reader = self.failing_reader()
        with mock.patch.object(kernel_cx16, "open", return_value=reader, create=True) as opening:
            self.assertFalse(self.call_wrapper())
        opening.assert_called_once_with(str(self.src), "rb")
        self.assert_read_failure(self.src)
        self.assertTrue(reader.stream.closed)
        self.assertEqual(reader.close_count, 1)
        self.assertFalse(self.dst.exists())

    def test_read_failure_preserves_existing_output(self):
        self.dst.write_bytes(b"existing output sentinel")
        reader = self.failing_reader()
        with mock.patch.object(kernel_cx16, "open", return_value=reader, create=True) as opening:
            self.assertFalse(self.call_wrapper())
        opening.assert_called_once_with(str(self.src), "rb")
        self.assert_read_failure(self.src)
        self.assertEqual(self.dst.read_bytes(), b"existing output sentinel")
        self.assertEqual(self.src.read_bytes(), self.original)
        self.assertTrue(reader.stream.closed)

    def test_in_place_read_failure_preserves_input(self):
        reader = self.failing_reader()
        with mock.patch.object(kernel_cx16, "open", return_value=reader, create=True) as opening:
            self.assertFalse(self.call_wrapper(dst=self.src))
        opening.assert_called_once_with(str(self.src), "rb")
        self.assert_read_failure(self.src)
        self.assertEqual(self.src.read_bytes(), self.original)
        self.assertTrue(reader.stream.closed)

    def test_unexpected_non_os_error_is_not_suppressed(self):
        reader = self.failing_reader(RuntimeError("simulated programming error"))
        with mock.patch.object(kernel_cx16, "open", return_value=reader, create=True):
            with self.assertRaisesRegex(RuntimeError, "programming error"):
                self.call_wrapper()
        self.engine.assert_not_called()
        self.checksum.assert_not_called()
        self.assertTrue(reader.stream.closed)
        self.assertFalse(self.dst.exists())

    def test_success_preserves_binary_input_and_options(self):
        self.assertTrue(self.call_wrapper(verbose=False))
        self.engine.assert_called_once_with(bytearray(self.original), exe_path=str(self.src), verbose=False)
        self.checksum.assert_called_once()
        candidate = pathlib.Path(self.checksum.call_args.args[0])
        self.assertEqual(candidate.parent, self.root)
        self.assertNotEqual(candidate, self.dst)
        self.assertFalse(candidate.exists())
        self.assertEqual(self.src.read_bytes(), self.original)
        self.assertEqual(self.dst.read_bytes(), self.payload)
        self.assertIn("[+] Written:", self.stdout.getvalue())

    def test_real_cli_missing_and_directory_exit_one_without_traceback(self):
        script = pathlib.Path(kernel_cx16.__file__).resolve().parents[2] / "winpopbit.py"
        for path in (self.root / "absent.bin", self.root):
            with self.subTest(path=path):
                result = subprocess.run(
                    [sys.executable, str(script), "patch", "kernel_cx16",
                     "-i", str(path), "-o", str(self.dst)],
                    cwd=script.parent, capture_output=True, text=True)
                self.assertEqual(result.returncode, 1)
                self.assertNotIn("Traceback", result.stderr)
                self.assertIn("[-] Failed to read input file", result.stdout)
                self.assertIn(str(path), result.stdout)
                self.assertFalse(self.dst.exists())

    def test_cli_permission_denied_exits_one(self):
        argv = ["winpopbit.py", "patch", "kernel_cx16", "-i", str(self.src), "-o", str(self.dst)]
        with mock.patch.object(sys, "argv", argv), \
             mock.patch.object(kernel_cx16, "open", side_effect=PermissionError("access denied"), create=True), \
             contextlib.redirect_stdout(self.stdout), \
             self.assertRaises(SystemExit) as result:
            winpopbit.main()
        self.assertEqual(result.exception.code, 1)
        self.assert_read_failure(self.src)
        self.assertFalse(self.dst.exists())


if __name__ == "__main__":
    unittest.main()
