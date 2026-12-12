"""Check input-read error handling before any patching or staging begins."""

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
from src.patchers import hal_nx, kernel_nx, kernel_sse42, provtool, winload, winload_nx


CASES = (
    (kernel_sse42, "kernel_sse42", "patch_kernel_file", "patch_kernel_bytes"),
    (kernel_nx, "kernel_nx", "patch_kernel_nx_file", "patch_kernel_nx_bytes"),
    (hal_nx, "hal_nx", "patch_hal_nx_file", "patch_hal_nx_bytes"),
    (winload, "winload", "patch_winload_file", "patch_winload_bytes"),
    (winload_nx, "winload_nx", "patch_winload_nx_file", "patch_winload_nx_bytes"),
    (provtool, "provtool_exit", "patch_provtool_file", "patch_provtool_bytes"),
)


class FailingReader:
    def __init__(self, stream, error):
        self.stream, self.error, self.close_count = stream, error, 0

    def read(self):
        self.stream.read(1)
        raise self.error

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close_count += 1
        self.stream.close()


class PatchersInputReadTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)
        self.src, self.dst = self.root / "input.bin", self.root / "output.bin"
        self.original, self.previous = b"original\0\xffinput", b"existing output"
        self.src.write_bytes(self.original)
        self.dst.write_bytes(self.previous)
        self.payload = b"patched fixture"
        self.stdout, self.readers = io.StringIO(), []

    @contextlib.contextmanager
    def fixture(self, case):
        module, _, wrapper_name, engine_name = case
        with mock.patch.object(module, "validate_pe_input", return_value=True) as validation, \
             mock.patch.object(module, engine_name, return_value=(bytearray(self.payload), True)) as engine, \
             mock.patch.object(module, "write_staged_output", return_value=True) as publish, \
             mock.patch.object(module, "fix_pe_checksum") as checksum, \
             contextlib.redirect_stdout(self.stdout):
            self.validation = validation
            yield getattr(module, wrapper_name), engine, publish, checksum

    def assert_preserved(self):
        self.assertEqual(self.src.read_bytes(), self.original)
        self.assertEqual(self.dst.read_bytes(), self.previous)
        self.assertEqual(list(self.root.glob(".winpopbit-*")), [])
        for reader in self.readers:
            self.assertTrue(reader.stream.closed)
            self.assertEqual(reader.close_count, 1)

    def assert_no_work(self, engine, publish, checksum):
        self.validation.assert_not_called()
        engine.assert_not_called()
        publish.assert_not_called()
        checksum.assert_not_called()
        self.assertNotIn("[+] Written", self.stdout.getvalue())

    def failing_reader(self, error):
        reader = FailingReader(builtins.open(self.src, "rb"), error)
        self.addCleanup(reader.stream.close)
        self.readers.append(reader)
        return reader

    def directory(self, case):
        with self.fixture(case) as (wrapper, engine, publish, checksum):
            self.assertFalse(wrapper(str(self.root), str(self.dst)))
            self.assert_no_work(engine, publish, checksum)
        self.assertIn("Failed to read input file", self.stdout.getvalue())
        self.assertIn(str(self.root), self.stdout.getvalue())
        self.assert_preserved()

    def open_error(self, case, error):
        with self.fixture(case) as (wrapper, engine, publish, checksum), \
             mock.patch.object(case[0], "open", side_effect=error, create=True) as opening:
            self.assertFalse(wrapper(str(self.src), str(self.dst)))
            opening.assert_called_once_with(str(self.src), "rb")
            self.assert_no_work(engine, publish, checksum)
        self.assertIn("Failed to read input file", self.stdout.getvalue())
        self.assertIn(str(self.src), self.stdout.getvalue())
        self.assert_preserved()

    def permission_denied(self, case):
        self.open_error(case, PermissionError("simulated access denied"))

    def file_disappeared(self, case):
        self.open_error(case, FileNotFoundError("simulated removal after exists check"))

    def read_error(self, case, in_place=False):
        reader = self.failing_reader(OSError("simulated input read failure"))
        with self.fixture(case) as (wrapper, engine, publish, checksum), \
             mock.patch.object(case[0], "open", return_value=reader, create=True):
            result = wrapper(str(self.src)) if in_place else wrapper(str(self.src), str(self.dst))
            self.assertFalse(result)
            self.assert_no_work(engine, publish, checksum)
        self.assertIn("Failed to read input file", self.stdout.getvalue())
        self.assert_preserved()

    def read_failure(self, case):
        self.read_error(case)

    def read_failure_in_place(self, case):
        self.read_error(case, in_place=True)

    def propagated_read_error(self, case, error):
        reader = self.failing_reader(error)
        with self.fixture(case) as (wrapper, engine, publish, checksum), \
             mock.patch.object(case[0], "open", return_value=reader, create=True):
            with self.assertRaises(type(error)):
                wrapper(str(self.src), str(self.dst))
            self.assert_no_work(engine, publish, checksum)
        self.assertNotIn("Failed to read input file", self.stdout.getvalue())
        self.assert_preserved()

    def unexpected_read_error(self, case):
        self.propagated_read_error(case, RuntimeError("simulated programming error"))

    def read_interruption(self, case):
        self.propagated_read_error(case, KeyboardInterrupt("simulated interruption"))

    def missing_input_unchanged(self, case):
        missing = self.root / "absent.bin"
        with self.fixture(case) as (wrapper, engine, publish, checksum):
            self.assertFalse(wrapper(str(missing), str(self.dst)))
            self.assert_no_work(engine, publish, checksum)
        self.assertIn("file not found", self.stdout.getvalue())
        self.assert_preserved()

    def success_binary(self, case):
        with self.fixture(case) as (wrapper, engine, publish, checksum):
            self.assertTrue(wrapper(str(self.src), str(self.dst)))
            self.validation.assert_called_once_with(bytearray(self.original), str(self.src), patcher=case[1])
            self.assertEqual(engine.call_args.args[0], bytearray(self.original))
            publish.assert_called_once_with(bytearray(self.payload), str(self.dst), checksum)
            checksum.assert_not_called()
        # Publication is controlled in this forwarding-only test.
        self.assert_preserved()

    def cli_permission_denied(self, case):
        argv = ["winpopbit.py", "patch", case[1], "-i", str(self.src), "-o", str(self.dst)]
        with self.fixture(case) as (_, engine, publish, checksum), \
             mock.patch.object(sys, "argv", argv), \
             mock.patch.object(case[0], "open", side_effect=PermissionError("denied"), create=True), \
             self.assertRaises(SystemExit) as result:
            winpopbit.main()
        self.assertEqual(result.exception.code, 1)
        self.assert_no_work(engine, publish, checksum)
        self.assert_preserved()

    def real_cli_directory(self, case):
        script = pathlib.Path(case[0].__file__).resolve().parents[2] / "winpopbit.py"
        result = subprocess.run([sys.executable, str(script), "patch", case[1], "-i", str(self.root), "-o", str(self.dst)],
                                cwd=script.parent, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("Traceback", result.stderr)
        self.assertIn("Failed to read input file", result.stdout)
        self.assert_preserved()

    def engine_error_not_misclassified(self, case):
        with self.fixture(case) as (wrapper, engine, publish, checksum):
            engine.side_effect = OSError("simulated engine error")
            if case[0] is provtool:
                self.assertFalse(wrapper(str(self.src), str(self.dst)))
                self.assertIn("Error patching provtool", self.stdout.getvalue())
            else:
                with self.assertRaisesRegex(OSError, "engine error"):
                    wrapper(str(self.src), str(self.dst))
            publish.assert_not_called()
            checksum.assert_not_called()
        self.assertNotIn("Failed to read input file", self.stdout.getvalue())
        self.assert_preserved()


def make_test(case, scenario):
    def test(self):
        getattr(self, scenario)(case)
    return test


for case in CASES:
    for scenario in ("directory", "permission_denied", "file_disappeared", "read_failure",
                     "read_failure_in_place", "unexpected_read_error", "read_interruption",
                     "missing_input_unchanged", "success_binary", "cli_permission_denied",
                     "real_cli_directory", "engine_error_not_misclassified"):
        setattr(PatchersInputReadTests, "test_" + case[1] + "_" + scenario, make_test(case, scenario))


if __name__ == "__main__":
    unittest.main()
