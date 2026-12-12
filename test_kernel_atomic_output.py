"""Test staged kernel output using test-owned files; no generated image runs."""

import contextlib
import errno
import io
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import pefile

import winpopbit
from src.patchers import kernel_cx16
from src.patchers import _atomic_output as atomic
from src.patchers.pe import fix_pe_checksum as real_checksum
from test_patchers_checksum import synthetic_pe


REAL_TEMPORARY = tempfile.NamedTemporaryFile
REAL_UNLINK = os.unlink


class ControlledTemporary:
    def __init__(self, file, error=None, short=False, close_error=None):
        self.file, self.error, self.short, self.close_error = file, error, short, close_error
        self.close_count = 0

    def __getattr__(self, name):
        return getattr(self.file, name)

    def write(self, data):
        if self.error is not None or self.short:
            self.file.write(bytes(data)[:5])
            if self.error is not None:
                raise self.error
            return 5
        return self.file.write(data)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close_count += 1
        self.file.close()
        if self.close_error is not None:
            raise self.close_error


class KernelAtomicOutputTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)
        self.src, self.dst = self.root / "input.bin", self.root / "output.bin"
        self.original = b"synthetic\0\xffinput"
        self.src.write_bytes(self.original)
        self.payload = b"complete\0\xffcandidate"
        validation = mock.patch.object(kernel_cx16, "validate_pe_input", return_value=True)
        validation.start()
        self.addCleanup(validation.stop)
        self.report = dict(lahf_emulation_status="installed", lahf_emulation_reason="fixture",
                           cpuid_table_patched=False, lax_table_patched=False,
                           prefetchw_sites=0, cx16_sites_patched=0)
        engine = mock.patch.object(kernel_cx16, "patch_kernel_cx16_bytes",
                                   return_value=(bytearray(self.payload), self.report))
        self.engine = engine.start()
        self.addCleanup(engine.stop)
        checksum = mock.patch.object(kernel_cx16, "fix_pe_checksum", side_effect=self.check_candidate)
        self.checksum = checksum.start()
        self.addCleanup(checksum.stop)
        self.stdout = io.StringIO()
        self.candidates, self.writers = [], []

    def check_candidate(self, path):
        candidate = pathlib.Path(path)
        self.assertEqual(candidate.parent, self.root)
        self.assertNotIn(candidate, (self.src, self.dst))
        self.assertEqual(candidate.read_bytes(), self.payload)
        self.candidates.append(candidate)
        return True

    def call_wrapper(self, output=None):
        with contextlib.redirect_stdout(self.stdout):
            return kernel_cx16.patch_kernel_cx16_file(str(self.src), str(output or self.dst))

    def destination(self):
        self.dst.write_bytes(b"previous destination")
        return self.dst.read_bytes()

    def assert_clean(self):
        self.assertEqual(list(self.root.glob(".winpopbit-*")), [])

    def temporary_factory(self, **faults):
        def create(*args, **kwargs):
            self.assertEqual(pathlib.Path(kwargs["dir"]), self.root)
            self.assertFalse(kwargs["delete"])
            writer = ControlledTemporary(REAL_TEMPORARY(*args, **kwargs), **faults)
            self.addCleanup(writer.file.close)
            self.writers.append(writer)
            return writer
        return create

    def fail_write(self, output=None, **faults):
        with mock.patch.object(atomic.tempfile, "NamedTemporaryFile", side_effect=self.temporary_factory(**faults)):
            self.assertFalse(self.call_wrapper(output))
        self.checksum.assert_not_called()
        self.assertEqual(len(self.writers), 1)
        self.assertTrue(self.writers[0].file.closed)
        self.assertEqual(self.writers[0].close_count, 1)
        self.assertIn("Failed to write output file", self.stdout.getvalue())
        self.assertNotIn("[+] Written:", self.stdout.getvalue())
        self.assert_clean()

    def test_missing_parent_is_reported_without_output(self):
        output = self.root / "absent" / "output.bin"
        self.assertFalse(self.call_wrapper(output))
        self.checksum.assert_not_called()
        self.assertFalse(output.exists())
        self.assertEqual(self.src.read_bytes(), self.original)

    def test_directory_is_rejected_before_staging(self):
        self.assertFalse(self.call_wrapper(self.root))
        self.checksum.assert_not_called()
        self.assertTrue(self.root.is_dir())
        self.assert_clean()

    def test_temporary_creation_denied_preserves_destination(self):
        before = self.destination()
        with mock.patch.object(atomic.tempfile, "NamedTemporaryFile", side_effect=PermissionError("denied")):
            self.assertFalse(self.call_wrapper())
        self.assertEqual(self.dst.read_bytes(), before)
        self.checksum.assert_not_called()
        self.assert_clean()

    def test_mid_write_failure_preserves_existing_destination(self):
        before = self.destination()
        self.fail_write(error=OSError(errno.ENOSPC, "simulated disk full"))
        self.assertEqual(self.dst.read_bytes(), before)
        self.assertEqual(self.src.read_bytes(), self.original)

    def test_mid_write_failure_does_not_create_new_destination(self):
        self.fail_write(error=OSError(errno.ENOSPC, "simulated disk full"))
        self.assertFalse(self.dst.exists())

    def test_mid_write_failure_preserves_in_place_input(self):
        self.fail_write(output=self.src, error=OSError(errno.ENOSPC, "simulated disk full"))
        self.assertEqual(self.src.read_bytes(), self.original)

    def test_close_failure_preserves_destination(self):
        before = self.destination()
        self.fail_write(close_error=OSError(errno.EIO, "simulated close failure"))
        self.assertEqual(self.dst.read_bytes(), before)

    def test_short_write_is_rejected(self):
        before = self.destination()
        self.fail_write(short=True)
        self.assertEqual(self.dst.read_bytes(), before)

    def test_write_sync_failure_preserves_destination(self):
        before = self.destination()
        with mock.patch.object(atomic.os, "fsync", side_effect=OSError("sync failed")):
            self.assertFalse(self.call_wrapper())
        self.checksum.assert_not_called()
        self.assertEqual(self.dst.read_bytes(), before)
        self.assert_clean()

    def test_checksum_failure_preserves_existing_destination(self):
        before = self.destination()
        self.checksum.side_effect = None
        self.checksum.return_value = False
        self.assertFalse(self.call_wrapper())
        self.assertEqual(self.dst.read_bytes(), before)
        self.assertIn("Failed to update PE checksum for output", self.stdout.getvalue())
        self.assert_clean()

    def test_checksum_failure_preserves_in_place_input(self):
        self.checksum.side_effect = None
        self.checksum.return_value = False
        self.assertFalse(self.call_wrapper(self.src))
        self.assertEqual(self.src.read_bytes(), self.original)
        self.assert_clean()

    def test_post_checksum_sync_failure_preserves_destination(self):
        before = self.destination()
        with mock.patch.object(atomic.os, "fsync", side_effect=[None, OSError("checksum sync failed")]):
            self.assertFalse(self.call_wrapper())
        self.checksum.assert_called_once()
        self.assertEqual(self.dst.read_bytes(), before)
        self.assert_clean()

    def test_publication_failure_preserves_destination(self):
        before = self.destination()
        with mock.patch.object(atomic, "commit_staged_output", side_effect=PermissionError("replace denied")):
            self.assertFalse(self.call_wrapper())
        self.checksum.assert_called_once()
        self.assertEqual(self.dst.read_bytes(), before)
        self.assert_clean()

    def test_non_os_write_error_propagates_and_cleans_temporary(self):
        before = self.destination()
        with mock.patch.object(atomic.tempfile, "NamedTemporaryFile",
                               side_effect=self.temporary_factory(error=RuntimeError("programming error"))):
            with self.assertRaises(RuntimeError):
                self.call_wrapper()
        self.assertEqual(self.dst.read_bytes(), before)
        self.assert_clean()

    def test_interruption_preserves_destination_and_cleans_temporary(self):
        before = self.destination()
        with mock.patch.object(atomic.tempfile, "NamedTemporaryFile",
                               side_effect=self.temporary_factory(error=KeyboardInterrupt("simulated interruption"))):
            with self.assertRaises(KeyboardInterrupt):
                self.call_wrapper()
        self.assertEqual(self.dst.read_bytes(), before)
        self.assert_clean()

    def test_cleanup_failure_reports_retained_temporary(self):
        before = self.destination()
        def deny_candidate(path, *args, **kwargs):
            if pathlib.Path(path).name.startswith(".winpopbit-"):
                raise PermissionError("cleanup denied")
            return REAL_UNLINK(path, *args, **kwargs)
        with mock.patch.object(atomic.tempfile, "NamedTemporaryFile",
                               side_effect=self.temporary_factory(error=OSError("write failed"))), \
             mock.patch.object(atomic.os, "unlink", side_effect=deny_candidate):
            self.assertFalse(self.call_wrapper())
        self.assertEqual(self.dst.read_bytes(), before)
        self.assertIn("Could not remove staged output", self.stdout.getvalue())
        retained = list(self.root.glob(".winpopbit-*"))
        self.assertEqual(len(retained), 1)
        retained[0].unlink()

    def test_success_publishes_new_destination(self):
        self.assertTrue(self.call_wrapper())
        self.assertEqual(self.dst.read_bytes(), self.payload)
        self.assertEqual(self.src.read_bytes(), self.original)
        self.assert_clean()

    def test_success_replaces_existing_destination(self):
        self.destination()
        self.assertTrue(self.call_wrapper())
        self.assertEqual(self.dst.read_bytes(), self.payload)
        self.assert_clean()

    def test_success_replaces_in_place_after_reading_complete_input(self):
        self.assertTrue(self.call_wrapper(self.src))
        self.engine.assert_called_once_with(bytearray(self.original), exe_path=str(self.src))
        self.assertEqual(self.src.read_bytes(), self.payload)
        self.assert_clean()

    def test_real_checksum_is_valid_after_publication(self):
        self.engine.return_value = (bytearray(synthetic_pe()), self.report)
        self.checksum.side_effect = real_checksum
        self.assertTrue(self.call_wrapper())
        with pefile.PE(str(self.dst)) as image:
            self.assertTrue(image.verify_checksum())
        self.assert_clean()

    def cli(self, factory):
        argv = ["winpopbit.py", "patch", "kernel_cx16", "-i", str(self.src), "-o", str(self.dst)]
        with mock.patch.object(sys, "argv", argv), \
             mock.patch.object(atomic.tempfile, "NamedTemporaryFile", side_effect=factory), \
             contextlib.redirect_stdout(self.stdout), self.assertRaises(SystemExit) as result:
            winpopbit.main()
        self.assertEqual(result.exception.code, 1)
        self.assert_clean()

    def test_cli_denied_temporary_exits_one(self):
        before = self.destination()
        self.cli(mock.Mock(side_effect=PermissionError("denied")))
        self.assertEqual(self.dst.read_bytes(), before)

    def test_cli_mid_write_failure_exits_one_and_preserves_destination(self):
        before = self.destination()
        self.cli(self.temporary_factory(error=OSError(errno.ENOSPC, "simulated disk full")))
        self.assertEqual(self.dst.read_bytes(), before)

    def test_real_cli_path_errors_exit_one_without_traceback(self):
        self.src.write_bytes(synthetic_pe())
        before = self.src.read_bytes()
        script = pathlib.Path(kernel_cx16.__file__).resolve().parents[2] / "winpopbit.py"
        for output in (self.root / "absent" / "output.bin", self.root):
            with self.subTest(output=output):
                args = [sys.executable, str(script), "patch", "kernel_cx16", "-i", str(self.src), "-o", str(output)]
                for key in ("emulate_cx16", "patch_cpu_features", "patch_prefetchw_flag", "use_symbol_gates", "verbose"):
                    args += ["-O", key + "=false"]
                result = subprocess.run(args, cwd=script.parent, capture_output=True, text=True)
                self.assertEqual(result.returncode, 1)
                self.assertNotIn("Traceback", result.stderr)
                self.assertIn("Failed to write output file", result.stdout)
                self.assertEqual(self.src.read_bytes(), before)

    def test_engine_error_is_not_misclassified_as_output_failure(self):
        self.engine.side_effect = OSError("engine failure")
        with self.assertRaisesRegex(OSError, "engine failure"):
            self.call_wrapper()
        self.assertNotIn("Failed to write output file", self.stdout.getvalue())
        self.assert_clean()

    def test_destination_is_unchanged_until_checksum_completes(self):
        before = self.destination()
        def checksum(path):
            self.assertEqual(self.dst.read_bytes(), before)
            self.assertEqual(pathlib.Path(path).read_bytes(), self.payload)
            return True
        self.checksum.side_effect = checksum
        self.assertTrue(self.call_wrapper())
        self.assertEqual(self.dst.read_bytes(), self.payload)
        self.assert_clean()


if __name__ == "__main__":
    unittest.main()
