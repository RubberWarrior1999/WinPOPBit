"""Verify safe publication for each of the six wrappers on test-owned files."""

import contextlib
import io
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

import winpopbit
from src.patchers import _atomic_output as atomic
from test_patchers_checksum import CASES


REAL_TEMPORARY = tempfile.NamedTemporaryFile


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

    def __exit__(self, *args):
        self.close_count += 1
        self.file.close()
        if self.close_error is not None:
            raise self.close_error


class PatchersSafeOutputTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)
        self.src, self.dst = self.root / "input.bin", self.root / "output.bin"
        self.original = b"original\0\xffinput"
        self.src.write_bytes(self.original)
        self.old_output, self.payload = b"original destination", b"completed candidate"
        self.dst.write_bytes(self.old_output)
        self.stdout, self.temporaries = io.StringIO(), []

    @contextlib.contextmanager
    def fixture(self, case):
        module, _, wrapper_name, engine_name = case
        with mock.patch.object(module, "validate_pe_input", return_value=True), \
             mock.patch.object(module, engine_name, return_value=(bytearray(self.payload), True)) as engine, \
             mock.patch.object(module, "fix_pe_checksum", side_effect=self.check_candidate) as checksum, \
             contextlib.redirect_stdout(self.stdout):
            yield getattr(module, wrapper_name), engine, checksum

    def check_candidate(self, path):
        candidate = pathlib.Path(path)
        self.assertEqual(candidate.parent, self.root)
        self.assertNotIn(candidate, (self.src, self.dst))
        self.assertEqual(candidate.read_bytes(), self.payload)
        return True

    def candidate_factory(self, **faults):
        def create(*args, **kwargs):
            self.assertEqual(pathlib.Path(kwargs["dir"]), self.root)
            temporary = ControlledTemporary(REAL_TEMPORARY(*args, **kwargs), **faults)
            self.addCleanup(temporary.file.close)
            self.temporaries.append(temporary)
            return temporary
        return create

    def assert_preserved(self):
        self.assertEqual(self.src.read_bytes(), self.original)
        self.assertEqual(self.dst.read_bytes(), self.old_output)
        self.assertEqual(list(self.root.glob(".winpopbit-*")), [])
        self.assertNotIn("[+] Written", self.stdout.getvalue())
        for temporary in self.temporaries:
            self.assertTrue(temporary.file.closed)
            self.assertEqual(temporary.close_count, 1)

    def fault(self, case, in_place=False, **faults):
        with self.fixture(case) as (wrapper, engine, checksum), \
             mock.patch.object(atomic.tempfile, "NamedTemporaryFile", side_effect=self.candidate_factory(**faults)):
            result = wrapper(str(self.src)) if in_place else wrapper(str(self.src), str(self.dst))
            self.assertFalse(result)
            engine.assert_called_once()
            checksum.assert_not_called()
        self.assert_preserved()

    def mid_write_existing(self, case):
        self.fault(case, error=OSError("simulated disk full"))

    def mid_write_in_place(self, case):
        self.fault(case, in_place=True, error=OSError("simulated disk full"))

    def short_write(self, case):
        self.fault(case, short=True)

    def close_error(self, case):
        self.fault(case, close_error=OSError("simulated close error"))

    def checksum_error_existing(self, case):
        with self.fixture(case) as (wrapper, _, checksum):
            checksum.side_effect = None
            checksum.return_value = False
            self.assertFalse(wrapper(str(self.src), str(self.dst)))
            checksum.assert_called_once()
        self.assert_preserved()

    def post_checksum_sync_error(self, case):
        with self.fixture(case) as (wrapper, _, checksum), \
             mock.patch.object(atomic.os, "fsync", side_effect=[None, OSError("checksum sync failed")]):
            self.assertFalse(wrapper(str(self.src), str(self.dst)))
            checksum.assert_called_once()
        self.assert_preserved()

    def publication_error(self, case):
        with self.fixture(case) as (wrapper, _, checksum), \
             mock.patch.object(atomic, "commit_staged_output", side_effect=PermissionError("publication denied")):
            self.assertFalse(wrapper(str(self.src), str(self.dst)))
            checksum.assert_called_once()
        self.assert_preserved()

    def checksum_before_publication(self, case):
        # A candidate intentionally exists while checksum runs.
        def inspect(path):
            self.assertEqual(self.src.read_bytes(), self.original)
            self.assertEqual(self.dst.read_bytes(), self.old_output)
            return self.check_candidate(path)
        with self.fixture(case) as (wrapper, _, check):
            check.side_effect = inspect
            self.assertTrue(wrapper(str(self.src), str(self.dst)))
        self.assertEqual(self.dst.read_bytes(), self.payload)
        self.assertEqual(list(self.root.glob(".winpopbit-*")), [])

    def success_existing(self, case):
        with self.fixture(case) as (wrapper, _, checksum):
            self.assertTrue(wrapper(str(self.src), str(self.dst)))
            checksum.assert_called_once()
        self.assertEqual(self.src.read_bytes(), self.original)
        self.assertEqual(self.dst.read_bytes(), self.payload)
        self.assertEqual(list(self.root.glob(".winpopbit-*")), [])
        self.assertIn("[+] Written", self.stdout.getvalue())

    def success_in_place(self, case):
        with self.fixture(case) as (wrapper, engine, _):
            self.assertTrue(wrapper(str(self.src)))
            self.assertEqual(engine.call_args.args[0], bytearray(self.original))
        self.assertEqual(self.src.read_bytes(), self.payload)
        self.assertEqual(self.dst.read_bytes(), self.old_output)
        self.assertEqual(list(self.root.glob(".winpopbit-*")), [])

    def interruption(self, case):
        with self.fixture(case) as (wrapper, _, checksum), \
             mock.patch.object(atomic.tempfile, "NamedTemporaryFile",
                               side_effect=self.candidate_factory(error=KeyboardInterrupt("simulated interruption"))):
            with self.assertRaises(KeyboardInterrupt):
                wrapper(str(self.src), str(self.dst))
            checksum.assert_not_called()
        self.assert_preserved()

    def cli_mid_write(self, case):
        argv = ["winpopbit.py", "patch", case[1], "-i", str(self.src), "-o", str(self.dst)]
        with self.fixture(case), mock.patch.object(sys, "argv", argv), \
             mock.patch.object(atomic.tempfile, "NamedTemporaryFile", side_effect=self.candidate_factory(error=OSError("disk full"))), \
             self.assertRaises(SystemExit) as result:
            winpopbit.main()
        self.assertEqual(result.exception.code, 1)
        self.assert_preserved()

    def cli_checksum_error(self, case):
        argv = ["winpopbit.py", "patch", case[1], "-i", str(self.src), "-o", str(self.dst)]
        with self.fixture(case) as (_, _, checksum), mock.patch.object(sys, "argv", argv):
            checksum.side_effect = None
            checksum.return_value = False
            with self.assertRaises(SystemExit) as result:
                winpopbit.main()
        self.assertEqual(result.exception.code, 1)
        self.assert_preserved()

    def temporary_creation_denied(self, case):
        with self.fixture(case) as (wrapper, _, checksum), \
             mock.patch.object(atomic.tempfile, "NamedTemporaryFile", side_effect=PermissionError("denied")):
            self.assertFalse(wrapper(str(self.src), str(self.dst)))
            checksum.assert_not_called()
        self.assert_preserved()


def make_test(case, scenario):
    def test(self):
        getattr(self, scenario)(case)
    return test


for case in CASES:
    for scenario in ("mid_write_existing", "mid_write_in_place", "short_write", "close_error",
                     "checksum_error_existing", "post_checksum_sync_error", "publication_error",
                     "checksum_before_publication", "success_existing", "success_in_place",
                     "interruption", "cli_mid_write", "cli_checksum_error", "temporary_creation_denied"):
        setattr(PatchersSafeOutputTests, "test_" + case[1] + "_" + scenario, make_test(case, scenario))


if __name__ == "__main__":
    unittest.main()
