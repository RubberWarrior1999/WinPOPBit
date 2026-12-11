"""Check blob file lifetime in the real patch engine using synthetic PE data.

Run: python -m unittest -v test_blob_files_close
Generated image data is never executed. Tracking readers retain file objects
until assertions, so missing explicit closure is detected without relying on GC.
"""

import builtins
import contextlib
import hashlib
import io
import pathlib
import struct
import tempfile
import unittest
from unittest import mock

from src.patchers import kernel_cx16


def synthetic_pe(caves=True):
    data = bytearray(0x2200)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, 1, 0, 0, 0, 0xF0, 0x22)
    opt = 0x98
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<II", data, opt + 16, 0x1000, 0x1000)
    struct.pack_into("<Q", data, opt + 24, 0x140000000)
    struct.pack_into("<II", data, opt + 32, 0x1000, 0x200)
    struct.pack_into("<II", data, opt + 56, 0x3000, 0x200)
    struct.pack_into("<H", data, opt + 68, 3)
    struct.pack_into("<I", data, opt + 108, 16)
    section = opt + 0xF0
    data[section:section + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", data, section + 8, 0x2000, 0x1000, 0x2000, 0x200)
    struct.pack_into("<I", data, section + 36, 0x60000020)
    data[0x200:] = b"\x90" * 0x2000
    if caves:
        for rva in (0x1400, 0x1800, 0x1C00):
            offset = rva - 0x1000 + 0x200
            data[offset:offset + 0x180] = b"\0" * 0x180
    return data


class TrackingReader:
    def __init__(self, path, stream, fail=False):
        self.path = pathlib.Path(path)
        self.stream = stream
        self.fail = fail
        self.close_count = 0
        self.data = None

    def read(self):
        if self.fail:
            raise OSError("simulated blob read failure")
        self.data = self.stream.read()
        return self.data

    def close(self):
        self.close_count += 1
        self.stream.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()


class BlobFilesCloseTests(unittest.TestCase):
    def setUp(self):
        self.readers = []
        self.addCleanup(self.cleanup_readers)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)
        self.stdout = io.StringIO()
        self.common_options = dict(use_symbol_gates=False, patch_cpu_features=False,
                            patch_prefetchw_flag=False, verbose=False,
                            handler_rva="0x1010", lock_rva="0x2F00")
        self.blob_hashes = {name: hashlib.sha256(pathlib.Path(kernel_cx16.BLOB_DIR, name).read_bytes()).hexdigest()
                            for name in ("shim.bin", "tramp.bin", "lahf.bin")}

    def cleanup_readers(self):
        for reader in self.readers:
            reader.stream.close()

    def options(self, pinned):
        result = dict(self.common_options)
        result["shim_blob"] = "shim.bin@0x1400" if pinned else "shim.bin"
        if pinned:
            result.update(tramp_blob="tramp.bin@0x1800", lahf_blob="lahf.bin@0x1C00")
        return result

    def run_engine(self, pinned=True, fail_at=None, caves=True, **overrides):
        def tracked_open(path, mode):
            self.assertEqual(mode, "rb")
            stream = builtins.open(path, mode)
            reader = TrackingReader(path, stream, fail=len(self.readers) + 1 == fail_at)
            self.readers.append(reader)
            return reader

        options = dict(self.options(pinned), **overrides)
        with mock.patch.object(kernel_cx16, "open", tracked_open, create=True), \
             contextlib.redirect_stdout(self.stdout):
            return kernel_cx16.patch_kernel_cx16_bytes(synthetic_pe(caves), **options)

    def assert_closed_and_unchanged(self, expected_reads):
        self.assertEqual(len(self.readers), expected_reads)
        for reader in self.readers:
            self.assertTrue(reader.stream.closed, str(reader.path))
            self.assertEqual(reader.close_count, 1, str(reader.path))
            if reader.data is not None:
                self.assertEqual(reader.data, reader.path.read_bytes())
        for name, digest in self.blob_hashes.items():
            self.assertEqual(hashlib.sha256(pathlib.Path(kernel_cx16.BLOB_DIR, name).read_bytes()).hexdigest(), digest)

    def test_pinned_blob_loads_close_all_three_files(self):
        _, report = self.run_engine()
        self.assertTrue(report["trampoline_installed"])
        self.assertTrue(report["lahf_stub_installed"])
        self.assert_closed_and_unchanged(3)

    def test_automatic_sizing_and_loading_close_all_six_reads(self):
        _, report = self.run_engine(pinned=False)
        self.assertTrue(report["trampoline_installed"])
        self.assertTrue(report["lahf_stub_installed"])
        self.assert_closed_and_unchanged(6)

    def test_insufficient_caves_close_sizing_reads_before_return(self):
        _, report = self.run_engine(pinned=False, caves=False)
        self.assertFalse(report["trampoline_installed"])
        self.assert_closed_and_unchanged(3)

    def read_failure(self, pinned, fail_at):
        with self.assertRaisesRegex(OSError, "simulated blob read failure"):
            self.run_engine(pinned=pinned, fail_at=fail_at)
        self.assert_closed_and_unchanged(fail_at)

    def test_missing_blob_preserves_error_and_closes_previous_read(self):
        missing = str(self.root / "absent.bin") + "@0x1C00"
        with self.assertRaises(FileNotFoundError):
            self.run_engine(lahf_blob=missing)
        self.assert_closed_and_unchanged(1)


def make_read_failure_test(pinned, fail_at):
    def test(self):
        self.read_failure(pinned, fail_at)
    return test


for pinned in (True, False):
    for fail_at in (1, 2, 3):
        name = "test_" + ("loading" if pinned else "sizing") + "_read_failure_" + str(fail_at)
        setattr(BlobFilesCloseTests, name, make_read_failure_test(pinned, fail_at))


if __name__ == "__main__":
    unittest.main()
