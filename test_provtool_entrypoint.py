"""Exercise the actual provtool wrapper, engine, checksum and publication."""

import contextlib
import io
import pathlib
import struct
import tempfile
import unittest

import pefile

from src.patchers.provtool import patch_provtool_file
from test_pe_input_validation import make_pe


class ProvtoolEntrypointTests(unittest.TestCase):
    def patch_image(self, is64, mode):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            src, dst = root / "input.exe", root / "output.exe"
            original = make_pe(is64)
            src.write_bytes(original)
            if mode == "existing":
                dst.write_bytes(b"previous output")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                result = patch_provtool_file(str(src)) if mode == "in_place" else patch_provtool_file(str(src), str(dst))
            self.assertTrue(result, output.getvalue())
            target = src if mode == "in_place" else dst
            actual = target.read_bytes()
            expected = bytearray(original)
            expected[0x200:0x203] = b"\x31\xC0\xC3"
            with pefile.PE(data=actual) as image:
                self.assertTrue(image.verify_checksum())
                self.assertEqual(image.FILE_HEADER.Machine, 0x8664 if is64 else 0x14C)
                self.assertEqual(image.OPTIONAL_HEADER.Magic, 0x20B if is64 else 0x10B)
                checksum = image.OPTIONAL_HEADER.get_field_absolute_offset("CheckSum")
            expected[checksum:checksum + 4] = actual[checksum:checksum + 4]
            self.assertEqual(actual, bytes(expected))
            if mode != "in_place":
                self.assertEqual(src.read_bytes(), original)
            self.assertEqual(set(root.iterdir()), {src} if mode == "in_place" else {src, dst})

    def test_arm64_rejected_without_output(self):
        data = bytearray(make_pe())
        struct.pack_into("<H", data, 0x84, 0xAA64)
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            src, dst = root / "input.exe", root / "output.exe"
            src.write_bytes(data)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertFalse(patch_provtool_file(str(src), str(dst)))
            self.assertIn("Incompatible PE architecture", output.getvalue())
            self.assertEqual(src.read_bytes(), data)
            self.assertEqual(set(root.iterdir()), {src})


def make_test(is64, mode):
    def test(self):
        self.patch_image(is64, mode)
    return test


for is64 in (False, True):
    for mode in ("new", "existing", "in_place"):
        setattr(ProvtoolEntrypointTests, "test_" + ("x64" if is64 else "x86") + "_" + mode,
                make_test(is64, mode))


if __name__ == "__main__":
    unittest.main()
