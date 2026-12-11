"""Test auxiliary PE cleanup on synthetic data, with patching disabled.

Run: python -m unittest -v test_aux_pe_close
Real pefile objects are tracked until assertions; no generated image is run.
"""

import contextlib
import io
import pathlib
import struct
import sys
import tempfile
import types
import unittest
from unittest import mock

import pefile

from src.patchers import kernel_cx16


REAL_PE = pefile.PE


def synthetic_pe():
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
    for rva in (0x1400, 0x1800, 0x1C00):
        offset = rva - 0x1000 + 0x200
        data[offset:offset + 0x180] = b"\0" * 0x180
    return data


class AuxPECloseTests(unittest.TestCase):
    target_module = kernel_cx16

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)
        self.path = self.root / "synthetic.exe"
        self.original = synthetic_pe()
        self.path.write_bytes(self.original)
        self.images = []
        self.stdout = io.StringIO()
        self.closed_before_main = None

    def tracked_image(self, *args, **kwargs):
        image = REAL_PE(*args, **kwargs)
        real_close = image.close
        self.addCleanup(real_close)
        image.close = mock.Mock(wraps=real_close)
        self.images.append(image)
        return image

    @staticmethod
    def with_version(image):
        image.VS_FIXEDFILEINFO = [types.SimpleNamespace(FileVersionLS=(19041 << 16) | 123)]
        return image

    def read_build(self, factory):
        library = types.ModuleType("pefile")
        library.PE = factory
        with mock.patch.dict(sys.modules, {"pefile": library}):
            return self.target_module._build_number(str(self.path))

    def assert_all_closed(self, count):
        self.assertEqual(len(self.images), count)
        for image in self.images:
            image.close.assert_called_once_with()

    def test_build_version_success(self):
        image = self.with_version(self.tracked_image(str(self.path)))
        factory = mock.Mock(return_value=image)
        self.assertEqual(self.read_build(factory), "19041")
        factory.assert_called_once_with(str(self.path))
        self.assert_all_closed(1)
        self.assertEqual(self.path.read_bytes(), self.original)

    def test_build_metadata_absent(self):
        image = self.tracked_image(str(self.path))
        self.assertFalse(hasattr(image, "VS_FIXEDFILEINFO"))
        self.assertIsNone(self.read_build(mock.Mock(return_value=image)))
        self.assert_all_closed(1)

    def test_build_metadata_empty(self):
        image = self.tracked_image(str(self.path))
        image.VS_FIXEDFILEINFO = []
        self.assertIsNone(self.read_build(mock.Mock(return_value=image)))
        self.assert_all_closed(1)

    def test_build_metadata_error(self):
        class BrokenVersion:
            @property
            def FileVersionLS(self):
                raise ValueError("simulated version error")

        image = self.tracked_image(str(self.path))
        image.VS_FIXEDFILEINFO = [BrokenVersion()]
        self.assertIsNone(self.read_build(mock.Mock(return_value=image)))
        self.assert_all_closed(1)

    def test_build_constructor_error(self):
        factory = mock.Mock(side_effect=pefile.PEFormatError("invalid synthetic image"))
        self.assertIsNone(self.read_build(factory))
        factory.assert_called_once_with(str(self.path))
        self.assert_all_closed(0)

    def test_build_close_error_returns_none(self):
        image = self.with_version(self.tracked_image(str(self.path)))
        real_close = image.close._mock_wraps

        def failing_close():
            real_close()
            raise OSError("simulated close error")

        image.close.side_effect = failing_close
        self.assertIsNone(self.read_build(mock.Mock(return_value=image)))
        self.assert_all_closed(1)

    def test_build_interruption_closes_and_propagates(self):
        class InterruptedVersion:
            @property
            def FileVersionLS(self):
                raise KeyboardInterrupt("simulated interruption")

        image = self.tracked_image(str(self.path))
        image.VS_FIXEDFILEINFO = [InterruptedVersion()]
        with self.assertRaises(KeyboardInterrupt):
            self.read_build(mock.Mock(return_value=image))
        self.assert_all_closed(1)

    def run_preset(self, kind="accepted"):
        module = self.target_module
        data = bytearray(self.original)
        preset = dict(shim="shim.bin", shim_rva=0x1400, tramp="tramp.bin",
                      tramp_rva=0x1800, lahf="lahf.bin", lahf_rva=0x1C00)
        if kind == "occupied":
            data[0x600] = 0x90
        if kind == "unmapped":
            preset["shim_rva"] = 0x9000
        before = bytes(data)
        calls = 0

        def construct(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == (2 if kind == "no-version" else 3):
                self.closed_before_main = all(image.close.call_count == 1 for image in self.images)
            if calls == 2 and kind == "constructor-error":
                raise pefile.PEFormatError("simulated preset parse error")
            image = self.tracked_image(*args, **kwargs)
            if calls == 1 and kind != "no-version":
                self.with_version(image)
            return image

        library = types.ModuleType("pefile")
        library.PE = construct
        real_sections = module._sections

        def sections(image):
            if len(self.images) >= 2 and image is self.images[1]:
                if kind == "section-error":
                    raise ValueError("simulated preset section error")
                if kind == "interruption":
                    raise KeyboardInterrupt("simulated preset interruption")
            return real_sections(image)

        with mock.patch.dict(sys.modules, {"pefile": library}), \
             mock.patch.object(module, "pefile", library), \
             mock.patch.dict(module.BUILD_PRESETS, {"19041": preset}, clear=True), \
             mock.patch.object(module, "_sections", side_effect=sections), \
             contextlib.redirect_stdout(self.stdout):
            result = module.patch_kernel_cx16_bytes(
                data, exe_path=str(self.path), patch_prefetchw_flag=False,
                use_symbol_gates=False, patch_cpu_features=False,
                emulate_cx16=False, verbose=False)
        self.assertEqual(bytes(data), before)
        self.assertEqual(self.path.read_bytes(), self.original)
        return result

    def check_preset(self, kind, count=3):
        _, report = self.run_preset(kind)
        self.assert_all_closed(count)
        self.assertTrue(self.closed_before_main)
        self.assertFalse(report["trampoline_installed"])
        self.assertEqual("does not fit this image" in self.stdout.getvalue(),
                         kind not in ("accepted", "no-version"))

    def test_preset_accepted_closes_probe_before_main_processing(self):
        self.check_preset("accepted")

    def test_preset_occupied_slot_closes_probe(self):
        self.check_preset("occupied")

    def test_preset_unmapped_slot_closes_probe(self):
        self.check_preset("unmapped")

    def test_preset_section_error_closes_probe(self):
        self.check_preset("section-error")

    def test_preset_constructor_error_only_closes_acquired_objects(self):
        self.check_preset("constructor-error", count=2)

    def test_no_build_version_skips_probe(self):
        self.check_preset("no-version", count=2)

    def test_preset_interruption_closes_probe_and_propagates(self):
        with self.assertRaises(KeyboardInterrupt):
            self.run_preset("interruption")
        self.assert_all_closed(2)


if __name__ == "__main__":
    unittest.main()
