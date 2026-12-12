"""Structural PE validation and early rejection in all seven file wrappers."""

import contextlib
import io
import pathlib
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

import pefile

from src.patchers import _pe_input, hal_nx, kernel_cx16, kernel_nx, kernel_sse42, provtool, winload, winload_nx


REAL_PE, FORMAT_ERROR = pefile.PE, pefile.PEFormatError
CASES = (
    (kernel_cx16, "kernel_cx16", "patch_kernel_cx16_file", "patch_kernel_cx16_bytes"),
    (kernel_sse42, "kernel_sse42", "patch_kernel_file", "patch_kernel_bytes"),
    (kernel_nx, "kernel_nx", "patch_kernel_nx_file", "patch_kernel_nx_bytes"),
    (hal_nx, "hal_nx", "patch_hal_nx_file", "patch_hal_nx_bytes"),
    (winload, "winload", "patch_winload_file", "patch_winload_bytes"),
    (winload_nx, "winload_nx", "patch_winload_nx_file", "patch_winload_nx_bytes"),
    (provtool, "provtool_exit", "patch_provtool_file", "patch_provtool_bytes"),
)


def make_pe(is64=True, directories=16):
    data = bytearray(0x400)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    optional_size = (112 if is64 else 96) + directories * 8
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664 if is64 else 0x14C,
                     1, 0, 0, 0, optional_size, 0x22 if is64 else 0x102)
    opt = 0x98
    struct.pack_into("<H", data, opt, 0x20B if is64 else 0x10B)
    struct.pack_into("<I", data, opt + 4, 0x200)
    struct.pack_into("<II", data, opt + 16, 0x1000, 0x1000)
    if is64:
        struct.pack_into("<Q", data, opt + 24, 0x140000000)
    else:
        struct.pack_into("<II", data, opt + 24, 0x1000, 0x400000)
    struct.pack_into("<II", data, opt + 32, 0x1000, 0x200)
    struct.pack_into("<II", data, opt + 56, 0x2000, 0x200)
    struct.pack_into("<H", data, opt + 68, 3)
    struct.pack_into("<I", data, opt + (108 if is64 else 92), directories)
    section = opt + optional_size
    data[section:section + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", data, section + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", data, section + 36, 0x60000020)
    data[0x200:] = b"\x90" * 0x200
    return bytes(data)


def changed(offset, fmt, value):
    data = bytearray(make_pe())
    struct.pack_into(fmt, data, offset, value)
    return bytes(data)


INVALID = {
    "empty": b"",
    "plain_data": b"this is not a PE image",
    "short_dos": b"MZ" + b"\0" * 30,
    "missing_pe_offset": b"MZ" + b"\0" * 62,
    "pe_offset_outside_file": changed(0x3C, "<I", 0x10000),
    "bad_pe_signature": changed(0x80, "<I", 0x5850),
    "truncated_coff": make_pe()[:0x90],
    "truncated_optional": make_pe()[:0x100],
    "missing_optional": changed(0x94, "<H", 0),
    "short_fixed_optional": changed(0x94, "<H", 0x60),
    "unsupported_optional_magic": changed(0x98, "<H", 0x9999),
    "truncated_section_table": make_pe()[:0x1A0],
    "section_count_exceeds_file": changed(0x86, "<H", 20),
    "headers_exceed_file": changed(0xD4, "<I", 0x800),
    "headers_do_not_cover_table": changed(0xD4, "<I", 0x100),
    "truncated_raw_section": make_pe()[:-1],
    "raw_section_pointer_outside": changed(0x19C, "<I", 0x800),
    "directory_table_exceeds_optional": changed(0x104, "<I", 17),
}


def valid_variants():
    bss = bytearray(make_pe())
    struct.pack_into("<I", bss, 0x188 + 8, 0x1800)
    struct.pack_into("<II", bss, 0x188 + 16, 0, 0)
    struct.pack_into("<I", bss, 0x188 + 36, 0xC0000080)
    struct.pack_into("<I", bss, 0x98 + 56, 0x3000)
    virtual = bytearray(make_pe())
    struct.pack_into("<I", virtual, 0x188 + 8, 0x1800)
    struct.pack_into("<I", virtual, 0x98 + 56, 0x3000)
    return {
        "pe32_plus": make_pe(), "pe32": make_pe(False), "bss_without_raw_data": bytes(bss),
        "overlay": make_pe() + b"opaque trailing data", "virtual_larger_than_raw": bytes(virtual),
        "raw_larger_than_virtual": changed(0x190, "<I", 0x80),
        "zero_directories_pe32": make_pe(False, 0), "zero_directories_pe32_plus": make_pe(True, 0),
    }


class PEInputHelperTests(unittest.TestCase):
    def valid(self, data):
        mutable = bytearray(data)
        before = bytes(mutable)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(_pe_input.validate_pe_input(mutable, "synthetic.exe"))
        self.assertEqual(bytes(mutable), before)

    def lifecycle(self, invalid=False, interrupted=False):
        data = make_pe()
        image = REAL_PE(data=data, fast_load=True)
        real_close = image.close
        self.addCleanup(real_close)
        image.close = mock.Mock(wraps=real_close)
        if invalid:
            image.OPTIONAL_HEADER.SizeOfHeaders = len(data) + 1
        if interrupted:
            class InterruptedHeader:
                @property
                def Magic(self):
                    raise KeyboardInterrupt("simulated validation interruption")
            image.OPTIONAL_HEADER = InterruptedHeader()
        factory = mock.Mock(return_value=image)
        library = types.SimpleNamespace(PE=factory, PEFormatError=FORMAT_ERROR)
        with mock.patch.object(_pe_input, "pefile", library), contextlib.redirect_stdout(io.StringIO()):
            if interrupted:
                with self.assertRaises(KeyboardInterrupt):
                    _pe_input.validate_pe_input(data, "synthetic.exe")
            else:
                self.assertIs(_pe_input.validate_pe_input(data, "synthetic.exe"), not invalid)
        factory.assert_called_once_with(data=data, fast_load=True)
        image.close.assert_called_once_with()

    def test_valid_parser_object_is_closed(self):
        self.lifecycle()

    def test_rejected_parser_object_is_closed(self):
        self.lifecycle(invalid=True)

    def test_interruption_closes_parser_and_propagates(self):
        self.lifecycle(interrupted=True)

    def test_unexpected_parser_error_is_not_suppressed(self):
        library = types.SimpleNamespace(PE=mock.Mock(side_effect=RuntimeError("parser bug")), PEFormatError=FORMAT_ERROR)
        with mock.patch.object(_pe_input, "pefile", library), self.assertRaisesRegex(RuntimeError, "parser bug"):
            _pe_input.validate_pe_input(make_pe(), "synthetic.exe")


class WrapperPEValidationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name)
        self.src, self.dst = self.root / "input.exe", self.root / "output.exe"
        self.dst.write_bytes(b"existing output")
        self.stdout = io.StringIO()

    @contextlib.contextmanager
    def fixture(self, case, data):
        module, _, wrapper_name, engine_name = case
        self.src.write_bytes(data)
        report = dict(lahf_emulation_status="installed", lahf_emulation_reason="fixture",
                      cpuid_table_patched=False, lax_table_patched=False, prefetchw_sites=0, cx16_sites_patched=0)
        with mock.patch.object(module, engine_name, return_value=(bytearray(data), report)) as engine, \
             mock.patch.object(module, "write_staged_output", return_value=True) as publish, \
             mock.patch.object(module, "fix_pe_checksum") as checksum, contextlib.redirect_stdout(self.stdout):
            yield getattr(module, wrapper_name), engine, publish, checksum

    def rejected(self, case, data):
        with self.fixture(case, data) as (wrapper, engine, publish, checksum):
            self.assertFalse(wrapper(str(self.src), str(self.dst)))
            engine.assert_not_called()
            publish.assert_not_called()
            checksum.assert_not_called()
        self.assertIn("Invalid PE input", self.stdout.getvalue())
        self.assertIn(str(self.src), self.stdout.getvalue())
        self.assertEqual(self.src.read_bytes(), data)
        self.assertEqual(self.dst.read_bytes(), b"existing output")
        self.assertEqual(list(self.root.glob(".winpopbit-*")), [])

    def accepted(self, case, is64):
        data = make_pe(is64)
        x64_only = {"kernel_cx16", "kernel_sse42", "winload"}
        compatible = case[1] == "provtool_exit" or is64 == (case[1] in x64_only)
        if not compatible:
            self.rejected(case, data)
            self.assertIn("Incompatible PE architecture", self.stdout.getvalue())
            return
        with self.fixture(case, data) as (wrapper, engine, publish, checksum):
            self.assertTrue(wrapper(str(self.src), str(self.dst)))
            self.assertEqual(engine.call_args.args[0], bytearray(data))
            publish.assert_called_once_with(bytearray(data), str(self.dst), checksum)
        self.assertEqual(self.src.read_bytes(), data)
        self.assertEqual(self.dst.read_bytes(), b"existing output")

    def cli_rejected(self, case, data):
        self.src.write_bytes(data)
        script = pathlib.Path(case[0].__file__).resolve().parents[2] / "winpopbit.py"
        result = subprocess.run([sys.executable, str(script), "patch", case[1], "-i", str(self.src), "-o", str(self.dst)],
                                cwd=script.parent, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("Traceback", result.stderr)
        self.assertIn("Invalid PE input", result.stdout)
        self.assertEqual(self.src.read_bytes(), data)
        self.assertEqual(self.dst.read_bytes(), b"existing output")
        self.assertEqual(list(self.root.glob(".winpopbit-*")), [])


def make_valid_test(data):
    def test(self):
        self.valid(data)
    return test


def make_wrapper_test(case, method, value):
    def test(self):
        getattr(self, method)(case, value)
    return test


for name, data in valid_variants().items():
    setattr(PEInputHelperTests, "test_accepts_" + name, make_valid_test(data))
for case in CASES:
    for name, data in INVALID.items():
        setattr(WrapperPEValidationTests, "test_" + case[1] + "_rejects_" + name, make_wrapper_test(case, "rejected", data))
    for is64 in (False, True):
        setattr(WrapperPEValidationTests, "test_" + case[1] + "_checks_policy_for_" + ("pe32_plus" if is64 else "pe32"),
                make_wrapper_test(case, "accepted", is64))
    for name in ("empty", "plain_data", "truncated_raw_section"):
        setattr(WrapperPEValidationTests, "test_" + case[1] + "_cli_rejects_" + name,
                make_wrapper_test(case, "cli_rejected", INVALID[name]))


if __name__ == "__main__":
    unittest.main()
