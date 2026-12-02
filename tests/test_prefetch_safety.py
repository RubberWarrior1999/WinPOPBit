"""Regression tests using real PE parsing and Capstone decoding.

Run from the repository root: python -m unittest discover -s tests -v
"""

import contextlib
import inspect
import io
from pathlib import Path
import struct
import tempfile
import unittest
from unittest import mock

import pefile

from src.patchers import kernel_cx16, prefetch, winload


def image(code, extra=b"", pdata=False):
    """Build a small AMD64 PE with executable code and non-executable data."""
    data = bytearray(0x600)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, 2, 0, 0, 0, 0xF0, 0x22)
    opt = 0x98
    struct.pack_into("<H", data, opt, 0x20B)
    struct.pack_into("<I", data, opt + 4, 0x200)
    struct.pack_into("<IIQ", data, opt + 16, 0x1000, 0x1000, 0x140000000)
    struct.pack_into("<II", data, opt + 32, 0x1000, 0x200)
    struct.pack_into("<II", data, opt + 56, 0x3000, 0x200)
    struct.pack_into("<H", data, opt + 68, 1)
    struct.pack_into("<I", data, opt + 108, 16)
    sec = opt + 0xF0
    for i, (name, rva, raw, flags) in enumerate([
        (b".text", 0x1000, 0x200, 0x60000020),
        (b".rdata", 0x2000, 0x400, 0x40000040),
    ]):
        off = sec + i * 40
        data[off:off + 8] = name.ljust(8, b"\0")
        struct.pack_into("<IIII", data, off + 8, 0x200, rva, 0x200, raw)
        struct.pack_into("<I", data, off + 36, flags)
    data[0x200:0x200 + len(code)] = code
    data[0x400:0x400 + len(extra)] = extra
    if pdata:
        struct.pack_into("<II", data, opt + 112 + 3 * 8, 0x2000, 12)
        struct.pack_into("<III", data, 0x400, 0x1030, 0x1034, 0)
    return data


class PrefetchSafetyTests(unittest.TestCase):
    def setUp(self):
        self.output = contextlib.redirect_stdout(io.StringIO())
        self.output.__enter__()

    def tearDown(self):
        self.output.__exit__(None, None, None)

    def test_verification_is_default_for_every_entry_point(self):
        for fn, arg in [
            (prefetch.neutralize_prefetchw, "verify"),
            (winload.patch_winload_bytes, "verify_prefetchw"),
            (winload.patch_winload_file, "verify_prefetchw"),
            (kernel_cx16.patch_kernel_cx16_bytes, "verify_prefetchw"),
        ]:
            with self.subTest(function=fn.__name__):
                self.assertIs(inspect.signature(fn).parameters[arg].default, True)

    def test_valid_instruction_patched_without_touching_mov_immediate_or_data(self):
        # mov eax,0x00080d0f ; prefetchw [rax] ; ret ; embedded data
        code = bytes.fromhex("b8 0f 0d 08 00 0f 0d 08 c3 0f 0d 08")
        data = image(code, extra=bytes.fromhex("0f 0d 08"))
        original = bytes(data)
        self.assertEqual(prefetch.neutralize_prefetchw(data), [0x1005])
        self.assertEqual(len(data), len(original))
        self.assertEqual(data[0x205:0x208], bytes.fromhex("0f 1f 00"))
        self.assertEqual([i for i, (a, b) in enumerate(zip(original, data)) if a != b],
                         [0x206, 0x207])

    def test_zero_verified_candidates_stops_without_changing_image(self):
        data = image(bytes.fromhex("b8 0f 0d 08 00 c3"))
        original = bytes(data)
        with self.assertRaisesRegex(ValueError, "none could be verified"):
            prefetch.neutralize_prefetchw(data, verify=True)
        self.assertEqual(data, original)

    def test_missing_capstone_stops_without_changing_image(self):
        data = image(bytes.fromhex("0f 0d 08 c3"))
        original = bytes(data)
        with mock.patch.object(prefetch, "HAVE_CAPSTONE", False):
            with self.assertRaisesRegex(RuntimeError, "capstone is not installed"):
                prefetch.neutralize_prefetchw(data)
        self.assertEqual(data, original)

    def test_no_candidates_needs_no_capstone(self):
        data = image(bytes.fromhex("90 c3"))
        original = bytes(data)
        with mock.patch.object(prefetch, "HAVE_CAPSTONE", False):
            self.assertEqual(prefetch.neutralize_prefetchw(data), [])
        self.assertEqual(data, original)

    def test_non_executable_candidate_is_ignored(self):
        data = image(b"\xc3", extra=bytes.fromhex("0f 0d 08"))
        original = bytes(data)
        self.assertEqual(prefetch.neutralize_prefetchw(data), [])
        self.assertEqual(data, original)

    def test_direct_call_reaches_real_instruction(self):
        # call 0x1010 ; ret ; padding ; prefetchw [rax] ; ret
        data = image(bytes.fromhex("e8 0b 00 00 00 c3") + b"\xcc" * 10
                     + bytes.fromhex("0f 0d 08 c3"))
        self.assertEqual(prefetch.neutralize_prefetchw(data), [0x1010])

    def test_pdata_reaches_function_outside_entry_flow(self):
        data = image(b"\xc3" + b"\xcc" * 47 + bytes.fromhex("0f 0d 08 c3"),
                     pdata=True)
        self.assertEqual(prefetch.neutralize_prefetchw(data), [0x1030])

    def test_overlapping_decode_paths_still_follow_branch_targets(self):
        # Two calls to 0x1010, which jumps to the real PREFETCHW at 0x1020.
        code = bytes.fromhex("e8 0b 00 00 00 e8 06 00 00 00 c3")
        code += b"\xcc" * (0x10 - len(code))
        code += bytes.fromhex("eb 0e") + b"\xcc" * 14
        code += bytes.fromhex("0f 0d 08 c3")
        self.assertEqual(prefetch.neutralize_prefetchw(image(code)), [0x1020])

    def test_conditional_branch_reaches_instruction_after_return(self):
        data = image(bytes.fromhex("74 01 c3 0f 0d 08 c3"))
        self.assertEqual(prefetch.neutralize_prefetchw(data), [0x1003])

    def test_indirect_call_falls_through_without_inventing_a_target(self):
        data = image(bytes.fromhex("ff d0 0f 0d 08 c3"))
        self.assertEqual(prefetch.neutralize_prefetchw(data), [0x1002])

    def test_memory_addressing_lengths_are_preserved(self):
        for encoding in ["0f0d08", "0f0d4810", "0f0d8811223344",
                         "0f0d0c24", "0f0d0d11223344", "0f0d0c2511223344"]:
            with self.subTest(encoding=encoding):
                code = bytes.fromhex(encoding)
                data = image(code + b"\xc3")
                self.assertEqual(prefetch.neutralize_prefetchw(data), [0x1000])
                expected = bytearray(code)
                expected[1] = 0x1F
                expected[2] &= 0xC7
                self.assertEqual(data[0x200:0x200 + len(code)], expected)
                self.assertEqual(data[0x200 + len(code)], 0xC3)

    def test_explicit_legacy_opt_out_remains_available(self):
        data = image(bytes.fromhex("0f 0d 08 c3"))
        with mock.patch.object(prefetch, "HAVE_CAPSTONE", False):
            self.assertEqual(prefetch.neutralize_prefetchw(data, verify=False), [0x1000])

    def test_patching_twice_is_idempotent(self):
        data = image(bytes.fromhex("0f 0d 08 c3"))
        self.assertEqual(prefetch.neutralize_prefetchw(data), [0x1000])
        once = bytes(data)
        self.assertEqual(prefetch.neutralize_prefetchw(data), [])
        self.assertEqual(data, once)

    def test_winload_file_writes_valid_pe_with_correct_checksum(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = Path(tmp) / "winload.exe", Path(tmp) / "out.exe"
            src.write_bytes(image(bytes.fromhex("0f 0d 08 c3")))
            original = src.read_bytes()
            self.assertTrue(winload.patch_winload_file(
                str(src), str(dst), patch_ci_filter=False, patch_boot_options=False))
            self.assertEqual(src.read_bytes(), original)
            result = dst.read_bytes()
            self.assertEqual(result[0x200:0x204], bytes.fromhex("0f 1f 00 c3"))
            with pefile.PE(data=result) as pe:
                self.assertEqual(pe.OPTIONAL_HEADER.CheckSum, pe.generate_checksum())

    def test_winload_file_forwards_explicit_verification_option(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = Path(tmp) / "winload.exe", Path(tmp) / "out.exe"
            src.write_bytes(image(bytes.fromhex("0f 0d 08 c3")))
            with mock.patch.object(winload, "neutralize_prefetchw",
                                   wraps=prefetch.neutralize_prefetchw) as call:
                self.assertTrue(winload.patch_winload_file(
                    str(src), str(dst), patch_ci_filter=False,
                    patch_boot_options=False, verify_prefetchw=False))
                self.assertIs(call.call_args.kwargs["verify"], False)

    def test_failed_file_verification_does_not_overwrite_existing_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = Path(tmp) / "winload.exe", Path(tmp) / "out.exe"
            src.write_bytes(image(bytes.fromhex("b8 0f 0d 08 00 c3")))
            original = src.read_bytes()
            dst.write_bytes(b"existing output")
            with self.assertRaises(ValueError):
                winload.patch_winload_file(str(src), str(dst),
                    patch_ci_filter=False, patch_boot_options=False)
            self.assertEqual(src.read_bytes(), original)
            self.assertEqual(dst.read_bytes(), b"existing output")


if __name__ == "__main__":
    unittest.main()
