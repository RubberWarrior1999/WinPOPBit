"""Test installation reporting on synthetic PE images; no Windows image needed.

Run with: python -m unittest -v test_lahf_status
Requires the same pefile dependency as the patcher. No symbols are downloaded,
and generated images are never executed.
"""

import contextlib
import io
import pathlib
import struct
import tempfile
import unittest

import pefile

from src.patchers import kernel_cx16


def synthetic_pe(partial_change=False, caves=True):
    """One AMD64 section with optional padding and a feature-table record."""
    data = bytearray(0x2200)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84,
                     0x8664, 1, 0, 0, 0, 0xF0, 0x22)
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
    if not caves:
        data[0x200:] = b"\x90" * 0x2000
    if partial_change:
        data[0x300:0x310] = bytes.fromhex("01000000002000000200000001000000")
    return data


class LahfStatusTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.options = dict(
            use_symbol_gates=False, patch_cpu_features=False,
            patch_prefetchw_flag=False, verbose=False,
        )

    def installed_options(self):
        return dict(handler_rva="0x1010", lock_rva="0x2F00",
                    shim_blob="shim.bin@0x1400", tramp_blob="tramp.bin@0x1800",
                    lahf_blob="lahf.bin@0x1C00")

    def patch_bytes(self, data=None, **options):
        if data is None:
            data = synthetic_pe()
        with contextlib.redirect_stdout(io.StringIO()):
            return kernel_cx16.patch_kernel_cx16_bytes(
                data, **dict(self.options, **options))

    def patch_file(self, data=None, **options):
        if data is None:
            data = synthetic_pe()
        src, dst = self.root / "input.exe", self.root / "output.exe"
        src.write_bytes(data)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = kernel_cx16.patch_kernel_cx16_file(
                str(src), str(dst), **dict(self.options, **options))
        self.assertEqual(src.read_bytes(), data)
        self.assertTrue(dst.exists())
        with pefile.PE(str(dst)) as pe:
            self.assertTrue(pe.verify_checksum())
        return result, output.getvalue()

    def test_missing_handler_is_failed_even_after_another_patch(self):
        _, report = self.patch_bytes(synthetic_pe(partial_change=True))
        self.assertTrue(report["cpuid_table_patched"])
        self.assertEqual(report["lahf_emulation_status"], "failed")
        self.assertEqual(report["lahf_emulation_reason"], "#UD handler not found")
        result, text = self.patch_file(synthetic_pe(partial_change=True))
        self.assertFalse(result)
        self.assertIn("[-] LAHF/SAHF emulation: failed", text)

    def test_installation_only_is_success_without_secondary_patches(self):
        options = self.installed_options()
        _, report = self.patch_bytes(**options)
        self.assertTrue(report["lahf_stub_installed"])
        self.assertTrue(report["lahf_trampoline_linked"])
        self.assertTrue(report["trampoline_installed"])
        self.assertEqual(report["lahf_emulation_status"], "installed")
        self.assertFalse(any(report[key] for key in (
            "cpuid_table_patched", "lax_table_patched", "prefetchw_sites",
            "cx16_sites_patched")))
        result, text = self.patch_file(**options)
        self.assertTrue(result)
        self.assertIn("[+] LAHF/SAHF emulation: installed", text)

    def test_unknown_shim_is_failed(self):
        options = dict(handler_rva="0x1010", shim_blob=str(self.root / "absent.bin"))
        _, report = self.patch_bytes(synthetic_pe(partial_change=True), **options)
        self.assertEqual(report["lahf_emulation_reason"], "shim blob not found")
        result, text = self.patch_file(synthetic_pe(partial_change=True), **options)
        self.assertFalse(result)
        self.assertIn("emulation: failed", text)

    def test_insufficient_caves_is_failed(self):
        options = dict(handler_rva="0x1010", shim_blob="shim.bin")
        _, report = self.patch_bytes(synthetic_pe(partial_change=True, caves=False),
                                     **options)
        self.assertEqual(report["lahf_emulation_reason"], "not enough code caves")
        result, text = self.patch_file(synthetic_pe(partial_change=True, caves=False),
                                      **options)
        self.assertFalse(result)
        self.assertIn("emulation: failed", text)

    def test_missing_lock_is_failed(self):
        options = self.installed_options()
        del options["lock_rva"]
        _, report = self.patch_bytes(synthetic_pe(partial_change=True), **options)
        self.assertEqual(report["lahf_emulation_reason"], "shim lock slot not found")
        result, text = self.patch_file(synthetic_pe(partial_change=True), **options)
        self.assertFalse(result)
        self.assertIn("emulation: failed", text)

    def test_stub_and_hook_without_lahf_link_are_not_success(self):
        options = self.installed_options()
        original = pathlib.Path(kernel_cx16.BLOB_DIR, "tramp.bin").read_bytes()
        tag = bytes.fromhex("e999999999")
        self.assertEqual(original.count(tag), 1)
        alternate = self.root / "no-lahf-link.bin"
        alternate.write_bytes(original.replace(tag, b"\x90" * len(tag)))
        options["tramp_blob"] = str(alternate) + "@0x1800"
        _, report = self.patch_bytes(synthetic_pe(partial_change=True), **options)
        self.assertTrue(report["lahf_stub_installed"])
        self.assertTrue(report["trampoline_installed"])
        self.assertFalse(report["lahf_trampoline_linked"])
        self.assertEqual(report["lahf_emulation_status"], "failed")
        self.assertEqual(report["lahf_emulation_reason"], "trampoline has no LAHF/SAHF link")
        result, text = self.patch_file(synthetic_pe(partial_change=True), **options)
        self.assertFalse(result)
        self.assertIn("emulation: failed", text)

    def test_explicitly_disabled_emulation_preserves_partial_mode(self):
        _, report = self.patch_bytes(synthetic_pe(partial_change=True), emulate_cx16=False)
        self.assertEqual(report["lahf_emulation_status"], "skipped")
        self.assertEqual(report["lahf_emulation_reason"], "emulation disabled")
        result, text = self.patch_file(synthetic_pe(partial_change=True), emulate_cx16=False)
        self.assertTrue(result)
        self.assertIn("[*] LAHF/SAHF emulation: skipped", text)

    def test_explicitly_disabled_hook_is_skipped_despite_placed_stub(self):
        options = dict(self.installed_options(), hook_ud=False)
        _, report = self.patch_bytes(synthetic_pe(partial_change=True), **options)
        self.assertTrue(report["lahf_stub_installed"])
        self.assertTrue(report["lahf_trampoline_linked"])
        self.assertFalse(report["trampoline_installed"])
        self.assertEqual(report["lahf_emulation_status"], "skipped")
        self.assertEqual(report["lahf_emulation_reason"], "#UD handler hook disabled")
        result, text = self.patch_file(synthetic_pe(partial_change=True), **options)
        self.assertTrue(result)
        self.assertIn("[*] LAHF/SAHF emulation: skipped", text)

    def test_skipped_with_no_other_patches_is_not_success(self):
        result, text = self.patch_file(emulate_cx16=False)
        self.assertFalse(result)
        self.assertIn("emulation: skipped", text)

    def test_invalid_pe_still_raises(self):
        with self.assertRaises(pefile.PEFormatError):
            self.patch_bytes(bytearray(b"not a PE image"))


if __name__ == "__main__":
    unittest.main()
