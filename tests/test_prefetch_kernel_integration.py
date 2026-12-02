"""Check the rebuilt dispatcher fits and is embedded with resolved targets."""
import contextlib
import io
from pathlib import Path
import struct
import unittest

import pefile

from src.patchers import kernel_cx16
from test_prefetch_safety import image


class PrefetchKernelIntegrationTests(unittest.TestCase):
    def kernel_image(self, caves=True):
        original = image(b"\xc3")
        data = bytearray(0x1400)
        data[:0x200] = original[:0x200]
        struct.pack_into("<I", data, 0x98 + 16, 0x1010)
        data[0x200:0x1200] = b"\x90" * 0x1000
        section_table = 0x98 + 0xF0
        struct.pack_into("<II", data, section_table + 8, 0x1000, 0x1000)
        struct.pack_into("<I", data, section_table + 16, 0x1000)
        struct.pack_into("<I", data, section_table + 40 + 20, 0x1200)
        struct.pack_into("<I", data, section_table + 40 + 36, 0xC0000040)
        data[0x200:0x206] = bytes.fromhex("4883ec0855c3")
        data[0x210:0x214] = bytes.fromhex("0f0d09c3")
        data[0x220:0x226] = bytes.fromhex("f0490fc70ac3")
        # Only the first cave can hold the new 501-byte trampoline. The
        # original request-order assignment incorrectly gave it to the shim.
        if caves:
            for off, size in [(0x300, 0x220), (0x600, 0x160), (0x800, 0x100)]:
                data[off:off + size] = b"\x00" * size
        return data

    def patch(self, data):
        with contextlib.redirect_stdout(io.StringIO()):
            return kernel_cx16.patch_kernel_cx16_bytes(
                data, use_symbol_gates=False, patch_cpu_features=False,
                handler_rva="0x1000", handler_back="0x1005", verbose=False)

    def test_trampoline_larger_than_worker_uses_the_larger_cave(self):
        patched, report = self.patch(self.kernel_image())
        self.assertTrue(report["trampoline_installed"])
        self.assertEqual(report["prefetchw_sites"], 1)
        self.assertEqual(report["cx16_sites_patched"], 1)
        self.assertEqual(len(patched), 0x1400)
        self.assertEqual(patched[0x200], 0xE9)
        trampoline_rva = 0x1005 + struct.unpack_from("<i", patched, 0x201)[0]
        self.assertEqual(trampoline_rva, 0x1100)
        blob = (Path(kernel_cx16.BLOB_DIR) / "tramp.bin").read_bytes()
        embedded = patched[0x300:0x300 + len(blob)]
        for marker, expected in [("e833333333", "worker"),
                                 ("e844444444", "worker"),
                                 ("e955667788", 0x1005),
                                 ("e999999999", 0x1600)]:
            tag = bytes.fromhex(marker)
            offset = blob.index(tag)
            target = trampoline_rva + offset + 5 + struct.unpack_from(
                "<i", embedded, offset + 1)[0]
            if expected == "worker":
                self.assertTrue(0x1400 <= target < 0x1560)
            else:
                self.assertEqual(target, expected)
            self.assertNotEqual(embedded[offset:offset + 5], tag)

    def test_missing_caves_adds_a_mapped_executable_section(self):
        original = self.kernel_image(caves=False)
        patched, report = self.patch(bytearray(original))
        self.assertTrue(report["code_section_added"])
        self.assertTrue(report["trampoline_installed"])
        with pefile.PE(data=bytes(patched)) as pe:
            self.assertEqual(pe.FILE_HEADER.NumberOfSections, 3)
            added = pe.sections[-1]
            self.assertEqual(added.Name.rstrip(b"\x00"), b".p4c")
            self.assertEqual(added.Characteristics, 0x60000020)
            self.assertEqual(pe.OPTIONAL_HEADER.SizeOfImage, 0x4000)
            target = 0x1005 + struct.unpack_from("<i", patched, 0x201)[0]
            self.assertEqual(target, added.VirtualAddress)
            self.assertEqual(target, 0x3000)
            self.assertEqual(added.PointerToRawData, len(original))
            self.assertTrue(added.Misc_VirtualSize >= len(
                (Path(kernel_cx16.BLOB_DIR) / "tramp.bin").read_bytes()))

    def test_no_section_header_slot_fails_before_appending_payload(self):
        data = self.kernel_image(caves=False)
        # The third header would start here; do not overwrite occupied bytes.
        data[0x1D8] = 0xAA
        original = bytes(data)
        pe = pefile.PE(data=bytes(data), fast_load=True)
        sections = kernel_cx16._sections(pe)
        with self.assertRaisesRegex(ValueError, "No unused PE header slot"):
            kernel_cx16._add_code_section(data, sections, b"\x90" * 501)
        self.assertEqual(data, original)


if __name__ == "__main__":
    unittest.main()
