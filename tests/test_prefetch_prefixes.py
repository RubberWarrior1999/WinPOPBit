"""Regression cases found in the Windows 8.1 PREFETCHW inspection."""
import contextlib
import io
import struct
import unittest

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

from src.patchers import prefetch
from test_prefetch_safety import image


class PrefetchPrefixTests(unittest.TestCase):
    def patch(self, data):
        with contextlib.redirect_stdout(io.StringIO()):
            return prefetch.neutralize_prefetchw(data)

    def test_real_windows81_prefixed_instructions_are_fully_neutralized(self):
        for encoding in ["410f0d8f90040000", "410f0d0b", "410f0d09",
                         "67410f0d0c2500000000", "660f0d09", "650f0d09"]:
            with self.subTest(encoding=encoding):
                instruction = bytes.fromhex(encoding)
                original = image(instruction + b"\xc3")
                data = bytearray(original)
                self.assertEqual(self.patch(data), [0x1000])
                expected = bytearray(original)
                expected[0x200:0x200 + len(instruction)] = b"\x90" * len(instruction)
                self.assertEqual(data, expected)
                self.assertTrue(all(i.mnemonic == "nop" for i in
                    Cs(CS_ARCH_X86, CS_MODE_64).disasm(
                        bytes(data[0x200:0x200 + len(instruction)]), 0x1000)))
                self.assertEqual(self.patch(data), [])

    def test_returned_rva_is_prefix_start_after_other_code(self):
        data = image(bytes.fromhex("90 41 0f 0d 09 c3"))
        self.assertEqual(self.patch(data), [0x1001])

    def test_prefixed_bytes_in_a_mov_immediate_and_data_are_not_rewritten(self):
        data = image(bytes.fromhex("48 b8 41 0f 0d 09 00 00 00 00 41 0f 0d 09 c3"),
                     extra=bytes.fromhex("41 0f 0d 09"))
        expected = bytearray(data)
        expected[0x20A:0x20E] = b"\x90" * 4
        self.assertEqual(self.patch(data), [0x100A])
        self.assertEqual(data, expected)

    def test_exported_leaf_function_is_an_explicit_decode_seed(self):
        data = image(b"\xc3" + b"\xcc" * 47 + bytes.fromhex("410f0d09c3"))
        struct.pack_into("<II", data, 0x98 + 112, 0x2000, 0x80)
        struct.pack_into("<IIHHIIIIIII", data, 0x400,
                         0, 0, 0, 0, 0x2060, 1, 1, 0, 0x2040, 0, 0)
        struct.pack_into("<I", data, 0x440, 0x1030)
        data[0x460:0x465] = b"test\0"
        self.assertEqual(self.patch(data), [0x1030])
        self.assertEqual(data[0x230:0x235], b"\x90" * 4 + b"\xc3")

    def test_15_byte_instruction_is_replaced_without_changing_following_ret(self):
        instruction = b"\x66" * 12 + bytes.fromhex("0f0d09")
        data = image(instruction + b"\xc3")
        self.assertEqual(self.patch(data), [0x1000])
        self.assertEqual(data[0x200:0x210], b"\x90" * 15 + b"\xc3")

    def test_lock_prefix_is_not_treated_as_valid_prefetchw(self):
        data = image(bytes.fromhex("f00f0d09c3"))
        original = bytes(data)
        with self.assertRaises(ValueError):
            self.patch(data)
        self.assertEqual(data, original)

    def test_non_amd64_image_is_rejected_without_mutation(self):
        data = image(bytes.fromhex("410f0d09c3"))
        struct.pack_into("<H", data, 0x84, 0x14C)
        original = bytes(data)
        with self.assertRaisesRegex(ValueError, "AMD64"):
            self.patch(data)
        self.assertEqual(data, original)


if __name__ == "__main__":
    unittest.main()
