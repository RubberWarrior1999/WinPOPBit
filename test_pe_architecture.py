"""Architecture preflight using real PE parsing and controlled patch engines."""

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

from src.patchers import _pe_input
from test_pe_input_validation import CASES, make_pe


# Independent expectations for the instructions implemented by each patcher.
SUPPORTED = {
    "kernel_cx16": {"x64"}, "kernel_sse42": {"x64"}, "winload": {"x64"},
    "kernel_nx": {"x86"}, "hal_nx": {"x86"}, "winload_nx": {"x86"},
    "provtool_exit": {"x86", "x64"},
}


def machine_pe(machine, is64=True):
    data = bytearray(make_pe(is64))
    struct.pack_into("<H", data, 0x84, machine)
    return bytes(data)


VARIANTS = {
    "x86": make_pe(False), "x64": make_pe(),
    "armnt": machine_pe(0x1C4, False), "arm64": machine_pe(0xAA64),
    "arm64ec": machine_pe(0xA641), "arm64x": machine_pe(0xA64E),
    "ia64": machine_pe(0x200), "unknown_zero": machine_pe(0),
    "unknown_ffff": machine_pe(0xFFFF),
    "amd64_with_pe32": machine_pe(0x8664, False),
    "i386_with_pe32_plus": machine_pe(0x14C),
}


class ArchitectureHelperTests(unittest.TestCase):
    def test_real_parser_matrix(self):
        for key in SUPPORTED:
            for variant, data in VARIANTS.items():
                with self.subTest(patcher=key, variant=variant):
                    original = bytearray(data)
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output):
                        result = _pe_input.validate_pe_input(original, "fixture.exe", patcher=key)
                    self.assertIs(result, variant in SUPPORTED[key])
                    self.assertEqual(original, data)
                    if not result:
                        self.assertIn("Incompatible PE architecture for " + key, output.getvalue())
                        machine = struct.unpack_from("<H", data, 0x84)[0]
                        magic = struct.unpack_from("<H", data, 0x98)[0]
                        self.assertIn(f"Machine=0x{machine:04X}, Magic=0x{magic:04X}", output.getvalue())
                        self.assertIn("expected " + " or ".join(name for name in ("x86", "x64") if name in SUPPORTED[key]), output.getvalue())

    def test_structural_only_api_retains_non_x86_support(self):
        self.assertTrue(_pe_input.validate_pe_input(VARIANTS["arm64"], "arm64.exe"))

    def test_unknown_policy_is_not_silently_accepted(self):
        with mock.patch.object(_pe_input.pefile, "PE") as parser:
            with self.assertRaisesRegex(ValueError, "Unknown PE architecture policy"):
                _pe_input.validate_pe_input(make_pe(), "fixture.exe", patcher="typo")
            parser.assert_not_called()

    def lifecycle(self, data, expected):
        image = pefile.PE(data=data, fast_load=True)
        close = image.close
        self.addCleanup(close)
        image.close = mock.Mock(wraps=close)
        parser = mock.Mock(return_value=image)
        library = types.SimpleNamespace(PE=parser, PEFormatError=pefile.PEFormatError)
        with mock.patch.object(_pe_input, "pefile", library), contextlib.redirect_stdout(io.StringIO()):
            self.assertIs(_pe_input.validate_pe_input(bytearray(data), "fixture.exe", patcher="winload"), expected)
        parser.assert_called_once_with(data=data, fast_load=True)
        image.close.assert_called_once_with()

    def test_one_parser_closed_on_compatible_architecture(self):
        self.lifecycle(make_pe(), True)

    def test_one_parser_closed_on_incompatible_architecture(self):
        self.lifecycle(VARIANTS["arm64"], False)

    def test_policies_cover_registered_file_wrappers(self):
        from src.patchers import PATCHER_REGISTRY
        self.assertEqual(set(SUPPORTED), set(PATCHER_REGISTRY))


class ArchitectureWrapperTests(unittest.TestCase):
    def matrix(self, case, variant):
        module, key, wrapper_name, engine_name = case
        data, compatible = VARIANTS[variant], variant in SUPPORTED[key]
        for mode in ("existing", "new", "in_place"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = pathlib.Path(directory)
                src, dst = root / "input.exe", root / "output.exe"
                src.write_bytes(data)
                if mode == "existing":
                    dst.write_bytes(b"previous output")
                output = io.StringIO()
                report = dict(lahf_emulation_status="installed", lahf_emulation_reason="fixture",
                              cpuid_table_patched=False, lax_table_patched=False,
                              prefetchw_sites=0, cx16_sites_patched=0)
                with mock.patch.object(module, engine_name, return_value=(bytearray(data), report)) as engine, \
                     mock.patch.object(module, "write_staged_output", return_value=True) as publish, \
                     mock.patch.object(module, "fix_pe_checksum") as checksum, \
                     contextlib.redirect_stdout(output):
                    wrapper = getattr(module, wrapper_name)
                    result = wrapper(str(src), str(src)) if mode == "in_place" else wrapper(str(src), str(dst))
                    self.assertIs(result, compatible)
                    if compatible:
                        self.assertEqual(engine.call_count, 1)
                        self.assertEqual(engine.call_args.args[0], bytearray(data))
                        publish.assert_called_once_with(bytearray(data), str(src if mode == "in_place" else dst), checksum)
                    else:
                        engine.assert_not_called()
                        publish.assert_not_called()
                        self.assertIn("Incompatible PE architecture for " + key, output.getvalue())
                        self.assertIn(str(src), output.getvalue())
                        self.assertNotIn("[+] Written", output.getvalue())
                    checksum.assert_not_called()
                self.assertEqual(src.read_bytes(), data)
                if mode == "existing":
                    self.assertEqual(dst.read_bytes(), b"previous output")
                else:
                    self.assertFalse(dst.exists())
                self.assertEqual(set(root.iterdir()), {src, dst} if mode == "existing" else {src})

    def cli_rejects(self, case):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            src, dst = root / "input.exe", root / "output.exe"
            src.write_bytes(VARIANTS["arm64"])
            dst.write_bytes(b"previous output")
            script = pathlib.Path(case[0].__file__).resolve().parents[2] / "winpopbit.py"
            result = subprocess.run([sys.executable, str(script), "patch", case[1], "-i", str(src), "-o", str(dst)],
                                    cwd=script.parent, capture_output=True, text=True)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn("Traceback", result.stderr)
            self.assertIn("Incompatible PE architecture for " + case[1], result.stdout)
            self.assertEqual(src.read_bytes(), VARIANTS["arm64"])
            self.assertEqual(dst.read_bytes(), b"previous output")
            self.assertEqual(set(root.iterdir()), {src, dst})

    def options_cannot_override(self, case):
        with tempfile.TemporaryDirectory() as directory:
            src = pathlib.Path(directory) / "input.exe"
            src.write_bytes(VARIANTS["arm64"])
            options = dict(patcher=None, architecture="x64", validate_pe=False,
                           verify_prefetchw=False, patch_ci_filter=False, patch_boot_options=False)
            with mock.patch.object(case[0], case[3]) as engine, \
                 mock.patch.object(case[0], "write_staged_output") as publish, \
                 contextlib.redirect_stdout(io.StringIO()):
                self.assertFalse(getattr(case[0], case[2])(str(src), str(src), **options))
                engine.assert_not_called()
                publish.assert_not_called()
            self.assertEqual(src.read_bytes(), VARIANTS["arm64"])


def matrix_test(case, variant):
    def test(self):
        self.matrix(case, variant)
    return test


def case_test(case, method):
    def test(self):
        getattr(self, method)(case)
    return test


for case in CASES:
    for variant in VARIANTS:
        setattr(ArchitectureWrapperTests, "test_" + case[1] + "_" + variant, matrix_test(case, variant))
    for method in ("cli_rejects", "options_cannot_override"):
        setattr(ArchitectureWrapperTests, "test_" + case[1] + "_" + method, case_test(case, method))


if __name__ == "__main__":
    unittest.main()
