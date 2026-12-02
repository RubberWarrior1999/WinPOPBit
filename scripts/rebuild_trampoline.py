"""Rebuild blobs/tramp.bin from src/asm/tramp.s with GNU binutils."""
import argparse
import hashlib
from pathlib import Path
import subprocess
import tempfile


def rebuild(root, wsl=False, check=False):
    root = Path(root).resolve()
    prefix = ["wsl.exe", "--exec"] if wsl else []
    with tempfile.TemporaryDirectory(dir=root) as temporary:
        directory = Path(temporary)
        subprocess.run(prefix + ["as", "--64", "-o", "tramp.o", "../src/asm/tramp.s"],
                       cwd=directory, check=True)
        subprocess.run(prefix + ["objcopy", "-O", "binary", "-j", ".text",
                                 "tramp.o", "tramp.bin"], cwd=directory, check=True)
        result = (directory / "tramp.bin").read_bytes()
    destination = root / "blobs/tramp.bin"
    if check:
        if destination.read_bytes() != result:
            raise ValueError("blobs/tramp.bin does not match src/asm/tramp.s")
    else:
        destination.write_bytes(result)
    print("tramp.bin: %d bytes, SHA256 %s" %
          (len(result), hashlib.sha256(result).hexdigest()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--wsl", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    rebuild(Path(__file__).resolve().parents[1], args.wsl, args.check)
