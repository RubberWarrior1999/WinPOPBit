# PREFETCHW prefix and dispatcher correction

The verified scanner now recognizes the complete instruction, including REX,
address-size and segment prefixes. For example, `41 0F 0D 09` starts at `41`,
not at `0F`. Previously that instruction was left behind even when its boundary
was known. Returned RVAs now identify the complete instruction's first byte.

Unprefixed sites retain the existing length-preserving `0F 1F /0` replacement.
Prefixed sites are replaced entirely with single-byte NOPs. Verification is
still enabled by default; data, instruction immediates and unreached candidates
are not automatically rewritten. Export decode seeds are explicitly loaded
when opening the PE with `fast_load=True`. Only AMD64 images are supported.

The rebuilt `blobs/tramp.bin` consumes supported prefixes, accepts only the
memory form of `0F 0D /1`, and calculates ModR/M, SIB and displacement lengths.
In particular, a SIB with `mod=0, base=5` has a four-byte displacement even
though the ModR/M `r/m` field is 4. The saved RIP advances by the complete
instruction length; registers and saved flags are preserved by the dispatcher.
LOCK/REP prefixes, other opcode groups, register forms and overlong encodings
follow the original exception path.

The dispatcher reads instruction bytes only within the faulting RIP's current
4 KiB page and the architectural 15-byte limit. Cross-page forms are forwarded
to Windows; they are not transparently emulated by this fast path. The initial
CX16 discriminator is also bounded before its dword/ModR/M reads. The code
assumes a genuine faulting instruction page; this is not a general-purpose
safe-copy facility for arbitrary user addresses.

The larger trampoline also requires matching automatically selected caves to
requested blobs by size. The shim is no longer assumed to be the largest blob.
When the image lacks enough caves, unpinned blobs are placed in a new executable
section. Its unused header slot is checked before writing; section count,
image size and code size are updated. An image without header space is rejected.
Keep the rebuilt assembly and binary together when applying this change.

## Validation

Run the Python regressions with `pefile` and `capstone` installed:

```sh
python -m unittest discover -s tests -v
```

The tests cover real Windows 8.1 prefix examples, false byte matches, exported
leaf functions, default verification, file/checksum behavior, and placement and
relocation of a trampoline larger than its worker, new-section mapping and
rejection of an occupied header slot. There are 27 test methods.

Rebuild and verify the shipped blob with GNU binutils:

```sh
python scripts/rebuild_trampoline.py --check
```

On Windows with binutils in WSL, add `--wsl`. Without `--check` this command
updates `blobs/tramp.bin` from `src/asm/tramp.s`.

The self-contained TCG test uses the shipped blob, real interrupt gates, a TSS,
user/kernel transitions, SWAPGS and IRET. It checks 5,533 cases at each of CPL0
and CPL3: every SIB scale/index/base combination for three ModR/M memory modes
and seven prefix variants, unsupported forms and page-boundary cases. The code
page's next page is unmapped. Expected valid instruction lengths come from
Capstone. The harness replaces only the blob's existing relocation placeholders.

From the repository root, build and run on Linux/WSL:

```sh
python tests/tcg/build_probe.py
cd build_workspace/prefetch-tcg
as --32 -o full-trap-probe.o full-trap-probe.s
ld -m elf_i386 -T link.ld -o full-trap-probe.elf full-trap-probe.o
python ../../tests/tcg/run_probe.py --directory .
```

Both runs use `-accel tcg,thread=single`, one vCPU, 64 MiB, no disks and no
network, with CX16 and NX enabled and PREFETCHW CPUID on/off. QEMU 10.2.1 passed
11,066 full-dispatcher cases per configuration, with zero failures. The checks
include 15 general registers, saved RIP/RFLAGS/RSP/CS, DF, GS pairing, fallback
and page boundaries. This is single-CPU validation, not SMP validation.

**Exception injection is explicit:** a software interrupt delivers vector 6
and redirects its saved RIP to the original instruction bytes. This tests the
dispatcher even when TCG does not generate a native fault. The native controls
confirmed that UD2 faults but PREFETCHW does not, even with its CPUID bit hidden.

Separate offline checks on Windows 8.1 x64 kernel/ntdll version 6.3.9600.17415
patched 1,449/115 verified instructions, including 129/17 prefixed instructions.
The examined winload.exe/efi 6.3.9600.17238 had no byte candidates. Original files
were unchanged; output sizes, intended byte changes and PE checksums passed.
Two kernel candidates and three ntdll candidates remain outside the verified
decode graph and are not classified as false positives or silently patched.

These checks do not establish a complete Windows 8.1 installation, native
physical-CPU compatibility, or support for cross-page PREFETCHW instructions.
CPU feature gates, CX16 shim correctness, CI/BCD setup and other boot paths
remain separate from the PREFETCHW correction.
