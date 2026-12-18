#!/usr/bin/env python3
"""Converts a RISC-V ELF64 executable into a HuxVM HXRV v1 container, written as hex text.

Author tooling for the conformance vectors, never on the deploy or execution path: the chain
only sees containers, and `validate_program` checks every one. This converter is strict anyway,
so a build that does not have the HuxVM shape fails here instead of producing a misleading
vector. It accepts exactly what `env/link.x` produces:

- one loadable executable segment, at CODE_BASE, with no bss of its own;
- loadable data segments at DATA_BASE or above, laid out contiguously from DATA_BASE, the
  zero-filled tail of the last one becoming the container's bss;
- an entry point inside the code, on an instruction boundary.

The container format is crates/hux-vm/src/container.rs's:

    "HXRV" | version 1 | 3 zero bytes | entry | code_len | data_len | bss_len | stack_len
    then the code, then the data; integers little-endian u32.

Usage: elf2hxrv.py INPUT.elf OUTPUT.hxrv.hex [--stack BYTES]
"""

import argparse
import struct
import sys

# The address map: crates/hux-vm/src/profile.rs. These are consensus constants there; here they
# only check the build.
CODE_BASE = 0x1000_0000
DATA_BASE = 0x0001_0000
STACK_ALIGN = 16

PT_LOAD = 1
PF_X = 1
EM_RISCV = 243
HEX_BYTES_PER_LINE = 32


class ShapeError(Exception):
    """The ELF is not one that env/link.x produces."""


def segments(elf: bytes):
    """Yields (flags, vaddr, file bytes, memsz) for each PT_LOAD segment with memory."""
    if elf[:6] != b"\x7fELF\x02\x01":
        raise ShapeError("not a little-endian ELF64 file")
    (machine,) = struct.unpack_from("<H", elf, 18)
    if machine != EM_RISCV:
        raise ShapeError(f"machine {machine}, not RISC-V")
    (phoff,) = struct.unpack_from("<Q", elf, 32)
    phentsize, phnum = struct.unpack_from("<HH", elf, 54)
    for k in range(phnum):
        at = phoff + k * phentsize
        kind, flags, offset, vaddr, _paddr, filesz, memsz, _align = struct.unpack_from(
            "<IIQQQQQQ", elf, at
        )
        if kind != PT_LOAD or memsz == 0:
            continue
        if offset + filesz > len(elf):
            raise ShapeError(f"segment at {vaddr:#x} runs past the end of the file")
        yield flags, vaddr, elf[offset : offset + filesz], memsz


def to_container(elf: bytes, stack_len: int) -> bytes:
    """The HXRV v1 container for `elf`, declaring `stack_len` bytes of stack."""
    if stack_len <= 0 or stack_len % STACK_ALIGN != 0:
        raise ShapeError(f"stack length {stack_len} is not a positive multiple of {STACK_ALIGN}")
    (entry,) = struct.unpack_from("<Q", elf, 24)

    code = None
    data_segments = []
    for flags, vaddr, body, memsz in segments(elf):
        if flags & PF_X:
            if code is not None:
                raise ShapeError("more than one executable segment")
            if vaddr != CODE_BASE or memsz != len(body):
                raise ShapeError(f"executable segment at {vaddr:#x}, {memsz} bytes in memory")
            code = body
        else:
            if vaddr < DATA_BASE or vaddr >= CODE_BASE:
                raise ShapeError(f"data segment at {vaddr:#x}, outside the data region")
            data_segments.append((vaddr, body, memsz))
    if code is None:
        raise ShapeError("no executable segment")
    if not code or len(code) % 4:
        raise ShapeError(f"{len(code)} bytes of code is not a whole number of instructions")
    if not CODE_BASE <= entry < CODE_BASE + len(code) or entry % 4:
        raise ShapeError(f"entry {entry:#x} is not an instruction in the code")

    # Lay the data out from DATA_BASE. Only the last segment may end in zero fill (bss): a gap of
    # zeros between segments is written out as data, so the layout matches the ELF exactly.
    data_segments.sort()
    data = bytearray()
    bss_len = 0
    for index, (vaddr, body, memsz) in enumerate(data_segments):
        at = vaddr - DATA_BASE
        if at < len(data) + bss_len:
            raise ShapeError(f"data segment at {vaddr:#x} overlaps the one before it")
        data += bytes(at - len(data))
        data += body
        tail = memsz - len(body)
        if tail and index != len(data_segments) - 1:
            data += bytes(tail)  # zero fill between segments stays explicit
        else:
            bss_len = tail

    header = b"HXRV" + bytes([1, 0, 0, 0])
    header += struct.pack(
        "<IIIII", entry - CODE_BASE, len(code), len(data), bss_len, stack_len
    )
    return header + code + bytes(data)


def to_hex_lines(blob: bytes) -> str:
    """`blob` as lowercase hex, HEX_BYTES_PER_LINE bytes per line, as tests/common reads it."""
    return "".join(
        blob[at : at + HEX_BYTES_PER_LINE].hex() + "\n"
        for at in range(0, len(blob), HEX_BYTES_PER_LINE)
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("elf", help="the input ELF64 executable")
    parser.add_argument("out", help="the output .hxrv.hex file")
    parser.add_argument("--stack", type=int, default=4096, help="stack bytes (default 4096)")
    args = parser.parse_args()
    with open(args.elf, "rb") as source:
        elf = source.read()
    try:
        container = to_container(elf, args.stack)
    except (ShapeError, struct.error) as error:
        print(f"{args.elf}: {error}", file=sys.stderr)
        return 1
    with open(args.out, "w", encoding="ascii", newline="\n") as sink:
        sink.write(to_hex_lines(container))
    return 0


if __name__ == "__main__":
    sys.exit(main())
