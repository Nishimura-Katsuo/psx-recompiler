"""Write a synthetic PS-X EXE that returns 42 and stores a word in RAM."""

import argparse
from pathlib import Path
import struct

ENTRY = 0x80010000
WORDS = (
    0x3C088001,  # lui t0, 0x8001
    0x24090028,  # addiu t1, zero, 40
    0xAD090100,  # sw t1, 0x100(t0)
    0x8D0A0100,  # lw t2, 0x100(t0)
    0x254B0001,  # addiu t3, t2, 1 (reads the old value of t2)
    0x11600003,  # beq t3, zero, failure
    0x014B1021,  # addu v0, t2, t3 (branch delay slot)
    0x03E00008,  # jr ra
    0x24420001,  # addiu v0, v0, 1 (return delay slot)
    0x0000000D,  # failure: break
)


def make_exe(words=WORDS, entry=ENTRY):
    text = struct.pack(f"<{len(words)}I", *words)
    header = bytearray(0x800)
    header[:8] = b"PS-X EXE"
    struct.pack_into("<4I", header, 0x10, entry, 0, entry, len(text))
    return header + text


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("xb") as file:
        file.write(make_exe())
