"""Read PlayStation executables and the data track of an ISO9660 CD image."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
import re
import struct
from typing import BinaryIO, Iterator

SECTOR_SIZE = 2048
MAX_IMAGE_SIZE = 4 * 1024 * 1024
_LAYOUTS = {"MODE1/2048": (2048, 0), "MODE1/2352": (2352, 16), "MODE2/2352": (2352, 24)}


def _cue_track(cue: Path) -> tuple[Path, tuple[int, int], int]:
    file = None
    layout = None
    raw = cue.read_bytes()
    try:
        sheet = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        sheet = raw.decode("latin1")
    for line in sheet.splitlines():
        if match := re.fullmatch(r'\s*FILE\s+(?:"([^"]+)"|(\S+))\s+BINARY\s*', line, re.I):
            if layout is not None:
                break
            file = cue.parent / (match[1] or match[2])
        elif match := re.fullmatch(r"\s*TRACK\s+01\s+(\S+)\s*", line, re.I):
            layout = _LAYOUTS.get(match[1].upper())
            if file is None or layout is None:
                break
        elif layout and (match := re.fullmatch(r"\s*INDEX\s+01\s+(\d+):(\d+):(\d+)\s*", line, re.I)):
            minutes, seconds, frames = map(int, match.groups())
            if seconds >= 60 or frames >= 75:
                raise ValueError("invalid track 01 INDEX 01 time in CUE")
            return file, layout, (minutes * 60 + seconds) * 75 + frames
        elif layout and re.match(r"\s*(?:FILE|TRACK)\s", line, re.I):
            break
    raise ValueError("CUE must describe a binary data track 01 with an INDEX 01")


@contextmanager
def open_disc(path: Path) -> Iterator[Disc]:
    is_cue = path.suffix.lower() == ".cue"
    image, layout, start = _cue_track(path) if is_cue else (path, None, 0)
    with image.open("rb") as file:
        for sector_bytes, user_offset in [layout] if layout else _LAYOUTS.values():
            disc = Disc(file, sector_bytes, user_offset, start)
            for lba in range(16, min(256, disc.sectors)):
                sector = disc.read_sector(lba)
                if sector[1:7] != b"CD001\x01" or sector[0] == 255:
                    break
                if sector[0] == 1:
                    _, root_lba, root_size, _ = disc.record(sector[156:])
                    disc.root = root_lba, root_size
                    yield disc
                    return
    raise ValueError("no ISO9660 primary volume descriptor in the data track")


class Disc:
    def __init__(self, file: BinaryIO, sector_bytes: int, user_offset: int, start: int):
        self.file = file
        self.sector_bytes = sector_bytes
        self.user_offset = user_offset
        self.start = start
        self.sectors = file.seek(0, 2) // sector_bytes - start
        self.root: tuple[int, int]

    def read_sector(self, lba: int) -> bytes:
        if not 0 <= lba < self.sectors:
            raise ValueError("ISO9660 extent is outside the disc image")
        self.file.seek((lba + self.start) * self.sector_bytes + self.user_offset)
        data = self.file.read(SECTOR_SIZE)
        if len(data) != SECTOR_SIZE:
            raise ValueError("truncated data sector")
        return data

    @staticmethod
    def record(data: bytes) -> tuple[str, int, int, int]:
        if len(data) < 34 or not 34 <= data[0] <= len(data) or not 1 <= data[32] <= data[0] - 33:
            raise ValueError("invalid ISO9660 directory record")
        name = data[33 : 33 + data[32]].decode("latin1").split(";")[0].upper()
        lba = struct.unpack_from("<I", data, 2)[0] + data[1]
        size = struct.unpack_from("<I", data, 10)[0]
        return name, lba, size, data[25]

    def _sectors(self, lba: int, size: int) -> Iterator[bytes]:
        count = (size + SECTOR_SIZE - 1) // SECTOR_SIZE
        if lba + count > self.sectors:
            raise ValueError("ISO9660 extent is outside the disc image")
        for index in range(count):
            yield self.read_sector(lba + index)[:min(SECTOR_SIZE, size - index * SECTOR_SIZE)]

    def _find(self, directory: tuple[int, int], name: str) -> tuple[int, int, int] | None:
        for sector in self._sectors(*directory):
            offset = 0
            while offset < len(sector) and sector[offset]:
                length = sector[offset]
                record = sector[offset : offset + length]
                child, lba, size, flags = self.record(record)
                if child == name:
                    if flags & 0x80 or record[26] or record[27]:
                        raise ValueError(f"unsupported ISO9660 extent for {name}")
                    return lba, size, flags
                offset += length
        return None

    def read_file(self, path: str) -> bytes:
        parts = path.replace("\\", "/").strip("/").upper().split("/")
        directory = self.root
        for index, name in enumerate(parts):
            record = self._find(directory, name.split(";")[0])
            is_last = index == len(parts) - 1
            if record is None or bool(record[2] & 2) == is_last:
                raise FileNotFoundError(f"{path} was not found on the disc")
            lba, size, _ = record
            directory = lba, size
        if size > MAX_IMAGE_SIZE:
            raise ValueError(f"disc file is too large: {path}")
        return b"".join(self._sectors(lba, size))

    def boot_file(self) -> str:
        try:
            config = self.read_file("SYSTEM.CNF")
        except FileNotFoundError:
            return "PSX.EXE"
        match = re.search(rb"^\s*BOOT\s*=\s*cdrom:\s*([^\s;]+)", config, re.I | re.M)
        if match is None:
            raise ValueError("SYSTEM.CNF has no BOOT = cdrom: entry; supply a disc profile")
        return match[1].decode("latin1")


@dataclass(frozen=True)
class Executable:
    pc: int
    gp: int
    base: int
    text: bytes
    bss_start: int
    bss_size: int
    stack: int | None


def exact_lz_decompress(src: bytes, expected_size: int) -> bytes:
    """Decode the Exact LZ stream used by supported compressed PEX overlays."""
    pos = 0
    def byte() -> int:
        nonlocal pos
        if pos == len(src):
            raise ValueError("truncated Exact LZ stream")
        value = src[pos]
        pos += 1
        return value

    flags = byte()
    bits_left = 7

    def read_bit() -> int:
        nonlocal flags, bits_left
        if bits_left == 0:
            flags = byte()
            bits_left = 8
        bits_left -= 1
        return (flags >> bits_left) & 1

    out = bytearray()
    out.append(byte())

    while True:
        if read_bit() == 0:
            if len(out) >= expected_size:
                raise ValueError("Exact LZ output exceeds the declared size")
            out.append(byte())
            continue
        long_dist = read_bit()
        b = byte()
        raw_off = 0xFFFFFF00 | b
        if long_dist == 0:
            if b == 0:
                break
        else:
            for _ in range(4):
                raw_off = ((raw_off << 1) & 0xFFFFFFFF) | read_bit()
            raw_off = (raw_off - 0xFF) & 0xFFFFFFFF
        dist = (0 - raw_off) & 0xFFFFFFFF
        len_m1 = 1
        if read_bit() != 0:
            while True:
                val = read_bit()
                len_m1 = (len_m1 << 1) | val
                if len_m1 >= expected_size:
                    raise ValueError("Exact LZ back-reference exceeds the declared size")
                if read_bit() == 0:
                    break
        back = len(out) - dist
        if back < 0 or back >= len(out) or len(out) + len_m1 + 1 > expected_size:
            raise ValueError("invalid Exact LZ back-reference")
        for _ in range(len_m1 + 1):
            out.append(out[back])
            back += 1

    if len(out) != expected_size:
        raise ValueError(f"Exact LZ size mismatch: got {len(out)}, expected {expected_size}")
    return bytes(out)


def load_executable(data: bytes) -> Executable:
    if len(data) < 0x800 or data[:8] != b"PS-X EXE":
        raise ValueError("missing or truncated PS-X EXE header")
    pc, gp, base, size = struct.unpack_from("<4I", data, 0x10)
    bss_start, bss_size, stack_base, stack_offset = struct.unpack_from("<4I", data, 0x28)
    if not 4 <= size <= 0x200000 or (pc | base | size) & 3 or base + size > 1 << 32:
        raise ValueError("invalid PS-X EXE address or text size")
    if not base <= pc < base + size:
        raise ValueError("PS-X EXE entry point is outside the text image")
    body = data[0x800:]
    if len(body) == size:
        text = body
    elif len(body) >= 4 and struct.unpack_from(">I", body)[0] == size:
        text = exact_lz_decompress(body[4:], size)
    elif len(body) > size and not any(body[size:]):
        text = body[:size]
    else:
        raise ValueError("text size mismatch or unsupported PEX compression")
    stack = (stack_base + stack_offset) & 0xFFFFFFFF if stack_base else None
    return Executable(pc, gp, base, text, bss_start, bss_size, stack)
