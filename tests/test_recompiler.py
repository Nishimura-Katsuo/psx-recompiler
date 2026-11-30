import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from examples.make_smoke_exe import ENTRY, make_exe
from psx_recompiler.disc import load_executable

ROOT = Path(__file__).resolve().parents[1]


def directory_record(name, lba, size, flags=0):
    record = bytearray(33 + len(name) + (len(name) % 2 == 0))
    record[0] = len(record)
    struct.pack_into("<I", record, 2, lba)
    struct.pack_into(">I", record, 6, lba)
    struct.pack_into("<I", record, 10, size)
    struct.pack_into(">I", record, 14, size)
    record[25], record[32] = flags, len(name)
    record[33 : 33 + len(name)] = name
    return record


def make_disc(sector_size, user_offset, start=0):
    exe = make_exe()
    overlay = make_exe((0x03E00008, 0x24020007), entry=0x80030000)
    cnf = b"BOOT = cdrom:\\GAME\\TEST.EXE;1\r\n"
    disc = bytearray((25 + start) * sector_size)

    def write(lba, data, offset=0):
        pos = (lba + start) * sector_size + user_offset + offset
        disc[pos : pos + len(data)] = data

    write(16, b"\x01CD001\x01")
    write(16, directory_record(b"\0", 18, 2048, 2), 156)
    write(17, b"\xffCD001\x01")
    write(18, directory_record(b"SYSTEM.CNF;1", 20, len(cnf)) + directory_record(b"GAME", 19, 2048, 2))
    write(19, directory_record(b"TEST.EXE;1", 21, len(exe)) + directory_record(b"OTHER.EXE;1", 23, len(overlay)))
    write(20, cnf)
    write(21, exe[:2048])
    write(22, exe[2048:])
    write(23, overlay[:2048])
    write(24, overlay[2048:])
    return disc


class RecompilerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="psx recomp test ")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "generated C"

    def cli(self, *args, success=True):
        result = subprocess.run(
            [sys.executable, "-m", "psx_recompiler", "--out", str(self.out), *map(str, args)],
            cwd=ROOT, text=True, capture_output=True, timeout=30,
        )
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertEqual(result.returncode, 1, result.stderr)
        return result

    def manifest(self):
        return json.loads((self.out / "manifest.json").read_text(encoding="utf-8"))

    def test_native_execution(self):
        exe = self.root / "smoke.exe"
        exe.write_bytes(make_exe())
        profile = self.root / "profile.toml"
        profile.write_text('[seeds]\nmain = [0x80010014]\n', encoding="utf-8")
        for use_profile in (False, True):
            with self.subTest(seed_after_load_delay=use_profile):
                self.out = self.root / f"generated C {use_profile}"
                self.out.mkdir()
                args = ("--config", profile) if use_profile else ()
                self.cli("--exe", exe, *args)
                self.assertEqual(self.manifest()["modules"]["main"]["functions"], 2 if use_profile else 1)
                self.check_native_execution(exe)

    def check_native_execution(self, exe):
        self.assertEqual(self.manifest()["warnings"], [])
        self.assertEqual((self.out / "modules/main.bin").read_bytes(), exe.read_bytes()[0x800:])
        host = self.root / "smoke-host.exe"
        compiler = os.environ.get("CC", "clang" if os.name == "nt" else "cc")
        sources = sorted(self.out.glob("recomp_*.c"))
        result = subprocess.run(
            [compiler, "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", self.out,
             ROOT / "examples/smoke_host.c", *sources, "-o", host],
            text=True, capture_output=True, timeout=45,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        result = subprocess.run(
            [host, self.out / "modules/main.bin"], text=True, capture_output=True, timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "v0 = 42")

    def test_disc_boot_formats(self):
        for suffix, size, offset, start in (("iso", 2048, 0, 0), ("bin", 2352, 16, 0), ("cue", 2352, 24, 2)):
            with self.subTest(format=suffix):
                self.out = self.root / suffix
                disc = self.root / f"test.{suffix}"
                if suffix == "cue":
                    disc.write_text('FILE "Test Track.bin" BINARY\n'
                                    '  TRACK 01 MODE2/2352\n'
                                    '    INDEX 00 00:00:00\n'
                                    '    INDEX 01 00:00:02\n'
                                    '  TRACK 02 AUDIO\n', encoding="utf-8")
                    image = self.root / "Test Track.bin"
                else:
                    image = disc
                image.write_bytes(make_disc(size, offset, start))
                self.cli("--disc", disc)
                self.assertEqual(self.manifest()["modules"]["main"]["entry"], f"{ENTRY:08x}")
                self.assertEqual((self.out / "modules/main.bin").read_bytes(), make_exe()[0x800:])

    def test_disc_profile_and_hle(self):
        disc = self.root / "test.iso"
        disc.write_bytes(make_disc(2048, 0))
        profile = self.root / "profile.toml"
        profile.write_text(
            '[[executables]]\nname = "boot"\nfile = "GAME/TEST.EXE"\nhosts_overlays = true\n'
            '[[overlays]]\nname = "extra"\nfile = "GAME/OTHER.EXE"\n'
            '[seeds]\nboot = [0x80010024]\n[hle.extra]\n"80030000" = "host_extra"\n',
            encoding="utf-8",
        )
        self.cli("--disc", disc, "--config", profile)
        modules = self.manifest()["modules"]
        self.assertEqual(set(modules), {"boot", "extra"})
        self.assertEqual(modules["boot"]["functions"], 2)
        self.assertFalse((self.out / "recomp_extra_000.c").exists())
        self.assertIn("host_extra", (self.out / "recomp_table.c").read_text())

    def test_truncated_exe_and_existing_output(self):
        exe = self.root / "bad.exe"
        exe.write_bytes(make_exe()[:-1])
        result = self.cli("--exe", exe, success=False)
        self.assertIn("text size mismatch", result.stderr)
        self.assertFalse(self.out.exists())

        self.out.mkdir()
        existing = self.out / "keep.txt"
        existing.write_text("keep")
        result = self.cli("--exe", exe, success=False)
        self.assertIn("new or empty directory", result.stderr)
        self.assertEqual(existing.read_text(), "keep")

    def test_missing_delay_slot_generates_a_diagnostic(self):
        exe = self.root / "truncated-code.exe"
        exe.write_bytes(make_exe((0x03E00008,)))
        self.cli("--exe", exe)
        self.assertIn("invalid delay slot", self.manifest()["warnings"][0])
        self.assertIn("psx_invalid", (self.out / "recomp_main_000.c").read_text())

    def test_load_at_image_end_generates_a_diagnostic(self):
        exe = self.root / "truncated-code.exe"
        exe.write_bytes(make_exe((0x8C020000,)))
        self.cli("--exe", exe)
        self.assertIn("runs out of code", self.manifest()["warnings"][0])

    def test_indirect_jumps_use_fallback_when_patterns_do_not_match(self):
        cases = (
            (0x3C088001, 0x01094021, 0x8D0A0017, 0, 0x01400008, 0),  # Unaligned table base.
            (0x240800A0, 0x01000008, 0x2409FFFF),  # Out-of-range BIOS function.
        )
        for index, words in enumerate(cases):
            with self.subTest(words=words):
                self.out = self.root / str(index)
                exe = self.root / "indirect.exe"
                exe.write_bytes(make_exe(words))
                self.cli("--exe", exe)
                sources = (self.out / "recomp_main_000.c").read_text()
                self.assertIn("psx_call(c, target)", sources)
                self.assertNotIn("psx_bios_call", sources)

    def test_jump_table_bound_follows_the_shifted_index(self):
        patterns = (
            ("psyq_with_unrelated_compare", 0x2CAF0001, 0x34090002, 0x0124482B, 0x15200007),
            ("psyq_without_unrelated_compare", 0, 0x34090002, 0x0124482B, 0x15200007),
            ("index_less_than_const", 0x2CAF0001, 0x24090003, 0x0089482B, 0x11200007),
            ("unsigned_immediate", 0x2CAF0001, 0, 0x2C890003, 0x11200007),
        )
        for name, unrelated, constant, comparison, branch in patterns:
            with self.subTest(pattern=name):
                self.out = self.root / name
                exe = self.root / "switch.exe"
                exe.write_bytes(make_exe((
                    unrelated, 0, constant, comparison, branch,
                    0x00044080,  # sll t0, a0, 2 in the guard's delay slot
                    0x3C0A8001, 0x010A4021,  # lui t2, 0x8001; addu t0, t0, t2
                    0x8D080050, 0, 0x01000008, 0,  # lw t0, 0x50(t0); nop; jr t0; nop
                    0x03E00008, 0x24020063,  # default returns 99
                    0x03E00008, 0x24020014,
                    0x03E00008, 0x24020015,
                    0x03E00008, 0x24020016,
                    ENTRY + 0x38, ENTRY + 0x40, ENTRY + 0x48,
                    ENTRY + 0x60,  # First pointer in the neighboring table.
                    0x03E00008, 0x24020017,
                )))
                self.cli("--exe", exe)
                self.assertEqual(self.manifest()["warnings"], [])
                sources = (self.out / "recomp_main_000.c").read_text()
                self.assertEqual(
                    [line.strip().split()[1] for line in sources.splitlines() if "case 0x" in line],
                    ["0x80010038u:", "0x80010040u:", "0x80010048u:"],
                )

    def test_rejects_reserved_hle_symbols(self):
        exe = self.root / "smoke.exe"
        exe.write_bytes(make_exe())
        profile = self.root / "profile.toml"
        for symbol in ("switch", "psx_invalid", "main_80010000", "c", "cond"):
            with self.subTest(symbol=symbol):
                profile.write_text(f'[hle.main]\n"80010000" = "{symbol}"\n', encoding="utf-8")
                result = self.cli("--exe", exe, "--config", profile, success=False)
                self.assertIn("invalid HLE symbol", result.stderr)
                self.assertFalse(self.out.exists())

    def test_exact_lz_executable(self):
        header = make_exe((0x03030303,))[:0x800]
        # First literal 3, an overlapping back-reference of length 3, then end.
        body = struct.pack(">I", 4) + bytes((0x52, 3, 0xFF, 0))
        self.assertEqual(load_executable(header + body).text, b"\x03" * 4)
        with self.assertRaisesRegex(ValueError, "back-reference"):
            load_executable(header + body[:-2] + b"\xfe\x00")


if __name__ == "__main__":
    unittest.main()
