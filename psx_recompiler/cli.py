"""Command-line driver for the PlayStation static recompiler."""

from __future__ import annotations

import argparse
from importlib import resources
import json
from pathlib import Path
import re
import struct
import sys
import tempfile
import time
import tomllib

from .analyze import Analyzer, Module
from .disc import MAX_IMAGE_SIZE, Disc, Executable, load_executable, open_disc
from .emit import emit_module, fn_name

FUNCS_PER_FILE = 120
IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_]*")
C_KEYWORDS = frozenset("""
    auto break case char const continue default do double else enum extern float for goto if inline int long
    register restrict return short signed sizeof static struct switch typedef union unsigned void volatile while
""".split())


def load_images(args: argparse.Namespace, cfg: dict) -> dict[str, Executable]:
    if args.exe is not None:
        if "executables" in cfg or "overlays" in cfg:
            raise ValueError("--exe accepts only seeds, drop and hle in its profile")
        with args.exe.open("rb") as file:
            raw = file.read(MAX_IMAGE_SIZE + 1)
        if len(raw) > MAX_IMAGE_SIZE:
            raise ValueError("executable input is too large")
        return {"main": load_executable(raw)}

    with open_disc(args.disc) as disc:
        if "executables" not in cfg and "overlays" not in cfg:
            cfg["executables"] = [{"name": "main", "file": disc.boot_file()}]
        return load_disc_images(disc, cfg)


def load_disc_images(disc: Disc, cfg: dict) -> dict[str, Executable]:
    images = {}
    names = set()
    for role in ("executables", "overlays"):
        specs = cfg.get(role, [])
        if not isinstance(specs, list) or (role == "executables" and not specs):
            raise ValueError("disc profiles require one or more [[executables]] and optional [[overlays]]")
        for spec in specs:
            if not isinstance(spec, dict) or not set(spec) <= {"name", "file", "hosts_overlays"}:
                raise ValueError(f"invalid entry in [[{role}]]")
            name, file = spec.get("name"), spec.get("file")
            if not isinstance(name, str) or IDENTIFIER.fullmatch(name) is None:
                raise ValueError(f"invalid module name in [[{role}]]: {name!r}")
            if name.lower() in names:
                raise ValueError(f"duplicate module name: {name}")
            if not isinstance(file, str) or not file.strip("/\\"):
                raise ValueError(f"missing file for module {name}")
            if "hosts_overlays" in spec and (role != "executables" or type(spec["hosts_overlays"]) is not bool):
                raise ValueError("hosts_overlays must be a boolean on an executable")
            try:
                images[name] = load_executable(disc.read_file(file))
            except ValueError as exc:
                raise ValueError(f"{file}: {exc}") from exc
            names.add(name.lower())
    return images


def read_hints(cfg: dict, mods: list[Module], key: str) -> dict:
    hints = cfg.get(key, {})
    if not isinstance(hints, dict) or hints.keys() - {m.name for m in mods}:
        raise ValueError(f"[{key}] must map configured module names to addresses")
    out = {}
    for module in mods:
        is_hle = key == "hle"
        entries = hints.get(module.name, {} if is_hle else [])
        if not isinstance(entries, dict if is_hle else list):
            raise ValueError(f"invalid [{key}] entries for {module.name}")
        addresses = {}
        for value in entries:
            if isinstance(value, str):
                addr = int(value, 16)
            elif type(value) is int:
                addr = value
            else:
                raise ValueError(f"invalid address in [{key}] for {module.name}: {value!r}")
            if addr % 4 or not module.in_code(addr):
                raise ValueError(f"address {value} in [{key}] is outside {module.name} or unaligned")
            symbol = entries[value] if is_hle else None
            if is_hle and (
                not isinstance(symbol, str)
                or IDENTIFIER.fullmatch(symbol) is None
                or symbol in C_KEYWORDS
                or symbol in {"R", "GteState", "c", "cond", "memcpy"}
                or symbol.startswith(("psx_", "PSX_", "Psx", "gte_", "mem_", "INT", "UINT"))
                or any(re.fullmatch(rf"{m.name}_[0-9a-f]{{8}}", symbol) for m in mods)
            ):
                raise ValueError(f"invalid HLE symbol: {symbol!r}")
            addresses[addr] = symbol
        out[module.name] = addresses if is_hle else set(addresses)
    return out


def residency_signature(
    m: Module, functions, mods: list[Module], warnings: list[str]
) -> tuple[int, bytes]:
    """32 bytes of module code that no other overlapping module has at the same address."""
    def window(mod: Module, addr: int):
        off = addr - mod.base
        return mod.data[off : off + 32] if 0 <= off and off + 32 <= len(mod.data) else None

    others = [o for o in mods if o is not m and o.base < m.base + len(m.data) and m.base < o.base + len(o.data)]
    if not others:
        return m.base, m.data[:32].ljust(32, b"\0")
    for addr in sorted(functions):
        w = window(m, addr)
        if w is not None and all(window(o, addr) != w for o in others):
            return addr, w
    # Fallback: scan every 32-byte aligned offset in the module image for a unique signature.
    for off in range(0, len(m.data) - 31, 4):
        addr = m.base + off
        w = m.data[off : off + 32]
        if any(w) and all(window(o, addr) != w for o in others):
            return addr, w
    addr = min(functions) if functions else m.base
    warnings.append(f"{m.name}: no unique residency signature")
    return addr, m.data[addr - m.base : addr - m.base + 32].ljust(32, b"\0")


def cross_module_candidates(mods: list[Module]) -> dict[str, set[int]]:
    out: dict[str, set[int]] = {m.name: set() for m in mods}
    for src in mods:
        n = len(src.data) // 4
        words = struct.unpack_from(f"<{n}I", src.data)
        targets = set(words)
        for dst in mods:
            if dst is src:
                continue
            out[dst.name] |= {w for w in targets if dst.contains(w) and w % 4 == 0}
    return out


def generate(out: Path, cfg: dict, images: dict[str, Executable]) -> tuple[int, int, list[str]]:
    mods = [Module(name, image.base, image.text, [image.pc]) for name, image in images.items()]
    warnings: list[str] = []
    decls: list[str] = []
    table: list[str] = []
    modtable: list[str] = []
    files: list[str] = []
    stats = {}

    exe_names = {e["name"] for e in cfg.get("executables", [])}
    host_names = {e["name"] for e in cfg.get("executables", []) if e.get("hosts_overlays")}
    cross = cross_module_candidates(mods)
    extras = read_hints(cfg, mods, "seeds")
    hle_by_module = read_hints(cfg, mods, "hle")
    drops = read_hints(cfg, mods, "drop")

    def analyze(m: Module, called: set[int]) -> Analyzer:
        hle = hle_by_module[m.name]
        probe = Analyzer(m)
        cands = {a for a in cross[m.name] if probe._looks_like_function_start(a)}
        drop = drops[m.name]
        an = Analyzer(m, known_entries=extras[m.name] | hle.keys(), candidates=(cands | called) - drop, drop=drop)
        an.run()
        return an

    called_into: dict[str, set[int]] = {m.name: set() for m in mods}
    analyses: dict[str, Analyzer] = {}
    for _ in range(4):
        analyses = {m.name: analyze(m, called_into[m.name]) for m in mods}
        changed = False
        for m in mods:
            outgoing = {
                t
                for f in analyses[m.name].functions.values()
                for t in f.external_calls | f.tail_calls
                if not m.contains(t)
            }
            for dst in mods:
                if dst is m or (m.name in exe_names) == (dst.name in exe_names):
                    continue
                if (m.name in exe_names and m.name not in host_names) or (
                    dst.name in exe_names and dst.name not in host_names
                ):
                    continue
                new = {t for t in outgoing if dst.contains(t)} - called_into[dst.name]
                if new:
                    called_into[dst.name] |= new
                    changed = True
        if not changed:
            break
    else:
        warnings.append("cross-module call discovery reached its pass limit")

    (out / "modules").mkdir()
    for m in mods:
        with open(out / "modules" / f"{m.name}.bin", "wb") as fo:
            fo.write(m.data)
        with open(out / "modules" / f"{m.name}.txt", "w", newline="\n") as fo:
            fo.write(f"# base {m.base:08x}\n")
            fo.write("\n".join(f"{e:08x}" for e in sorted(analyses[m.name].functions)) + "\n")

    for mi, m in enumerate(mods):
        hle = hle_by_module[m.name]
        an = analyses[m.name]
        for f in an.functions.values():
            for p in f.problems:
                warnings.append(f"{m.name}: fn {f.entry:08x}: {p}")
        funcs = emit_module(m.name, an, hle, warnings, len(table))
        image = images[m.name]
        stats[m.name] = {
            "entry": f"{image.pc:08x}",
            "gp": f"{image.gp:08x}",
            "stack": None if image.stack is None else f"{image.stack:08x}",
            "bss_start": f"{image.bss_start:08x}",
            "bss_size": image.bss_size,
            "base": f"{m.base:08x}",
            "size": len(m.data),
            "functions": len(an.functions),
            "insns": sum(len(f.insns) for f in an.functions.values()),
        }

        for chunk in range(0, len(funcs), FUNCS_PER_FILE):
            fname = f"recomp_{m.name}_{chunk // FUNCS_PER_FILE:03d}.c"
            with open(out / fname, "w", newline="\n") as fo:
                fo.write('#include "recomp_decls.h"\n\n')
                for _entry, src in funcs[chunk : chunk + FUNCS_PER_FILE]:
                    fo.write(src)
                    fo.write("\n\n")
            files.append(fname)

        for entry in sorted(an.functions):
            impl = hle.get(entry, fn_name(m.name, entry))
            if entry not in hle:
                decls.append(f"void {impl}(PsxCpu* c);")
            off = entry - m.base
            check = m.data[off : off + 8].ljust(8, b"\0")
            table.append(
                f"  {{{mi}, 0x{entry:08x}u, {impl}, 0x{struct.unpack_from('<I', check, 0)[0]:08x}u, "
                f"0x{struct.unpack_from('<I', check, 4)[0]:08x}u}},"
            )

        sig_addr, sig = residency_signature(m, an.functions, mods, warnings)
        sig_c = ", ".join(f"0x{b:02x}" for b in sig)
        modtable.append(f'  {{"{m.name}", 0x{m.base:08x}u, 0x{len(m.data):x}u, 0x{sig_addr:08x}u, {{{sig_c}}}}},')

    hle_names = sorted({n for d in hle_by_module.values() for n in d.values()})
    with open(out / "recomp_decls.h", "w", newline="\n") as fo:
        fo.write('#pragma once\n#include "psx/recomp_rt.h"\n\n')
        fo.write("\n".join(f"void {n}(PsxCpu* c);" for n in hle_names) + "\n\n")
        fo.write("\n".join(decls) + "\n")
    with open(out / "recomp_table.c", "w", newline="\n") as fo:
        fo.write('#include "recomp_decls.h"\n\n')
        fo.write("const PsxModuleInfo psx_modules[] = {\n" + "\n".join(modtable) + "\n};\n")
        fo.write(f"const int psx_module_count = {len(mods)};\n\n")
        fo.write("const PsxFuncInfo psx_functions[] = {\n" + "\n".join(table) + "\n};\n")
        fo.write(f"const int psx_function_count = {len(table)};\n")
    files.append("recomp_table.c")
    with open(out / "recomp_files.cmake", "w", newline="\n") as fo:
        fo.write("set(PSX_RECOMP_SOURCES\n" + "\n".join(f'  "${{CMAKE_CURRENT_LIST_DIR}}/{f}"' for f in files) + "\n)\n")
    (out / "psx").mkdir()
    header = resources.files("psx_recompiler").joinpath("include", "psx", "recomp_rt.h")
    (out / "psx" / "recomp_rt.h").write_bytes(header.read_bytes())
    with open(out / "manifest.json", "w", encoding="utf-8", newline="\n") as fo:
        json.dump({"modules": stats, "warnings": warnings}, fo, indent=2)
        fo.write("\n")

    total_f = sum(s["functions"] for s in stats.values())
    total_i = sum(s["insns"] for s in stats.values())
    return total_f, total_i, warnings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="psx-recompiler", description="Translate PlayStation MIPS code into C.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--exe", type=Path, help="PS-X EXE file")
    source.add_argument("--disc", type=Path, help="ISO, raw BIN, or CUE sheet")
    parser.add_argument("--out", type=Path, required=True, help="new or empty output directory")
    parser.add_argument("--config", type=Path, help="TOML module definitions and discovery hints")
    args = parser.parse_args(argv)

    start = time.monotonic()
    output = args.out.absolute()
    try:
        if output.is_symlink() or (output.exists() and (not output.is_dir() or any(output.iterdir()))):
            raise ValueError(f"output must be a new or empty directory: {output}")
        cfg = {}
        if args.config is not None:
            with args.config.open("rb") as file:
                cfg = tomllib.load(file)
        if unknown := cfg.keys() - {"executables", "overlays", "seeds", "drop", "hle"}:
            raise ValueError(f"unknown profile keys: {', '.join(sorted(unknown))}")
        images = load_images(args, cfg)
        output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".psx-recompiler-", dir=output.parent) as tmp:
            target = Path(tmp) / "generated"
            target.mkdir()
            functions, instructions, warnings = generate(target, cfg, images)
            if output.is_dir():
                output.rmdir()
            target.rename(output)
    except (OSError, ValueError) as exc:
        print(f"{parser.prog}: {exc}", file=sys.stderr)
        return 1

    print(f"{len(images)} modules, {functions} functions, {instructions} instructions, "
          f"{len(warnings)} warnings, {time.monotonic() - start:.1f}s")
    for warning in warnings[:40]:
        print(f"warning: {warning}", file=sys.stderr)
    return 0
