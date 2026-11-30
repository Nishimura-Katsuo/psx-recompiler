"""Static analysis of PS1 code modules: function discovery, control flow, jump tables.

Recognizes 4 KB I-cache eviction sleds and alternate-link-register returns.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from .mips import (K_BRANCH, K_INVALID, K_JUMP, K_JUMP_REG, Insn, decode)


@dataclass
class Module:
    name: str
    base: int
    data: bytes
    entry_seeds: list[int] = field(default_factory=list)
    code_start: int = 0
    code_end: int = 0

    def __post_init__(self):
        if not self.code_end:
            self.code_start = self.base
            self.code_end = self.base + len(self.data)
        self._insn_cache: dict[int, Insn] = {}

    @property
    def end(self) -> int:
        return self.base + len(self.data)

    def contains(self, addr: int) -> bool:
        return self.base <= addr < self.end

    def in_code(self, addr: int) -> bool:
        return self.code_start <= addr < self.code_end

    def word(self, addr: int) -> int:
        off = addr - self.base
        return struct.unpack_from("<I", self.data, off)[0]

    def insn(self, addr: int) -> Insn:
        i = self._insn_cache.get(addr)
        if i is None:
            i = decode(self.word(addr), addr)
            self._insn_cache[addr] = i
        return i


@dataclass
class JumpTable:
    jr_addr: int
    table_addr: int
    targets: list[int]
    index_reg: int


@dataclass
class Function:
    module: Module
    entry: int
    blocks: set[int] = field(default_factory=set)
    insns: set[int] = field(default_factory=set)
    calls: set[int] = field(default_factory=set)
    external_calls: set[int] = field(default_factory=set)
    tail_calls: set[int] = field(default_factory=set)
    jump_tables: dict[int, JumpTable] = field(default_factory=dict)
    indirect_jumps: set[int] = field(default_factory=set)
    indirect_calls: set[int] = field(default_factory=set)
    bios_calls: set[tuple[int, int]] = field(default_factory=set)
    icache_sled_jumps: set[int] = field(default_factory=set)
    alt_returns: set[int] = field(default_factory=set)
    local_subs: set[int] = field(default_factory=set)
    local_sub_returns: set[int] = field(default_factory=set)
    problems: list[str] = field(default_factory=list)

    @property
    def end(self) -> int:
        return max(self.insns) + 4 if self.insns else self.entry


class Analyzer:
    def __init__(self, module: Module, known_entries: set[int] | None = None,
                 candidates: set[int] | None = None, drop: set[int] | None = None):
        self.m = module
        self.drop: set[int] = set(drop or ())
        self.functions: dict[int, Function] = {}
        self.pending: list[int] = []
        self.known_entries = set(known_entries or ())
        self.data_pointer_candidates: set[int] = {a for a in (candidates or ()) if self.m.in_code(a)}
        self._pointer_entries: set[int] = set()

    def add_entry(self, addr: int):
        if self.m.in_code(addr) and addr % 4 == 0 and addr not in self.functions and addr not in self.pending:
            self.pending.append(addr)

    def run(self, scan_data_pointers: bool = True):
        for s in self.m.entry_seeds:
            self.add_entry(s)
        for s in self.known_entries:
            self.add_entry(s)
        self._drain()
        rejected: set[int] = set(self.drop)
        while True:
            count = len(self.functions)
            if scan_data_pointers:
                self._scan_pointers(rejected)
            self._add_setjmp_resume_points()
            if len(self.functions) == count:
                break
        self._inline_local_subroutines()

    def _inline_local_subroutines(self):
        """Inline local `jal` subroutines that branch back into their caller's body."""
        # A callee B is a local subroutine of caller A when A calls B via `jal`, B branches back into
        # A's interior (< B), and B does not contain A's entry (so A is strictly the enclosing function).
        local_sub_targets: set[int] = set()
        for a_addr, fa in self.functions.items():
            for b_addr in fa.calls:
                fb = self.functions.get(b_addr)
                if not fb or b_addr == a_addr or a_addr in fb.insns:
                    continue
                if any(pc < b_addr for pc in (fb.insns & fa.insns)):
                    local_sub_targets.add(b_addr)
        if not local_sub_targets:
            return

        inlined_from: set[int] = set()
        for a_addr, fa in list(self.functions.items()):
            if a_addr in local_sub_targets:
                continue
            subs = fa.calls & local_sub_targets
            if not subs:
                continue
            orig_insns = set(fa.insns)
            new_f = self._analyze_function(a_addr, local_subs=subs)
            # Any `jr $ra` newly pulled in via a local subroutine (and not preceded by restoring $ra)
            # returns to the `jal` call site inside `a_addr` rather than exiting `a_addr`.
            for pc in new_f.insns - orig_insns:
                i = self.m.insn(pc)
                if i.op == "jr" and i.rs == 31:
                    new_f.local_sub_returns.add(pc)
            self.functions[a_addr] = new_f
            inlined_from |= subs

        # Drop inlined local subroutines that have no remaining external callers.
        for b_addr in sorted(inlined_from):
            if b_addr in self.m.entry_seeds or b_addr in self.known_entries:
                continue
            still_called = any(
                b_addr in (f.calls | f.tail_calls)
                for e, f in self.functions.items()
                if e not in inlined_from
            )
            if not still_called:
                self.functions.pop(b_addr, None)
        self._covered = None

    def _scan_pointers(self, rejected: set[int]):
        for addr in range(self.m.base, self.m.end - 3, 4):
            if self._inside_known_insn(addr):
                continue
            w = self.m.word(addr)
            if self.m.in_code(w) and w % 4 == 0 and self._looks_like_function_start(w):
                self.data_pointer_candidates.add(w)
        for f in list(self.functions.values()):
            for k in self.function_constants(f):
                if self.m.in_code(k) and k % 4 == 0 and self._looks_like_function_start(k):
                    self.data_pointer_candidates.add(k)
        before = set(self.functions)
        for w in sorted(self.data_pointer_candidates - rejected):
            if not self._inside_known_function_body(w) or self._looks_like_function_start(w):
                self.add_entry(w)
                self._pointer_entries.add(w)
        self._drain()
        self._drop_pointer_artifacts(rejected)
        for e in set(self.functions) - before - set(self.m.entry_seeds) - self.known_entries:
            f = self.functions[e]
            if any("invalid" in p or "runs out" in p for p in f.problems):
                del self.functions[e]
                rejected.add(e)
        self._covered = None

    def _drop_pointer_artifacts(self, rejected: set[int]):
        labels: dict[int, int] = {}
        for g in self.functions.values():
            for jt in g.jump_tables.values():
                for t in jt.targets:
                    labels.setdefault(t, g.entry)
        drop = set()
        for e in self._pointer_entries & set(self.functions):
            if e in self.m.entry_seeds or e in self.known_entries:
                continue
            f = self.functions[e]
            inside = any(e in g.insns for g in self.functions.values() if g.entry != e)
            if labels.get(e, e) != e:
                drop.add(e)
            elif inside and not self._looks_like_function_start(e):
                drop.add(e)
            elif len(f.insns) >= 8 and not any(self.m.insn(pc).op in ("jr", "jalr", "j", "jal") for pc in f.insns):
                drop.add(e)
        for e in drop:
            del self.functions[e]
            rejected.add(e)
            self._pointer_entries.discard(e)
        self._covered = None

    def _add_setjmp_resume_points(self):
        while True:
            stubs = {e for e, f in self.functions.items() if (0xA0, 0x13) in f.bios_calls and len(f.insns) <= 4}
            new = []
            for f in list(self.functions.values()):
                for pc in f.insns:
                    i = self.m.insn(pc)
                    if i.op == "jal" and i.target in stubs and self.m.in_code(pc + 8) and pc + 8 not in self.functions:
                        new.append(pc + 8)
            if not new:
                return
            for a in new:
                self.known_entries.add(a)
                self.add_entry(a)
            self._drain()

    def _drain(self):
        while self.pending:
            a = self.pending.pop()
            if a in self.functions:
                continue
            f = self._analyze_function(a)
            self.functions[a] = f
            for t in f.calls | f.tail_calls:
                self.add_entry(t)
        self._covered = None

    def _inside_known_insn(self, addr: int) -> bool:
        cov = getattr(self, "_covered", None)
        if cov is None:
            cov = set()
            for f in self.functions.values():
                cov |= f.insns
            self._covered = cov
        return addr in cov

    def _inside_known_function_body(self, addr: int) -> bool:
        return self._inside_known_insn(addr) and addr not in self.functions

    def _looks_like_function_start(self, addr: int) -> bool:
        try:
            i = self.m.insn(addr)
        except struct.error:
            return False
        if i.kind == K_INVALID or i.word == 0:
            return False
        if i.op == "addiu" and i.rs == 29 and i.rt == 29 and i.imm < 0:
            return True
        if addr - 8 >= self.m.code_start:
            prev = self.m.word(addr - 8)
            if prev == 0x03E00008:
                # Don't turn every `jr $ra; nop` slot inside an I-cache eviction sled into a function.
                if i.word == 0x03E00008 and addr + 8 < self.m.code_end and self.m.word(addr + 8) == 0x03E00008:
                    return False
                return True
        return False

    def _is_icache_sled(self, jr_pc: int) -> bool:
        """Recognize PS1 4 KB I-cache line eviction sled: `jr reg; nop` immediately followed by >=8 `jr $ra; nop` pairs."""
        base = jr_pc + 8
        if base + 8 * 8 > self.m.code_end:
            return False
        for k in range(8):
            if self.m.word(base + k * 8) != 0x03E00008 or self.m.word(base + k * 8 + 4) != 0:
                return False
        return True

    def _is_alt_link_return(self, entry: int, reg: int) -> bool:
        """Recognize leaf functions that copy `$ra` into a temp register near entry (`addu/or reg, $ra, $zero`) and return via `jr reg`."""
        for off in range(0, 16, 4):
            a = entry + off
            if not self.m.in_code(a):
                break
            ins = self.m.insn(a)
            if ins.op in ("addu", "or") and ins.rd == reg and ((ins.rs == 31 and ins.rt == 0) or (ins.rt == 31 and ins.rs == 0)):
                return True
        return False

    def _analyze_function(self, entry: int, local_subs: set[int] | None = None) -> Function:
        f = Function(self.m, entry)
        if local_subs:
            f.local_subs = set(local_subs)
        work = [entry]
        seen_blocks = set()
        while work:
            start = work.pop()
            if start in seen_blocks:
                continue
            seen_blocks.add(start)
            f.blocks.add(start)
            pc = start
            while True:
                if not self.m.in_code(pc):
                    f.problems.append(f"runs out of code at {pc:08x}")
                    break
                i = self.m.insn(pc)
                f.insns.add(pc)
                if i.kind == K_INVALID:
                    f.problems.append(f"invalid instruction at {pc:08x}")
                    break
                if i.op == "break":
                    break
                if i.has_delay_slot:
                    slot = self.m.insn(pc + 4) if self.m.in_code(pc + 4) else None
                    if slot is None or slot.has_delay_slot or slot.kind == K_INVALID:
                        f.problems.append(f"invalid delay slot at {pc + 4:08x}")
                        break
                    f.insns.add(pc + 4)
                    nxt = pc + 8
                    if i.kind == K_BRANCH:
                        if i.op in ("bltzal", "bgezal"):
                            f.calls.add(i.target)
                            work.append(nxt)
                        else:
                            if self.m.in_code(i.target):
                                work.append(i.target)
                            else:
                                f.problems.append(f"branch out of module at {pc:08x}")
                            uncond = (i.op == "beq" and i.rs == 0 and i.rt == 0) or (i.op == "bgez" and i.rs == 0)
                            if not uncond:
                                work.append(nxt)
                        break
                    if i.kind == K_JUMP:
                        if i.op == "jal":
                            if i.target in f.local_subs:
                                work.append(i.target)
                            elif self.m.contains(i.target):
                                f.calls.add(i.target)
                            else:
                                f.external_calls.add(i.target)
                            work.append(nxt)
                        else:
                            if self._is_internal_jump(f, entry, i.target):
                                work.append(i.target)
                            else:
                                f.tail_calls.add(i.target)
                        break
                    if i.kind == K_JUMP_REG:
                        if i.op == "jalr" and i.rd != 0:
                            f.indirect_calls.add(pc)
                            work.append(nxt)
                        elif i.op == "jalr":
                            f.indirect_jumps.add(pc)
                        elif i.rs == 31:
                            pass
                        else:
                            bios = self._bios_stub(pc)
                            if bios:
                                f.bios_calls.add(bios)
                            elif self._is_icache_sled(pc):
                                f.icache_sled_jumps.add(pc)
                            elif self._is_alt_link_return(entry, i.rs):
                                f.alt_returns.add(pc)
                            else:
                                jt = self._jump_table(f, pc, i.rs)
                                if jt:
                                    f.jump_tables[pc] = jt
                                    work.extend(jt.targets)
                                else:
                                    f.indirect_jumps.add(pc)
                        break
                pc += 4
                if pc in self.known_entries and pc != entry:
                    f.tail_calls.add(pc)
                    break
        return f

    def _is_internal_jump(self, f: Function, entry: int, target: int) -> bool:
        if not self.m.in_code(target):
            return False
        if target in self.known_entries or target in self.functions:
            return target == entry
        if abs(target - entry) > 0x10000:
            return False
        i = self.m.insn(target)
        if i.op == "addiu" and i.rs == 29 and i.rt == 29 and i.imm < 0 and target != entry:
            return False
        return True

    def _bios_stub(self, jr_pc: int):
        if not self.m.in_code(jr_pc - 4) or not self.m.in_code(jr_pc + 4):
            return None
        prev = self.m.insn(jr_pc - 4)
        slot = self.m.insn(jr_pc + 4)
        jr = self.m.insn(jr_pc)
        if (prev.op == "addiu" and prev.rs == 0 and prev.rt == jr.rs and prev.imm in (0xA0, 0xB0, 0xC0)
                and slot.op == "addiu" and slot.rs == 0 and slot.rt == 9 and 0 <= slot.imm <= 0xFF):
            return (prev.imm, slot.imm)
        return None

    def _jump_table(self, f: Function, jr_pc: int, reg: int):
        lo = max(self.m.code_start, jr_pc - 4 * 16)
        load = self._last_writer(reg, jr_pc, lo)
        if load is None or load.op != "lw":
            return None
        writer = self._last_writer(load.rs, load.addr, lo)
        if writer is None or writer.op != "addu":
            return None
        base_const = self._const_before(load.addr, load.rs, lo, depth=3)
        hoisted = False
        if base_const is None and f.entry < lo:
            base_const = self._const_before(load.addr, load.rs, f.entry, depth=3)
            hoisted = True
        if base_const is None:
            return None
        table = (base_const + load.imm) & 0xFFFFFFFF
        if table % 4 or not self.m.contains(table):
            return None
        shift = None
        for operand in (writer.rs, writer.rt):
            candidate = self._last_writer(operand, writer.addr, lo)
            if candidate and candidate.op == "sll" and candidate.sa == 2:
                shift = candidate
                break
        bound = self._jump_table_bound(shift) if shift else None
        if shift is None:
            # Keep the legacy heuristic for tables without a recognizable index shift.
            for pc in range(jr_pc - 4, max(self.m.code_start, jr_pc - 4 * 24) - 1, -4):
                i = self.m.insn(pc)
                if i.op == "sltiu" and i.imm > 0:
                    bound = i.imm
                    break
        targets = []
        n = 0
        while self.m.contains(table + 4 * n) and (bound is None or n < bound) and n < 1024:
            t = self.m.word(table + 4 * n)
            if not self.m.in_code(t) or t % 4:
                break
            targets.append(t)
            n += 1
        if not targets:
            return None
        if hoisted and (bound is None or len(targets) != bound
                        or any(abs(t - f.entry) >= 0x10000 for t in targets)):
            return None
        return JumpTable(jr_pc, table, targets, reg)

    def _last_writer(self, reg: int, before: int, lo: int) -> Insn | None:
        if reg == 0:
            return None
        for pc in range(before - 4, lo - 1, -4):
            i = self.m.insn(pc)
            if reg in i.writes:
                return i
        return None

    def _jump_table_bound(self, shift: Insn) -> int | None:
        index = shift.rt
        lo = max(self.m.code_start, shift.addr - 4 * 16)
        for pc in range(shift.addr - 4, lo - 1, -4):
            i = self.m.insn(pc)
            if index in i.writes:
                break
            if i.op == "sltiu" and i.rs == index and i.imm > 0:
                return i.imm
            if i.op != "sltu" or index not in (i.rs, i.rt):
                continue
            index_on_right = i.rt == index
            reg = i.rs if index_on_right else i.rt
            const = self._last_writer(reg, pc, max(self.m.code_start, pc - 4 * 8))
            if const and const.op in ("ori", "addiu") and const.rs == 0 and const.imm >= 0:
                bound = const.imm + int(index_on_right)
                if bound > 0:
                    return bound
        return None

    def function_constants(self, f: Function) -> set[int]:
        out = set()
        hi = {}
        for pc in sorted(f.insns):
            i = self.m.insn(pc)
            if i.op == "lui":
                hi[i.rt] = (i.imm << 16) & 0xFFFFFFFF
                if i.imm >= 0x1F80:
                    out.add(hi[i.rt])
                continue
            if i.op in ("addiu", "ori") and i.rs in hi:
                v = (hi[i.rs] + i.imm) & 0xFFFFFFFF if i.op == "addiu" else hi[i.rs] | i.imm
                out.add(v)
            elif i.kind in ("load", "store", "gtemem") and i.rs in hi:
                out.add((hi[i.rs] + i.imm) & 0xFFFFFFFF)
            for w in i.writes:
                if w != i.rt or i.op != "lui":
                    hi.pop(w, None)
        return out

    def _const_before(self, at: int, reg: int, lo: int, depth: int):
        if depth < 0:
            return None
        pc = at - 4
        while pc >= lo:
            i = self.m.insn(pc)
            if reg in i.writes:
                if i.op == "lui":
                    return (i.imm << 16) & 0xFFFFFFFF
                if i.op in ("addiu", "ori") and i.rs == reg:
                    base = self._const_before(pc, reg, lo, depth)
                    if base is None:
                        return None
                    return (base + i.imm) & 0xFFFFFFFF if i.op == "addiu" else base | i.imm
                if i.op == "addu":
                    for r in (i.rs, i.rt):
                        c = self._const_before(pc, r, lo, depth - 1)
                        if c is not None and c >= 0x80000000:
                            return c
                    return None
                return None
            pc -= 4
        return None
