"""C code emitter: translates analyzed MIPS functions into C operating on a PsxCpu register file.

Supports the following PS1 code patterns:
- `tge`/`tgeu`/`tlt`/`tltu`/`teq`/`tne` trap instructions (1995 PsyQ GCC div overflow check),
- PS1 I-cache eviction sleds (emitted as `return;` no-op),
- Alternate-link-register returns (`move $t6, $ra ... jr $t6` -> `return;`).
"""

from __future__ import annotations

from .analyze import Analyzer, Function, Module
from .mips import (K_BRANCH, K_GTE_MEM, K_LOAD, K_STORE, K_TRAP, Insn, disasm)

CYCLES_PER_INSN = 1
MAX_CALL_CYCLES = 12
MAX_LOOP_CYCLES = 48


def loop_cycles(branch_pc: int, target: int) -> int:
    # Cap backward-branch cycle estimates: functions with switch tables or inlined local
    # subroutines can branch several kilobytes back to a loop header after executing only
    # a handful of instructions.
    return min(MAX_LOOP_CYCLES, max(2, (branch_pc - target) // 4 + 2)) * CYCLES_PER_INSN


def fn_name(mod: str, addr: int) -> str:
    return f"{mod}_{addr:08x}"


class FunctionEmitter:
    def __init__(self, mod_name: str, an: Analyzer, f: Function, hle: dict[int, str], warnings: list[str],
                 index: int):
        self.index = index
        self.mod = mod_name
        self.an = an
        self.m: Module = an.m
        self.f = f
        self.hle = hle
        self.warnings = warnings
        self.out: list[str] = []
        self.local_sub_return_addrs: set[int] = set()
        self.labels = self._collect_labels()

    def _collect_labels(self) -> set[int]:
        labels = set()
        for pc in self.f.insns:
            i = self.m.insn(pc)
            if i.kind == K_BRANCH and not i.is_call and i.target in self.f.insns:
                labels.add(i.target)
            elif i.op == "j" and i.target in self.f.insns and i.target not in self.f.tail_calls:
                labels.add(i.target)
            elif i.op == "jal" and i.target in self.f.local_subs:
                labels.add(i.target)
                labels.add(pc + 8)
                self.local_sub_return_addrs.add(pc + 8)
        for jt in self.f.jump_tables.values():
            labels.update(t for t in jt.targets if t in self.f.insns)
        return labels

    def call_expr(self, target: int) -> str:
        if target in self.hle:
            return f"{self.hle[target]}(c);"
        if target in self.an.functions:
            return f"{fn_name(self.mod, target)}(c);"
        return f"psx_call(c, 0x{target:08x}u);"

    @staticmethod
    def R(n: int) -> str:
        return "0u" if n == 0 else f"R({n})"

    def set_reg(self, n: int, expr: str) -> str:
        if n == 0:
            return f"(void)({expr});"
        return f"R({n}) = {expr};"

    def simple(self, i: Insn) -> str:
        R, s, t, d = self.R, i.rs, i.rt, i.rd
        op = i.op
        if i.word == 0:
            return ";"
        if op == "invalid" or i.has_delay_slot:
            return f"{{ psx_invalid(c, 0x{i.addr:08x}u); return; }}"
        if op in ("addu", "add"):
            return self.set_reg(d, f"{R(s)} + {R(t)}")
        if op in ("subu", "sub"):
            return self.set_reg(d, f"{R(s)} - {R(t)}")
        if op == "and":
            return self.set_reg(d, f"{R(s)} & {R(t)}")
        if op == "or":
            return self.set_reg(d, f"{R(s)} | {R(t)}")
        if op == "xor":
            return self.set_reg(d, f"{R(s)} ^ {R(t)}")
        if op == "nor":
            return self.set_reg(d, f"~({R(s)} | {R(t)})")
        if op == "slt":
            return self.set_reg(d, f"(uint32_t)((int32_t){R(s)} < (int32_t){R(t)})")
        if op == "sltu":
            return self.set_reg(d, f"(uint32_t)({R(s)} < {R(t)})")
        if op in ("addiu", "addi"):
            return self.set_reg(t, f"{R(s)} + (uint32_t){i.imm}")
        if op == "slti":
            return self.set_reg(t, f"(uint32_t)((int32_t){R(s)} < {i.imm})")
        if op == "sltiu":
            return self.set_reg(t, f"(uint32_t)({R(s)} < 0x{i.imm & 0xFFFFFFFF:x}u)")
        if op == "andi":
            return self.set_reg(t, f"{R(s)} & 0x{i.imm:x}u")
        if op == "ori":
            return self.set_reg(t, f"{R(s)} | 0x{i.imm:x}u")
        if op == "xori":
            return self.set_reg(t, f"{R(s)} ^ 0x{i.imm:x}u")
        if op == "lui":
            return self.set_reg(t, f"0x{(i.imm << 16) & 0xFFFFFFFF:x}u")
        if op == "sll":
            return self.set_reg(d, f"{R(t)} << {i.sa}")
        if op == "srl":
            return self.set_reg(d, f"{R(t)} >> {i.sa}")
        if op == "sra":
            return self.set_reg(d, f"(uint32_t)((int32_t){R(t)} >> {i.sa})")
        if op == "sllv":
            return self.set_reg(d, f"{R(t)} << ({R(s)} & 31)")
        if op == "srlv":
            return self.set_reg(d, f"{R(t)} >> ({R(s)} & 31)")
        if op == "srav":
            return self.set_reg(d, f"(uint32_t)((int32_t){R(t)} >> ({R(s)} & 31))")
        if op == "mult":
            return f"psx_mult(c, {R(s)}, {R(t)});"
        if op == "multu":
            return f"psx_multu(c, {R(s)}, {R(t)});"
        if op == "div":
            return f"psx_div(c, {R(s)}, {R(t)});"
        if op == "divu":
            return f"psx_divu(c, {R(s)}, {R(t)});"
        if op == "mfhi":
            return self.set_reg(d, "c->hi")
        if op == "mflo":
            return self.set_reg(d, "c->lo")
        if op == "mthi":
            return f"c->hi = {R(s)};"
        if op == "mtlo":
            return f"c->lo = {R(s)};"

        addr = f"{R(s)} + (uint32_t){i.imm}" if i.kind in (K_LOAD, K_STORE, K_GTE_MEM) else None
        if op == "lb":
            return self.set_reg(t, f"(uint32_t)(int32_t)(int8_t)mem_r8({addr})")
        if op == "lbu":
            return self.set_reg(t, f"(uint32_t)mem_r8({addr})")
        if op == "lh":
            return self.set_reg(t, f"(uint32_t)(int32_t)(int16_t)mem_r16({addr})")
        if op == "lhu":
            return self.set_reg(t, f"(uint32_t)mem_r16({addr})")
        if op == "lw":
            return self.set_reg(t, f"mem_r32({addr})")
        if op == "lwl":
            return self.set_reg(t, f"psx_lwl({R(t)}, {addr})")
        if op == "lwr":
            return self.set_reg(t, f"psx_lwr({R(t)}, {addr})")
        if op == "sb":
            return f"mem_w8({addr}, (uint8_t){R(t)});"
        if op == "sh":
            return f"mem_w16({addr}, (uint16_t){R(t)});"
        if op == "sw":
            return f"mem_w32({addr}, {R(t)});"
        if op == "swl":
            return f"psx_swl({addr}, {R(t)});"
        if op == "swr":
            return f"psx_swr({addr}, {R(t)});"

        if op == "mfc0":
            return self.set_reg(t, f"c->cop0[{d}]")
        if op == "mtc0":
            return f"psx_mtc0(c, {d}, {R(t)});"
        if op == "rfe":
            return "psx_rfe(c);"
        if op == "mfc2":
            return self.set_reg(t, f"gte_read_data(&c->gte, {d})")
        if op == "cfc2":
            return self.set_reg(t, f"gte_read_ctrl(&c->gte, {d})")
        if op == "mtc2":
            return f"gte_write_data(&c->gte, {d}, {R(t)});"
        if op == "ctc2":
            return f"gte_write_ctrl(&c->gte, {d}, {R(t)});"
        if op == "lwc2":
            return f"gte_write_data(&c->gte, {t}, mem_r32({addr}));"
        if op == "swc2":
            return f"mem_w32({addr}, gte_read_data(&c->gte, {t}));"
        if op == "cop2":
            return f"gte_command(&c->gte, 0x{i.imm:07x}u);"
        if op == "syscall":
            return f"psx_syscall(c, 0x{i.addr:08x}u);"
        if op == "break":
            return f"psx_break(c, 0x{i.addr:08x}u, {i.imm});"
        if i.kind == K_TRAP:
            conds = {
                "tge": f"(int32_t){R(s)} >= (int32_t){R(t)}",
                "tgeu": f"{R(s)} >= {R(t)}",
                "tlt": f"(int32_t){R(s)} < (int32_t){R(t)}",
                "tltu": f"{R(s)} < {R(t)}",
                "teq": f"{R(s)} == {R(t)}",
                "tne": f"{R(s)} != {R(t)}",
            }
            return f"if ({conds[op]}) {{ psx_break(c, 0x{i.addr:08x}u, {i.imm}); return; }}"
        raise ValueError(f"cannot translate {i}")

    def branch_cond(self, i: Insn) -> str:
        R = self.R
        op = i.op
        if op == "beq":
            return f"{R(i.rs)} == {R(i.rt)}"
        if op == "bne":
            return f"{R(i.rs)} != {R(i.rt)}"
        if op == "blez":
            return f"(int32_t){R(i.rs)} <= 0"
        if op == "bgtz":
            return f"(int32_t){R(i.rs)} > 0"
        if op in ("bltz", "bltzal"):
            return f"(int32_t){R(i.rs)} < 0"
        if op in ("bgez", "bgezal"):
            return f"(int32_t){R(i.rs)} >= 0"
        raise ValueError(op)

    def emit(self) -> str:
        f = self.f
        name = fn_name(self.mod, f.entry)
        o = self.out
        o.append(f"void {name}(PsxCpu* c) {{")
        o.append(f"  PSX_TRACE(0x{f.entry:08x}u);")
        o.append(f"  PSX_REPLACED({self.index});")
        o.append(f"  PSX_SHADOW(0x{f.entry:08x}u, {name});")
        call_cyc = min(MAX_CALL_CYCLES, max(2, len(f.insns))) * CYCLES_PER_INSN
        o.append(f"  PSX_TICK(c, {call_cyc});")
        insns = sorted(f.insns)
        delay_slots = set()
        for pc in insns:
            if self.m.insn(pc).has_delay_slot:
                delay_slots.add(pc + 4)
        if insns and insns[0] != f.entry:
            self.labels.add(f.entry)
            o.append(f"  goto L_{f.entry:08x};")
        fused = self._delayed_load_fusions(insns)

        prev = None
        skip_next = False
        for pc in insns:
            if skip_next:
                skip_next = False
                prev = pc
                continue
            i = self.m.insn(pc)
            if prev is not None and pc != prev + 4:
                o.append("  /* gap */")
            if pc in delay_slots and pc not in self.labels and (pc - 4) in f.insns:
                prev = pc
                continue
            if pc in delay_slots and pc in self.labels:
                self.warnings.append(f"{self.mod}: jump into delay slot at {pc:08x}")
                if pc + 4 in f.insns:
                    o.append(f"  goto L_{pc + 4:08x};")
                    self.labels.add(pc + 4)
                else:
                    o.append("  return;")
            if pc in self.labels:
                o.append(f"L_{pc:08x}:")
            # Self-modifying code slot: `lui reg, 0; ori reg, reg, 0` patched at runtime.
            if (i.op == "lui" and i.imm == 0 and i.rt != 0 and (pc + 4) in f.insns
                    and (pc + 4) not in self.labels and (pc + 4) not in delay_slots):
                nxt_i = self.m.insn(pc + 4)
                if nxt_i.op == "ori" and nxt_i.rs == i.rt and nxt_i.rt == i.rt and nxt_i.imm == 0:
                    o.append(f"  R({i.rt}) = ((uint32_t)mem_r16(0x{pc:08x}u) << 16) | (uint32_t)mem_r16(0x{pc + 4:08x}u);  /* {pc:08x}: SMC lui/ori */")
                    self.emit_fallthrough(pc + 8)
                    skip_next = True
                    prev = pc
                    continue
            if pc in fused.values():
                prev = pc
                continue
            if pc in fused:
                nxt = self.m.insn(pc + 4)
                o.append(f"  {{ uint32_t delayed = {self._load_value(i)};  /* {pc:08x}: {disasm(i)} (load delay) */")
                o.append(f"    {self.simple(nxt)}  /* {pc + 4:08x}: {disasm(nxt)} sees the old value */")
                o.append(f"    R({self._delayed_dest(i)}) = delayed; }}")
                self.emit_fallthrough(pc + 8)
                prev = pc + 4
                continue
            if i.kind == "invalid":
                o.append(f"  psx_invalid(c, 0x{pc:08x}u); return;  /* {disasm(i)} */")
            elif i.has_delay_slot:
                self.emit_control(i)
            else:
                o.append(f"  {self.simple(i)}  /* {pc:08x}: {disasm(i)} */")
                if i.op != "break":
                    self.emit_fallthrough(pc + 4)
            prev = pc
        o.append("}")
        return "\n".join(o)

    def emit_fallthrough(self, next_pc: int):
        if next_pc in self.f.insns:
            return
        if next_pc in self.f.tail_calls:
            self.out.append(f"  {self.call_expr(next_pc)} return;")
        else:
            self.out.append(f"  psx_invalid(c, 0x{next_pc:08x}u); return;")

    @staticmethod
    def _delayed_dest(i: Insn) -> int:
        return i.rt

    @staticmethod
    def _is_delayed_load(i: Insn) -> bool:
        return (i.kind == K_LOAD or i.op in ("mfc2", "cfc2")) and i.rt != 0

    def _load_value(self, i: Insn) -> str:
        stmt = self.simple(i)
        return stmt.split(" = ", 1)[1].rstrip(";")

    def _delayed_load_fusions(self, insns) -> dict[int, int]:
        fused = {}
        for pc in insns:
            i = self.m.insn(pc)
            if not self._is_delayed_load(i):
                continue
            successors = [pc + 4]
            in_delay_slot = pc - 4 in self.f.insns and self.m.insn(pc - 4).has_delay_slot
            if in_delay_slot:
                br = self.m.insn(pc - 4)
                successors = [s for s in (br.target, pc + 4) if s in self.f.insns] if br.kind == "branch" else []
            for s in successors:
                if not self.m.in_code(s):
                    continue
                n = self.m.insn(s)
                if i.op in ("lwl", "lwr") and n.op in ("lwl", "lwr"):
                    continue
                if i.rt not in n.reads:
                    continue
                simple_case = (s == pc + 4 and not n.has_delay_slot and i.rt not in n.writes and
                               s not in self.labels and s in self.f.insns and not in_delay_slot)
                if simple_case:
                    fused[pc] = s
                else:
                    self.warnings.append(f"{self.mod}: HAZARD unhandled load delay at {pc:08x} "
                                         f"({disasm(i)} ; {s:08x}: {disasm(n)})")
        return fused

    def emit_control(self, i: Insn):
        o = self.out
        pc = i.addr
        if not self.m.in_code(pc + 4):
            o.append(f"  psx_invalid(c, 0x{pc + 4:08x}u); return;")
            return
        slot = self.m.insn(pc + 4)
        slot_c = f"{self.simple(slot)}  /* {pc + 4:08x}: {disasm(slot)} */"
        if slot.has_delay_slot:
            self.warnings.append(f"{self.mod}: branch in delay slot at {pc + 4:08x}")
        comment = f"/* {pc:08x}: {disasm(i)} */"

        if i.kind == K_BRANCH:
            link = i.op in ("bltzal", "bgezal")
            o.append(f"  {{ int cond = {self.branch_cond(i)}; {comment}")
            if link:
                o.append(f"    R(31) = 0x{pc + 8:08x}u;")
            o.append(f"    {slot_c}")
            if link:
                o.append(f"    if (cond) {{ {self.call_expr(i.target)} }} }}")
            elif i.target in self.f.insns and i.target <= pc:
                o.append(f"    if (cond) {{ PSX_TICK(c, {loop_cycles(pc, i.target)}); goto L_{i.target:08x}; }} }}")
            elif i.target in self.f.insns:
                o.append(f"    if (cond) goto L_{i.target:08x}; }}")
            else:
                o.append(f"    if (cond) {{ {self.call_expr(i.target)} return; }} }}")
            return

        if i.op == "jal":
            o.append(f"  R(31) = 0x{pc + 8:08x}u; {comment}")
            o.append(f"  {slot_c}")
            if i.target in self.f.local_subs:
                o.append(f"  goto L_{i.target:08x};")
            else:
                o.append(f"  {self.call_expr(i.target)}")
            return

        if i.op == "j":
            o.append(f"  {slot_c}")
            if i.target in self.f.insns and i.target not in self.f.tail_calls:
                if i.target <= pc:
                    o.append(f"  PSX_TICK(c, {loop_cycles(pc, i.target)});")
                o.append(f"  goto L_{i.target:08x}; {comment}")
            else:
                o.append(f"  {self.call_expr(i.target)} return; {comment}")
            return

        if i.op == "jalr" and i.rd == 0:
            o.append(f"  {{ uint32_t target = {self.R(i.rs)}; {comment}")
            o.append(f"    {slot_c}")
            o.append("    psx_call(c, target); return; }")
            return

        if i.op == "jalr":
            o.append(f"  {{ uint32_t target = {self.R(i.rs)}; {comment}")
            if i.rd:
                o.append(f"    R({i.rd}) = 0x{pc + 8:08x}u;")
            o.append(f"    {slot_c}")
            o.append(f"    psx_call(c, target); }}")
            return

        if i.op == "jr":
            if i.rs == 31 and pc in self.f.local_sub_returns:
                o.append(f"  {slot_c}")
                o.append(f"  switch (R(31)) {{ {comment}")
                for ret in sorted(self.local_sub_return_addrs):
                    o.append(f"    case 0x{ret:08x}u: goto L_{ret:08x};")
                o.append(f"    default: psx_bad_jump(c, 0x{pc:08x}u, R(31)); return;")
                o.append("  }")
                return
            if i.rs == 31 or pc in self.f.alt_returns or pc in self.f.icache_sled_jumps:
                o.append(f"  {slot_c}")
                o.append(f"  return; {comment}")
                return
            bios = self.an._bios_stub(pc)
            if bios:
                o.append(f"  {slot_c}")
                o.append(f"  psx_bios_call(c, 0x{bios[0]:02x}, 0x{bios[1]:02x}); return; {comment}")
                return
            jt = self.f.jump_tables.get(pc)
            o.append(f"  {{ uint32_t target = {self.R(i.rs)}; {comment}")
            o.append(f"    {slot_c}")
            if jt:
                o.append("    switch (target) {")
                for t in sorted(set(jt.targets)):
                    o.append(f"      case 0x{t:08x}u: goto L_{t:08x};")
                o.append(f"      default: psx_bad_jump(c, 0x{pc:08x}u, target); return;")
                o.append("    } }")
            else:
                o.append("    psx_call(c, target); return; }")
            return
        raise ValueError(f"unhandled control op {i}")


def emit_module(mod_name: str, an: Analyzer, hle: dict[int, str], warnings: list[str],
                index_base: int) -> list[tuple[int, str]]:
    out = []
    ordered = sorted(an.functions)
    for idx, entry in enumerate(ordered):
        if entry in hle:
            continue
        out.append((entry, FunctionEmitter(mod_name, an, an.functions[entry], hle, warnings, index_base + idx).emit()))
    return out
