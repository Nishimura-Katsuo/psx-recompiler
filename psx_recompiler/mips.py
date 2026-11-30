"""MIPS R3000A (PS1 CPU) instruction decoder.

Also decodes the register trap instructions used by PsyQ GCC for signed division checks.
"""

from __future__ import annotations

from dataclasses import dataclass, field

REG_NAMES = [
    "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3",
    "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7",
    "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7",
    "t8", "t9", "k0", "k1", "gp", "sp", "fp", "ra",
]

K_ALU = "alu"
K_LOAD = "load"
K_STORE = "store"
K_BRANCH = "branch"
K_JUMP = "jump"
K_JUMP_REG = "jumpreg"
K_COP0 = "cop0"
K_GTE = "gte"
K_GTE_MEM = "gtemem"
K_SYSCALL = "syscall"
K_BREAK = "break"
K_TRAP = "trap"
K_INVALID = "invalid"


@dataclass(slots=True)
class Insn:
    addr: int
    word: int
    op: str
    kind: str
    rs: int = 0
    rt: int = 0
    rd: int = 0
    sa: int = 0
    imm: int = 0
    target: int = 0
    funct: int = 0
    reads: tuple = field(default_factory=tuple)
    writes: tuple = field(default_factory=tuple)

    @property
    def has_delay_slot(self) -> bool:
        return self.kind in (K_BRANCH, K_JUMP, K_JUMP_REG)

    @property
    def is_call(self) -> bool:
        return self.op in ("jal", "jalr", "bltzal", "bgezal")

    def __str__(self) -> str:
        return f"{self.addr:08x}: {disasm(self)}"


def _sext16(v: int) -> int:
    v &= 0xFFFF
    return v - 0x10000 if v & 0x8000 else v


_SPECIAL = {
    0x00: "sll", 0x02: "srl", 0x03: "sra", 0x04: "sllv", 0x06: "srlv", 0x07: "srav",
    0x08: "jr", 0x09: "jalr", 0x0C: "syscall", 0x0D: "break",
    0x10: "mfhi", 0x11: "mthi", 0x12: "mflo", 0x13: "mtlo",
    0x18: "mult", 0x19: "multu", 0x1A: "div", 0x1B: "divu",
    0x20: "add", 0x21: "addu", 0x22: "sub", 0x23: "subu",
    0x24: "and", 0x25: "or", 0x26: "xor", 0x27: "nor", 0x2A: "slt", 0x2B: "sltu",
    0x30: "tge", 0x31: "tgeu", 0x32: "tlt", 0x33: "tltu", 0x34: "teq", 0x36: "tne",
}

_IMM_OPS = {
    0x08: "addi", 0x09: "addiu", 0x0A: "slti", 0x0B: "sltiu",
    0x0C: "andi", 0x0D: "ori", 0x0E: "xori", 0x0F: "lui",
}

_LOADS = {0x20: "lb", 0x21: "lh", 0x22: "lwl", 0x23: "lw", 0x24: "lbu", 0x25: "lhu", 0x26: "lwr"}
_STORES = {0x28: "sb", 0x29: "sh", 0x2A: "swl", 0x2B: "sw", 0x2E: "swr"}
_BRANCHES = {0x04: "beq", 0x05: "bne", 0x06: "blez", 0x07: "bgtz"}

GTE_COMMANDS = {
    0x01: "RTPS", 0x06: "NCLIP", 0x0C: "OP", 0x10: "DPCS", 0x11: "INTPL", 0x12: "MVMVA",
    0x13: "NCDS", 0x14: "CDP", 0x16: "NCDT", 0x1B: "NCCS", 0x1C: "CC", 0x1E: "NCS",
    0x20: "NCT", 0x28: "SQR", 0x29: "DCPL", 0x2A: "DPCT", 0x2D: "AVSZ3", 0x2E: "AVSZ4",
    0x30: "RTPT", 0x3D: "GPF", 0x3E: "GPL", 0x3F: "NCCT",
}


def decode(word: int, addr: int) -> Insn:
    opc = word >> 26
    rs = (word >> 21) & 31
    rt = (word >> 16) & 31
    rd = (word >> 11) & 31
    sa = (word >> 6) & 31
    funct = word & 63
    imm16 = word & 0xFFFF

    def mk(op, kind, **kw):
        return Insn(addr=addr, word=word, op=op, kind=kind, rs=rs, rt=rt, rd=rd, sa=sa, funct=funct, **kw)

    if opc == 0x00:
        op = _SPECIAL.get(funct)
        if op is None:
            return mk("invalid", K_INVALID)
        if op in ("sll", "srl", "sra"):
            return mk(op, K_ALU, reads=(rt,), writes=(rd,))
        if op in ("sllv", "srlv", "srav"):
            return mk(op, K_ALU, reads=(rt, rs), writes=(rd,))
        if op == "jr":
            return mk(op, K_JUMP_REG, reads=(rs,))
        if op == "jalr":
            return mk(op, K_JUMP_REG, reads=(rs,), writes=(rd,))
        if op == "syscall":
            return mk(op, K_SYSCALL, imm=(word >> 6) & 0xFFFFF)
        if op == "break":
            return mk(op, K_BREAK, imm=(word >> 6) & 0xFFFFF)
        if op in ("tge", "tgeu", "tlt", "tltu", "teq", "tne"):
            return mk(op, K_TRAP, imm=(word >> 6) & 0x3FF, reads=(rs, rt))
        if op in ("mfhi", "mflo"):
            return mk(op, K_ALU, writes=(rd,))
        if op in ("mthi", "mtlo"):
            return mk(op, K_ALU, reads=(rs,))
        if op in ("mult", "multu", "div", "divu"):
            return mk(op, K_ALU, reads=(rs, rt))
        return mk(op, K_ALU, reads=(rs, rt), writes=(rd,))

    if opc == 0x01:
        is_link = (rt & 0x1E) == 0x10
        op = ("bgez" if rt & 1 else "bltz") + ("al" if is_link else "")
        target = (addr + 4 + (_sext16(imm16) << 2)) & 0xFFFFFFFF
        return mk(op, K_BRANCH, imm=_sext16(imm16), target=target, reads=(rs,), writes=((31,) if is_link else ()))

    if opc in (0x02, 0x03):
        target = ((addr + 4) & 0xF0000000) | ((word & 0x03FFFFFF) << 2)
        return mk("j" if opc == 0x02 else "jal", K_JUMP, target=target, writes=((31,) if opc == 0x03 else ()))

    if opc in _BRANCHES:
        op = _BRANCHES[opc]
        target = (addr + 4 + (_sext16(imm16) << 2)) & 0xFFFFFFFF
        reads = (rs, rt) if op in ("beq", "bne") else (rs,)
        return mk(op, K_BRANCH, imm=_sext16(imm16), target=target, reads=reads)

    if opc in _IMM_OPS:
        op = _IMM_OPS[opc]
        if op == "lui":
            return mk(op, K_ALU, imm=imm16, writes=(rt,))
        imm = imm16 if op in ("andi", "ori", "xori") else _sext16(imm16)
        return mk(op, K_ALU, imm=imm, reads=(rs,), writes=(rt,))

    if opc in _LOADS:
        op = _LOADS[opc]
        reads = (rs, rt) if op in ("lwl", "lwr") else (rs,)
        return mk(op, K_LOAD, imm=_sext16(imm16), reads=reads, writes=(rt,))

    if opc in _STORES:
        return mk(_STORES[opc], K_STORE, imm=_sext16(imm16), reads=(rs, rt))

    if opc == 0x10:
        if rs == 0x00:
            return mk("mfc0", K_COP0, writes=(rt,))
        if rs == 0x04:
            return mk("mtc0", K_COP0, reads=(rt,))
        if rs == 0x10 and funct == 0x10:
            return mk("rfe", K_COP0)
        return mk("invalid", K_INVALID)

    if opc == 0x12:
        if rs & 0x10:
            return mk("cop2", K_GTE, imm=word & 0x1FFFFFF)
        if rs == 0x00:
            return mk("mfc2", K_GTE, writes=(rt,))
        if rs == 0x02:
            return mk("cfc2", K_GTE, writes=(rt,))
        if rs == 0x04:
            return mk("mtc2", K_GTE, reads=(rt,))
        if rs == 0x06:
            return mk("ctc2", K_GTE, reads=(rt,))
        return mk("invalid", K_INVALID)

    if opc == 0x32:
        return mk("lwc2", K_GTE_MEM, imm=_sext16(imm16), reads=(rs,))
    if opc == 0x3A:
        return mk("swc2", K_GTE_MEM, imm=_sext16(imm16), reads=(rs,))

    return mk("invalid", K_INVALID)


def disasm(i: Insn) -> str:
    r = REG_NAMES
    op = i.op
    if op == "invalid":
        return f".word 0x{i.word:08x}"
    if i.word == 0:
        return "nop"
    if op in ("sll", "srl", "sra"):
        return f"{op} {r[i.rd]}, {r[i.rt]}, {i.sa}"
    if op in ("sllv", "srlv", "srav"):
        return f"{op} {r[i.rd]}, {r[i.rt]}, {r[i.rs]}"
    if op == "jr":
        return f"jr {r[i.rs]}"
    if op == "jalr":
        return f"jalr {r[i.rd]}, {r[i.rs]}"
    if op in ("syscall", "break"):
        return f"{op} 0x{i.imm:x}"
    if i.kind == K_TRAP:
        return f"{op} {r[i.rs]}, {r[i.rt]}, 0x{i.imm:x}"
    if op in ("mfhi", "mflo"):
        return f"{op} {r[i.rd]}"
    if op in ("mthi", "mtlo"):
        return f"{op} {r[i.rs]}"
    if op in ("mult", "multu", "div", "divu"):
        return f"{op} {r[i.rs]}, {r[i.rt]}"
    if i.kind == K_ALU and op not in _IMM_OPS.values():
        return f"{op} {r[i.rd]}, {r[i.rs]}, {r[i.rt]}"
    if op == "lui":
        return f"lui {r[i.rt]}, 0x{i.imm:x}"
    if i.kind == K_ALU:
        return f"{op} {r[i.rt]}, {r[i.rs]}, {i.imm}"
    if i.kind in (K_LOAD, K_STORE):
        return f"{op} {r[i.rt]}, {i.imm}({r[i.rs]})"
    if i.kind == K_BRANCH:
        if op in ("beq", "bne"):
            return f"{op} {r[i.rs]}, {r[i.rt]}, 0x{i.target:08x}"
        return f"{op} {r[i.rs]}, 0x{i.target:08x}"
    if i.kind == K_JUMP:
        return f"{op} 0x{i.target:08x}"
    if op in ("mfc0", "mtc0"):
        return f"{op} {r[i.rt]}, cop0r{i.rd}"
    if op == "rfe":
        return "rfe"
    if op in ("mfc2", "mtc2"):
        return f"{op} {r[i.rt]}, gte_d{i.rd}"
    if op in ("cfc2", "ctc2"):
        return f"{op} {r[i.rt]}, gte_c{i.rd}"
    if op == "cop2":
        return f"cop2 {GTE_COMMANDS.get(i.imm & 63, '?')} 0x{i.imm:07x}"
    if op in ("lwc2", "swc2"):
        return f"{op} gte_d{i.rt}, {i.imm}({r[i.rs]})"
    return op
