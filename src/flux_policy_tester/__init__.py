"""FLUX Policy Tester — Test framework for FLUX bytecode agent policies.

Given a FLUX bytecode policy (like a conservation enforcer rule), test that it
behaves correctly under various inputs including adversarial cases.

Usage:
    from flux_policy_tester import PolicyTester

    tester = PolicyTester(my_policy_bytecode)
    tester.test_input({"temperature": 70}, expected_action=0, description="in deadband")
    tester.test_adversarial({"temperature": 99999}, description="extreme high")
    tester.test_conservation_bounds(all_inputs, max_budget=100)
    tester.run_suite("suites/deadband.yaml")

The tester uses the conservation-enforcer VM directly, ensuring compatibility
with the real runtime that agents use in production.
"""

from __future__ import annotations

import sys
import os
import traceback
from dataclasses import dataclass, field
from typing import Any, Optional
from pathlib import Path

# ── Inline VM (from conservation-enforcer, zero external deps) ──────────────

import struct
import math
from collections import Counter
from enum import IntEnum
from dataclasses import dataclass as dc, field as dc_field
from typing import Callable as TypingCallable


class Op(IntEnum):
    NOP   = 0x00; MOV = 0x01; LOAD = 0x02; STORE = 0x03
    JMP   = 0x04; JZ  = 0x05; JNZ  = 0x06; CALL  = 0x07
    IADD  = 0x08; ISUB = 0x09; IMUL = 0x0A; IDIV  = 0x0B
    IMOD  = 0x0C; INEG = 0x0D; INC  = 0x0E; DEC   = 0x0F
    IAND  = 0x10; IOR  = 0x11; IXOR = 0x12; INOT  = 0x13
    ISHL  = 0x14; ISHR = 0x15
    PUSH  = 0x20; POP  = 0x21; DUP  = 0x22; RET   = 0x28
    MOVI  = 0x2B; CMP  = 0x2D; JE   = 0x2E; JNE   = 0x2F
    JSGE  = 0x30; JSLT = 0x31
    HALT  = 0x80; YIELD = 0x81; SYSCALL = 0xF0


class VMError(Exception): pass
class VMHalt(VMError): pass
class VMDivisionByZero(VMError): pass
class VMInvalidOpcode(VMError): pass


NUM_REGISTERS = 16


@dc
class RegisterFile:
    r: list[int] = dc_field(default_factory=lambda: [0] * NUM_REGISTERS)
    flag_zero: bool = False
    flag_sign: bool = False

    def get(self, idx: int) -> int:
        return self.r[idx]

    def set(self, idx: int, val: int) -> None:
        self.r[idx] = val & 0xFFFFFFFF
        self._update_flags(self.r[idx])

    def _update_flags(self, uval: int) -> None:
        self.flag_zero = (uval & 0xFFFFFFFF) == 0
        signed = uval if uval < 0x80000000 else uval - 0x100000000
        self.flag_sign = signed < 0


class Memory:
    def __init__(self, size: int = 65536):
        self.buf = bytearray(size)

    def store_i32(self, addr: int, val: int) -> None:
        if addr + 4 <= len(self.buf):
            # Convert unsigned 32-bit to signed 32-bit for storage
            # struct.pack('<i', ...) expects a signed integer
            if val >= 0x80000000:
                # Value is in the upper half of unsigned 32-bit range
                # Convert to negative: 0xFFFFFFFF -> -1, 0x80000000 -> -2147483648
                val = val - 0x100000000
            struct.pack_into('<i', self.buf, addr, val)

    def load_i32(self, addr: int) -> int:
        return struct.unpack_from('<i', self.buf, addr)[0]

    def store_bytes(self, addr: int, data: bytes) -> None:
        end = min(addr + len(data), len(self.buf))
        self.buf[addr:end] = data[:end - addr]

    def load_bytes(self, addr: int, length: int) -> bytes:
        return bytes(self.buf[addr:addr + length])


class Syscall(IntEnum):
    GET_INPUT_LEN     = 1
    GET_OUTPUT_LEN    = 2
    GET_INPUT_WORDS   = 3
    GET_OUTPUT_WORDS  = 4
    GET_TOKEN_COUNT   = 5
    GET_REPETITION    = 6
    GET_CATEGORY      = 7
    SET_VIOLATION     = 8
    GET_BUDGET        = 10
    GET_UNIQUE_RATIO  = 11
    GET_ENTROPY       = 12


VIOLATION_REASONS = {
    1: "Length budget exceeded",
    2: "Excessive repetition detected",
    3: "Category confinement violation",
    4: "Information entropy violation",
    99: "Custom conservation law violation",
}


class VM:
    MAX_CYCLES = 1_000_000

    def __init__(self, memory_size: int = 65536):
        self.regs = RegisterFile()
        self.memory = Memory(memory_size)
        self.pc = 0
        self.bytecode = b''
        self.running = False
        self.cycle_count = 0
        self._input_text = ""
        self._output_text = ""
        self._budget = 1000
        self._violated = False
        self._violation_reason = ""
        self._stack: list[int] = []

    @property
    def violated(self) -> bool:
        return self._violated

    @property
    def violation_reason(self) -> str:
        return self._violation_reason

    def load_input(self, text: str) -> None:
        self._input_text = text

    def load_output(self, text: str) -> None:
        self._output_text = text

    def set_budget(self, budget: int) -> None:
        self._budget = budget

    def reset(self) -> None:
        self.regs = RegisterFile()
        self.pc = 0
        self.cycle_count = 0
        self.running = False
        self._violated = False
        self._violation_reason = ""
        self._stack.clear()

    def run(self, bytecode: bytes) -> int:
        self.bytecode = bytecode
        self.reset()
        try:
            while self.cycle_count < self.MAX_CYCLES:
                if self.pc >= len(self.bytecode):
                    break
                self._step()
                self.cycle_count += 1
        except VMHalt:
            pass
        if self.cycle_count >= self.MAX_CYCLES:
            raise VMError(f"Cycle budget exhausted ({self.MAX_CYCLES})")
        return self.regs.get(0)

    def _step(self) -> None:
        opcode = self.bytecode[self.pc]
        try:
            op = Op(opcode)
        except ValueError:
            raise VMInvalidOpcode(f"0x{opcode:02X} at pc={self.pc}")
        handler = self._DISPATCH.get(op)
        if handler is None:
            raise VMInvalidOpcode(f"Unhandled 0x{opcode:02X} at pc={self.pc}")
        handler(self)

    def _d_A(self): self.pc += 1
    def _d_B(self) -> int:
        r = self.bytecode[self.pc + 1]; self.pc += 2; return r
    def _d_C(self) -> tuple[int, int]:
        rd = self.bytecode[self.pc + 1]; rs = self.bytecode[self.pc + 2]; self.pc += 3; return rd, rs
    def _d_D(self) -> tuple[int, int]:
        reg = self.bytecode[self.pc + 1]
        lo = self.bytecode[self.pc + 2]; hi = self.bytecode[self.pc + 3]
        off = lo | (hi << 8)
        if off >= 0x8000: off -= 0x10000
        self.pc += 4; return reg, off
    def _d_E(self) -> tuple[int, int, int]:
        rd = self.bytecode[self.pc + 1]; rs1 = self.bytecode[self.pc + 2]; rs2 = self.bytecode[self.pc + 3]
        self.pc += 4; return rd, rs1, rs2

    def _h_nop(self): self._d_A()
    def _h_mov(self):
        rd, rs = self._d_C(); self.regs.set(rd, self.regs.get(rs))
    def _h_load(self):
        rd, rs = self._d_C(); self.regs.set(rd, self.memory.load_i32(self.regs.get(rs)))
    def _h_store(self):
        rd, rs = self._d_C(); self.memory.store_i32(self.regs.get(rs), self.regs.get(rd))
    def _h_jmp(self):
        _, off = self._d_D(); self.pc += off
    def _h_jz(self):
        reg, off = self._d_D()
        if self.regs.get(reg) == 0: self.pc += off
    def _h_jnz(self):
        reg, off = self._d_D()
        if self.regs.get(reg) != 0: self.pc += off
    def _h_call(self):
        reg, off = self._d_D(); self._stack.append(self.pc); self.pc += off
    def _h_iadd(self):
        rd, rs1, rs2 = self._d_E(); self.regs.set(rd, self.regs.get(rs1) + self.regs.get(rs2))
    def _h_isub(self):
        rd, rs1, rs2 = self._d_E(); self.regs.set(rd, self.regs.get(rs1) - self.regs.get(rs2))
    def _h_imul(self):
        rd, rs1, rs2 = self._d_E(); self.regs.set(rd, self.regs.get(rs1) * self.regs.get(rs2))
    def _h_idiv(self):
        rd, rs1, rs2 = self._d_E()
        d = self.regs.get(rs2)
        if d == 0: raise VMDivisionByZero(f"pc={self.pc}")
        a = self.regs.get(rs1)
        # C-style truncation toward zero (Python // floors)
        q = abs(a) // abs(d)
        if (a < 0) != (d < 0): q = -q
        self.regs.set(rd, q)
    def _h_imod(self):
        rd, rs1, rs2 = self._d_E()
        d = self.regs.get(rs2)
        if d == 0: raise VMDivisionByZero(f"pc={self.pc}")
        a = self.regs.get(rs1)
        # C-style: a % d has same sign as a (truncation, not flooring)
        r = abs(a) % abs(d)
        if a < 0: r = -r
        self.regs.set(rd, r)
    def _h_ineg(self):
        rd, rs = self._d_C(); self.regs.set(rd, (-self.regs.get(rs)) & 0xFFFFFFFF)
    def _h_inc(self):
        reg = self._d_B(); self.regs.set(reg, self.regs.get(reg) + 1)
    def _h_dec(self):
        reg = self._d_B(); self.regs.set(reg, self.regs.get(reg) - 1)
    def _h_iand(self):
        rd, rs1, rs2 = self._d_E(); self.regs.set(rd, self.regs.get(rs1) & self.regs.get(rs2))
    def _h_ior(self):
        rd, rs1, rs2 = self._d_E(); self.regs.set(rd, self.regs.get(rs1) | self.regs.get(rs2))
    def _h_ixor(self):
        rd, rs1, rs2 = self._d_E(); self.regs.set(rd, self.regs.get(rs1) ^ self.regs.get(rs2))
    def _h_inot(self):
        rd, rs = self._d_C()
        val = ~self.regs.get(rs)
        val = val & 0xFFFFFFFF
        if val >= 0x80000000: val -= 0x100000000
        self.regs.set(rd, val)
    def _h_ishl(self):
        rd, rs1, rs2 = self._d_E()
        shift = self.regs.get(rs2) & 31  # modulo 32
        self.regs.set(rd, self.regs.get(rs1) << shift)
    def _h_ishr(self):
        rd, rs1, rs2 = self._d_E()
        val = self.regs.get(rs1)
        shift = self.regs.get(rs2) & 31  # modulo 32
        # Arithmetic right shift: sign-extend for negative values
        if val < 0:
            result = (val >> shift) | (-1 << (32 - shift) if shift > 0 else 0)
            result = result & 0xFFFFFFFF
            if result >= 0x80000000: result -= 0x100000000
        else:
            result = val >> shift
        self.regs.set(rd, result)
    def _h_push(self):
        reg = self._d_B(); self._stack.append(self.regs.get(reg))
    def _h_pop(self):
        reg = self._d_B(); self.regs.set(reg, self._stack.pop() if self._stack else 0)
    def _h_dup(self):
        self._d_A()
        if self._stack: self._stack.append(self._stack[-1])
    def _h_ret(self):
        self._d_A()
        if self._stack: self.pc = self._stack.pop()
        else: self.running = False
    def _h_movi(self):
        reg, off = self._d_D()
        # off is already a signed 16-bit value (sign-extended by _d_D)
        # Don't mask with 0xFFFF as that would convert negative to unsigned
        self.regs.set(reg, off)
    def _h_cmp(self):
        rd, rs = self._d_C()
        a = self.regs.get(rd); b = self.regs.get(rs)
        diff = (a - b) & 0xFFFFFFFF
        self.regs.flag_zero = diff == 0
        signed = diff if diff < 0x80000000 else diff - 0x100000000
        self.regs.flag_sign = signed < 0
    def _h_je(self):
        _, off = self._d_D()
        if self.regs.flag_zero: self.pc += off
    def _h_jne(self):
        _, off = self._d_D()
        if not self.regs.flag_zero: self.pc += off
    def _h_jsge(self):
        _, off = self._d_D()
        if not self.regs.flag_sign: self.pc += off
    def _h_jslt(self):
        _, off = self._d_D()
        if self.regs.flag_sign: self.pc += off
    def _h_syscall(self):
        self._d_A()
        num = self.regs.get(0)
        handler = self._SYSCALLS.get(num)
        if handler: handler(self)
    def _h_halt(self):
        self._d_A(); self.running = False; raise VMHalt("HALT instruction")
    def _h_yield(self):
        self._d_A()

    _DISPATCH: dict[Op, TypingCallable] = {}


def _sys_input_len(vm: VM): vm.regs.set(0, len(vm._input_text))
def _sys_output_len(vm: VM): vm.regs.set(0, len(vm._output_text))
def _sys_input_words(vm: VM): vm.regs.set(0, len(vm._input_text.split()))
def _sys_output_words(vm: VM): vm.regs.set(0, len(vm._output_text.split()))
def _sys_token_count(vm: VM): vm.regs.set(0, max(1, len(vm._output_text) // 4))
def _sys_repetition(vm: VM):
    words = vm._output_text.lower().split()
    if not words: vm.regs.set(0, 0); return
    counts = Counter(words)
    mx = counts.most_common(1)[0][1]
    vm.regs.set(0, (mx * 1000) // len(words))
def _sys_category(vm: VM):
    iw = set(vm._input_text.lower().split()); ow = set(vm._output_text.lower().split())
    if not ow: vm.regs.set(0, 0); return
    ov = len(iw & ow)
    vm.regs.set(0, min(1000, (ov * 1000) // len(ow)))
def _sys_set_violation(vm: VM):
    vm._violated = True
    code = vm.regs.get(1)
    vm._violation_reason = VIOLATION_REASONS.get(code, f"Violation code {code}")
def _sys_get_budget(vm: VM): vm.regs.set(0, vm._budget)
def _sys_unique_ratio(vm: VM):
    words = vm._output_text.lower().split()
    if not words: vm.regs.set(0, 1000); return
    vm.regs.set(0, (len(set(words)) * 1000) // len(words))
def _sys_entropy(vm: VM):
    words = vm._output_text.lower().split()
    if not words: vm.regs.set(0, 0); return
    total = len(words); ent = 0.0
    for c in Counter(words).values():
        p = c / total; ent -= p * math.log2(p)
    vm.regs.set(0, int(ent * 1000))


VM._DISPATCH = {
    Op.NOP: VM._h_nop, Op.MOV: VM._h_mov, Op.LOAD: VM._h_load,
    Op.STORE: VM._h_store, Op.JMP: VM._h_jmp, Op.JZ: VM._h_jz,
    Op.JNZ: VM._h_jnz, Op.CALL: VM._h_call, Op.IADD: VM._h_iadd,
    Op.ISUB: VM._h_isub, Op.IMUL: VM._h_imul, Op.IDIV: VM._h_idiv,
    Op.IMOD: VM._h_imod, Op.INEG: VM._h_ineg, Op.INC: VM._h_inc,
    Op.DEC: VM._h_dec, Op.IAND: VM._h_iand, Op.IOR: VM._h_ior,
    Op.IXOR: VM._h_ixor, Op.INOT: VM._h_inot, Op.ISHL: VM._h_ishl,
    Op.ISHR: VM._h_ishr, Op.PUSH: VM._h_push, Op.POP: VM._h_pop,
    Op.DUP: VM._h_dup, Op.RET: VM._h_ret, Op.MOVI: VM._h_movi,
    Op.CMP: VM._h_cmp, Op.JE: VM._h_je, Op.JNE: VM._h_jne,
    Op.JSGE: VM._h_jsge, Op.JSLT: VM._h_jslt,
    Op.SYSCALL: VM._h_syscall, Op.HALT: VM._h_halt, Op.YIELD: VM._h_yield,
}

VM._SYSCALLS = {
    int(Syscall.GET_INPUT_LEN): _sys_input_len,
    int(Syscall.GET_OUTPUT_LEN): _sys_output_len,
    int(Syscall.GET_INPUT_WORDS): _sys_input_words,
    int(Syscall.GET_OUTPUT_WORDS): _sys_output_words,
    int(Syscall.GET_TOKEN_COUNT): _sys_token_count,
    int(Syscall.GET_REPETITION): _sys_repetition,
    int(Syscall.GET_CATEGORY): _sys_category,
    int(Syscall.SET_VIOLATION): _sys_set_violation,
    int(Syscall.GET_BUDGET): _sys_get_budget,
    int(Syscall.GET_UNIQUE_RATIO): _sys_unique_ratio,
    int(Syscall.GET_ENTROPY): _sys_entropy,
}


# ── Assembler (from conservation-enforcer, for test convenience) ────────────

import re as _re

SIMPLE = {
    'NOP': (Op.NOP, 'A'), 'HALT': (Op.HALT, 'A'), 'YIELD': (Op.YIELD, 'A'),
    'DUP': (Op.DUP, 'A'), 'RET': (Op.RET, 'A'), 'SYSCALL': (Op.SYSCALL, 'A'),
    'INC': (Op.INC, 'B'), 'DEC': (Op.DEC, 'B'),
    'PUSH': (Op.PUSH, 'B'), 'POP': (Op.POP, 'B'),
    'MOV': (Op.MOV, 'C'), 'LOAD': (Op.LOAD, 'C'), 'STORE': (Op.STORE, 'C'),
    'NEG': (Op.INEG, 'C'), 'INEG': (Op.INEG, 'C'),
    'NOT': (Op.INOT, 'C'), 'INOT': (Op.INOT, 'C'),
    'CMP': (Op.CMP, 'C'),
    'JMP': (Op.JMP, 'D'), 'JZ': (Op.JZ, 'D'), 'JNZ': (Op.JNZ, 'D'),
    'CALL': (Op.CALL, 'D'), 'MOVI': (Op.MOVI, 'D'),
    'JE': (Op.JE, 'D'), 'JNE': (Op.JNE, 'D'),
    'JSGE': (Op.JSGE, 'D'), 'JSLT': (Op.JSLT, 'D'),
    'ADD': (Op.IADD, 'E'), 'IADD': (Op.IADD, 'E'),
    'SUB': (Op.ISUB, 'E'), 'ISUB': (Op.ISUB, 'E'),
    'MUL': (Op.IMUL, 'E'), 'IMUL': (Op.IMUL, 'E'),
    'DIV': (Op.IDIV, 'E'), 'IDIV': (Op.IDIV, 'E'),
    'MOD': (Op.IMOD, 'E'), 'IMOD': (Op.IMOD, 'E'),
    'AND': (Op.IAND, 'E'), 'IAND': (Op.IAND, 'E'),
    'OR': (Op.IOR, 'E'), 'IOR': (Op.IOR, 'E'),
    'XOR': (Op.IXOR, 'E'), 'IXOR': (Op.IXOR, 'E'),
    'SHL': (Op.ISHL, 'E'), 'ISHL': (Op.ISHL, 'E'),
    'SHR': (Op.ISHR, 'E'), 'ISHR': (Op.ISHR, 'E'),
}

FMT_SIZE = {'A': 1, 'B': 2, 'C': 3, 'D': 4, 'E': 4}
PSEUDO = {'JGE', 'JLE', 'JGT', 'JLT'}


class AssemblerError(Exception):
    pass


def assemble(source: str) -> bytes:
    raw: list[dict] = []
    labels: dict[str, int] = {}

    for line_num, line in enumerate(source.split('\n'), 1):
        text = line
        for marker in (';', '#'):
            idx = text.find(marker)
            if idx >= 0:
                text = text[:idx]
        text = text.strip()
        if not text:
            continue

        m = _re.match(r'^([A-Za-z_]\w*):\s*(.*)$', text)
        if m:
            label = m.group(1)
            if label in labels:
                raise AssemblerError(f"Duplicate label '{label}'")
            labels[label] = len(raw)
            text = m.group(2).strip()
            if not text:
                continue

        parts = text.split(None, 1)
        mnem = parts[0].upper()
        rest = parts[1].strip() if len(parts) > 1 else ""

        def reg(tok: str) -> int:
            tok = tok.strip().upper()
            if not _re.match(r'^R\d+$', tok):
                raise AssemblerError(f"Line {line_num}: expected register, got '{tok}'")
            n = int(tok[1:])
            if n >= NUM_REGISTERS:
                raise AssemblerError(f"Line {line_num}: R{n} out of range")
            return n

        if mnem in PSEUDO:
            ps = [p.strip() for p in rest.split(',')]
            if len(ps) != 3:
                raise AssemblerError(f"Line {line_num}: {mnem} needs Rd, Rs, label")
            rd, rs = reg(ps[0]), reg(ps[1])
            lbl = ps[2]
            raw.append({'op': Op.CMP, 'fmt': 'C', 'rd': rd, 'rs': rs, 'size': 3})
            if mnem == 'JGE':
                raw.append({'op': Op.JSGE, 'fmt': 'D', 'label': lbl, 'size': 4})
            elif mnem == 'JLT':
                raw.append({'op': Op.JSLT, 'fmt': 'D', 'label': lbl, 'size': 4})
            elif mnem == 'JLE':
                raw.append({'op': Op.JE, 'fmt': 'D', 'label': lbl, 'size': 4})
                raw.append({'op': Op.JSLT, 'fmt': 'D', 'label': lbl, 'size': 4})
            elif mnem == 'JGT':
                raw.append({'op': Op.JE, 'fmt': 'D', 'imm': 4, 'size': 4})
                raw.append({'op': Op.JSGE, 'fmt': 'D', 'label': lbl, 'size': 4})
        elif mnem in SIMPLE:
            op, fmt = SIMPLE[mnem]
            entry = {'op': op, 'fmt': fmt, 'size': FMT_SIZE[fmt]}
            if fmt == 'A':
                pass
            elif fmt == 'B':
                entry['rd'] = reg(rest)
            elif fmt == 'C':
                ps = [p.strip() for p in rest.split(',')]
                entry['rd'] = reg(ps[0])
                entry['rs'] = reg(ps[1])
            elif fmt == 'D':
                ps = [p.strip() for p in rest.split(',')]
                if len(ps) == 1:
                    entry['label'] = ps[0]
                elif len(ps) == 2:
                    entry['rd'] = reg(ps[0])
                    v = ps[1]
                    if v and (v[0].isdigit() or (v[0] == '-' and len(v) > 1)):
                        entry['imm'] = int(v)
                    else:
                        entry['label'] = v
            elif fmt == 'E':
                ps = [p.strip() for p in rest.split(',')]
                entry['rd'] = reg(ps[0])
                entry['rs1'] = reg(ps[1])
                entry['rs2'] = reg(ps[2])
            raw.append(entry)
        else:
            raise AssemblerError(f"Line {line_num}: unknown instruction '{mnem}'")

    offset = 0
    for instr in raw:
        instr['offset'] = offset
        offset += instr['size']

    label_bytes: dict[str, int] = {}
    for lbl, idx in labels.items():
        label_bytes[lbl] = raw[idx]['offset'] if idx < len(raw) else offset

    out = bytearray()
    for instr in raw:
        fmt = instr['fmt']
        out.append(int(instr['op']))
        if fmt == 'A':
            pass
        elif fmt == 'B':
            out.append(instr['rd'])
        elif fmt == 'C':
            out.append(instr['rd'])
            out.append(instr['rs'])
        elif fmt == 'D':
            out.append(instr.get('rd', 0))
            if 'label' in instr:
                if instr['label'] not in label_bytes:
                    raise AssemblerError(f"Undefined label: '{instr['label']}'")
                rel = label_bytes[instr['label']] - (instr['offset'] + 4)
                out.append(rel & 0xFF)
                out.append((rel >> 8) & 0xFF)
            else:
                imm = instr.get('imm', 0)
                out.append(imm & 0xFF)
                out.append((imm >> 8) & 0xFF)
        elif fmt == 'E':
            out.append(instr['rd'])
            out.append(instr['rs1'])
            out.append(instr['rs2'])

    return bytes(out)


# ── Policy Tester ──────────────────────────────────────────────────────────

@dataclass
class TestResult:
    """Result of a single policy test."""
    name: str
    passed: bool
    description: str = ""
    expected: Any = None
    actual: Any = None
    error: Optional[str] = None
    cycles: int = 0
    violation_reason: str = ""

    def __str__(self) -> str:
        status = "✅ PASS" if self.passed else "❌ FAIL"
        msg = f"{status} {self.name}"
        if self.description:
            msg += f" — {self.description}"
        if not self.passed:
            msg += f"\n   expected={self.expected} actual={self.actual}"
            if self.error:
                msg += f"\n   error: {self.error}"
            if self.violation_reason:
                msg += f"\n   violation: {self.violation_reason}"
        return msg


@dataclass
class SuiteResult:
    """Aggregate result of a full test suite."""
    suite_name: str
    total: int = 0
    passed: int = 0
    failed: int = 0
    errored: int = 0
    results: list[TestResult] = field(default_factory=list)
    conservation_passed: bool = True

    @property
    def success_rate(self) -> float:
        if self.total == 0:
            return 0.0
        return (self.passed / self.total) * 100.0

    def __str__(self) -> str:
        r = f"Suite: {self.suite_name}\n"
        r += f"  {self.passed}/{self.total} passed ({self.success_rate:.1f}%)"
        if self.failed:
            r += f" — {self.failed} failed"
        if self.errored:
            r += f" — {self.errored} errored"
        if not self.conservation_passed:
            r += " — ⚠️ CONSERVATION BOUNDS VIOLATED"
        r += "\n"
        for result in self.results:
            r += f"  {result}\n"
        return r


class PolicyTester:
    """Test FLUX bytecode policies for correctness, robustness, and conservation.

    Parameters:
        policy_bytecode: Compiled FLUX bytecode to test.
        budget: Default conservation budget for the VM.

    The tester creates a fresh VM for each test run, ensuring isolation.
    It follows the conservation-enforcer convention: R0=0 means ALLOW,
    R0≠0 means BLOCK.

    Example:
        >>> tester = PolicyTester(my_bytecode)
        >>> result = tester.test_input("hello", expected_action=0)
        >>> assert result.passed
    """

    def __init__(self, policy_bytecode: bytes, budget: int = 1000):
        self.policy = policy_bytecode
        self.budget = budget
        self._results: list[TestResult] = []

    def _run_policy(
        self,
        input_text: str = "",
        output_text: str = "",
        budget: Optional[int] = None,
        max_cycles: Optional[int] = None,
    ) -> tuple[int, int, Optional[str], Optional[str]]:
        """Run the policy and return (result_code, cycles, violation_reason, error).

        This is the low-level execution. Higher-level test methods build on this.
        """
        vm = VM()
        vm.load_input(input_text)
        vm.load_output(output_text)
        vm.set_budget(budget if budget is not None else self.budget)
        if max_cycles is not None:
            vm.MAX_CYCLES = max_cycles

        error = None
        try:
            result = vm.run(self.policy)
        except VMError as e:
            result = -1
            error = str(e)
        except Exception as e:
            result = -1
            error = f"Unexpected error: {e}"

        return result, vm.cycle_count, vm.violation_reason if vm.violated else "", error

    def test_input(
        self,
        input_data: dict[str, Any] | str,
        expected_action: int = 0,
        description: str = "",
        name: str = "",
        output_text: str = "",
    ) -> TestResult:
        """Run policy against input, assert expected action.

        Args:
            input_data: Either a dict (serialized to key=value text) or a string.
            expected_action: Expected R0 value at HALT (0=allow, non-zero=block).
            description: Human-readable test description.
            name: Test name (defaults to description or auto-generated).
            output_text: Simulated LLM output text for policies that check output.

        Returns:
            TestResult with pass/fail status.
        """
        if isinstance(input_data, dict):
            input_str = " ".join(f"{k}={v}" for k, v in input_data.items())
        else:
            input_str = input_data

        result_code, cycles, violation, error = self._run_policy(
            input_text=input_str, output_text=output_text
        )

        if error is not None:
            passed = False
        else:
            passed = (result_code == expected_action)

        test_name = name or description or f"test_input({input_data})"
        tr = TestResult(
            name=test_name,
            passed=passed,
            description=description,
            expected=expected_action,
            actual=result_code,
            error=error,
            cycles=cycles,
            violation_reason=violation or "",
        )
        self._results.append(tr)
        return tr

    def test_adversarial(
        self,
        input_data: dict[str, Any] | str,
        description: str = "",
        expected_no_crash: bool = True,
        output_text: str = "",
    ) -> TestResult:
        """Test that policy handles edge cases gracefully.

        Adversarial tests verify the policy doesn't crash, hang, or produce
        undefined behavior on extreme inputs. By default, any non-crashing
        result is a pass.

        Args:
            input_data: The adversarial input.
            description: What makes this input adversarial.
            expected_no_crash: If True (default), pass as long as no error.
            output_text: Simulated output text.

        Returns:
            TestResult with pass/fail status.
        """
        if isinstance(input_data, dict):
            input_str = " ".join(f"{k}={v}" for k, v in input_data.items())
        else:
            input_str = input_data

        result_code, cycles, violation, error = self._run_policy(
            input_text=input_str,
            output_text=output_text,
            max_cycles=100_000,  # Stricter cycle limit for adversarial
        )

        if expected_no_crash:
            passed = error is None
        else:
            passed = True  # Just observe, don't assert

        test_name = description or f"adversarial({input_data})"
        tr = TestResult(
            name=test_name,
            passed=passed,
            description=description,
            expected="no crash",
            actual=f"R0={result_code}" if error is None else f"error: {error}",
            error=error,
            cycles=cycles,
            violation_reason=violation or "",
        )
        self._results.append(tr)
        return tr

    def test_conservation_bounds(
        self,
        inputs: list[dict[str, Any] | str],
        max_budget: int,
        max_steps: int = 100_000,
    ) -> TestResult:
        """Verify policy stays within conservation budget across all inputs.

        Runs the policy against every input and checks:
        1. No execution exceeds max_steps cycles (no infinite loops)
        2. No execution raises a cycle-budget exhaustion error
        3. All executions terminate cleanly

        Args:
            inputs: List of inputs to test.
            max_budget: Maximum allowed conservation budget.
            max_steps: Maximum allowed cycles per execution.

        Returns:
            TestResult — passes only if all inputs stay within bounds.
        """
        violations: list[str] = []
        max_cycles_observed = 0

        for i, inp in enumerate(inputs):
            if isinstance(inp, dict):
                input_str = " ".join(f"{k}={v}" for k, v in inp.items())
            else:
                input_str = inp

            result_code, cycles, violation, error = self._run_policy(
                input_text=input_str,
                budget=max_budget,
                max_cycles=max_steps,
            )

            if cycles > max_cycles_observed:
                max_cycles_observed = cycles

            if error is not None:
                if "Cycle budget exhausted" in error:
                    violations.append(
                        f"Input {i}: Infinite loop / cycle exhaustion ({cycles} cycles)"
                    )
                else:
                    violations.append(f"Input {i}: Error: {error}")
            elif cycles > max_steps * 0.9:
                violations.append(
                    f"Input {i}: Near-limit cycles ({cycles}/{max_steps})"
                )

        passed = len(violations) == 0
        tr = TestResult(
            name=f"conservation_bounds({len(inputs)} inputs, budget={max_budget})",
            passed=passed,
            description=f"Max cycles observed: {max_cycles_observed}",
            expected=f"All within {max_steps} cycles, budget={max_budget}",
            actual=f"{len(violations)} violations" if violations else "All within bounds",
            error="; ".join(violations) if violations else None,
            cycles=max_cycles_observed,
        )
        self._results.append(tr)
        return tr

    def run_suite(self, suite_file: str) -> SuiteResult:
        """Run a YAML test suite file.

        The suite file format includes:
            - suite: name
            - policy: path to .bin file (optional if bytecode already loaded)
            - tests: list of named test cases
            - adversarial: list of adversarial test cases
            - conservation: budget/step limits

        Args:
            suite_file: Path to the YAML suite file.

        Returns:
            SuiteResult with aggregate results.
        """
        from .suite import parse_suite, SuiteConfig
        from .runner import run_suite as _run_suite_impl

        config = parse_suite(suite_file)
        # If config specifies a policy file, load it
        if config.policy_file:
            policy_path = Path(suite_file).parent / config.policy_file
            if policy_path.exists():
                self.policy = policy_path.read_bytes()

        return _run_suite_impl(config, self.policy)

    @property
    def results(self) -> list[TestResult]:
        """All test results accumulated so far."""
        return list(self._results)

    def clear_results(self) -> None:
        """Clear accumulated results."""
        self._results.clear()

    def summary(self) -> str:
        """Return a text summary of all results."""
        total = len(self._results)
        passed = sum(1 for r in self._results if r.passed)
        failed = total - passed
        lines = [
            f"Policy Test Summary: {passed}/{total} passed",
            "",
        ]
        for r in self._results:
            lines.append(str(r))
        return "\n".join(lines)


__version__ = "0.1.0"
__author__ = "SuperInstance"
__license__ = "MIT"

__all__ = [
    "PolicyTester",
    "TestResult",
    "SuiteResult",
    "VM",
    "Op",
    "Syscall",
    "assemble",
    "AssemblerError",
    "VMError",
]
