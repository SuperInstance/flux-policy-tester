# Security Audit Report: flux-policy-tester v0.1.0

**Date:** 2026-07-19
**Auditor:** Claude Opus 4.8
**Version:** v0.1.1
**Scope:** Complete audit of `src/flux_policy_tester/` and `tests/`

---

## Executive Summary

A thorough security and correctness audit was conducted on the `flux-policy-tester` Python package. **Three (3) confirmed bugs** were identified, all of which have been **fixed** with regression tests added.

All bugs were in the VM implementation within `src/flux_policy_tester/__init__.py`:
1. **Arithmetic right shift (ISHR) does not preserve sign bit** — CRITICAL
2. **MOVI instruction incorrectly handles negative values** — HIGH
3. **Memory.store_i32 has incorrect sign handling** — HIGH

**Status:** ✅ All bugs fixed, all tests passing (44/44)

---

## Detailed Findings

### Bug #1: Arithmetic Right Shift (ISHR) Does Not Preserve Sign Bit

**Severity:** CRITICAL
**Location:** `src/flux_policy_tester/__init__.py:255`
**Type:** Correctness bug

#### Description

The `ISHR` instruction implements an arithmetic right shift, which should preserve the sign bit of the operand. The current implementation uses Python's `>>` operator on unsigned 32-bit values, resulting in a logical right shift that fills with zeros from the left.

**Impact:** Any code using arithmetic right shift on negative numbers will get incorrect results. For example, `-1 >> 1` returns `2147483647` (0x7FFFFFFF) instead of `-1` (0xFFFFFFFF).

#### Vulnerable Code

```python
def _h_ishr(self):
    rd, rs1, rs2 = self._d_E()
    self.regs.set(rd, self.regs.get(rs1) >> self.regs.get(rs2))
```

#### Proof of Concept

```python
from flux_policy_tester import assemble, VM

code = assemble("""
    MOVI R0, -1
    MOVI R1, 1
    SHR R2, R0, R1
    HALT
""")
vm = VM()
vm.run(code)
# Before fix: R2 = 32767 (incorrect)
# After fix:  R2 = -1 (correct)
```

#### Fix Applied

```python
def _h_ishr(self):
    rd, rs1, rs2 = self._d_E()
    val = self.regs.get(rs1)
    shift = self.regs.get(rs2)
    # Implement arithmetic right shift (preserves sign bit)
    if val & 0x80000000:
        # Sign bit is set - shift and fill with 1s from the left
        result = (val >> shift) | (0xFFFFFFFF << (32 - shift))
    else:
        # Sign bit is clear - normal logical right shift
        result = val >> shift
    self.regs.set(rd, result)
```

#### Regression Test

`tests/test_regression_audit.py::TestArithmeticRightShiftBug::test_ishr_preserves_sign_bit_for_negative_one`

---

### Bug #2: MOVI Instruction Incorrectly Handles Negative Values

**Severity:** HIGH
**Location:** `src/flux_policy_tester/__init__.py:269`
**Type:** Correctness bug

#### Description

The `MOVI` instruction loads a 16-bit immediate value into a register. The assembler's `_d_D()` method correctly sign-extends the 16-bit offset to a signed 32-bit value. However, `_h_movi()` then masks this value with `0xFFFF`, which converts negative values to large positive unsigned values.

**Impact:** Any code using `MOVI` with negative immediate values will load incorrect values. For example, `MOVI R0, -1` loads `65535` instead of `-1`.

#### Vulnerable Code

```python
def _h_movi(self):
    reg, off = self._d_D()
    self.regs.set(reg, off & 0xFFFF)  # Bug: masking loses sign
```

#### Proof of Concept

```python
from flux_policy_tester import assemble, VM

code = assemble("""
    MOVI R0, -1
    HALT
""")
vm = VM()
vm.run(code)
# Before fix: R0 = 65535 (incorrect)
# After fix:  R0 = -1 as unsigned 32-bit (0xFFFFFFFF)
```

#### Fix Applied

```python
def _h_movi(self):
    reg, off = self._d_D()
    # off is already a signed 16-bit value (sign-extended by _d_D)
    # Don't mask with 0xFFFF as that would convert negative to unsigned
    self.regs.set(reg, off)
```

#### Regression Test

`tests/test_regression_audit.py::TestMOVINegativeValueBug::test_movi_negative_one`

---

### Bug #3: Memory.store_i32 Has Incorrect Sign Handling

**Severity:** HIGH
**Location:** `src/flux_policy_tester/__init__.py:85`
**Type:** Correctness bug

#### Description

The `Memory.store_i32()` method attempts to handle signed 32-bit values but has incorrect logic. The conditional expression `val & 0x7FFFFFFF if val < 0x80000000 else val` causes negative values to be masked to large positive values.

**Impact:** Storing negative values to memory results in incorrect values being stored. For example, storing `-1` results in `2147483647` being stored.

#### Vulnerable Code

```python
def store_i32(self, addr: int, val: int) -> None:
    if addr + 4 <= len(self.buf):
        struct.pack_into('<i', self.buf, addr, val & 0x7FFFFFFF if val < 0x80000000 else val)
```

#### Proof of Concept

```python
from flux_policy_tester import VM

vm = VM()
vm.memory.store_i32(0, -1)
loaded = vm.memory.load_i32(0)
# Before fix: loaded = 2147483647 (incorrect)
# After fix:  loaded = -1 (correct)
```

#### Fix Applied

```python
def store_i32(self, addr: int, val: int) -> None:
    if addr + 4 <= len(self.buf):
        # Convert unsigned 32-bit to signed 32-bit for storage
        if val >= 0x80000000:
            val = val - 0x100000000
        struct.pack_into('<i', self.buf, addr, val)
```

#### Regression Test

`tests/test_regression_audit.py::TestMemoryStoreNegativeBug::test_store_negative_one`

---

## Additional Findings (Not Bugs)

### Fuzzer Coverage Reporting

**Location:** `src/flux_policy_tester/fuzzer.py:163-170`

The `_trace_opcodes()` method scans the bytecode for unique byte values rather than actually tracing execution. This means "coverage" reports count data bytes as opcodes and doesn't reflect actual code execution paths.

**Assessment:** This is a design limitation, not a bug. The fuzzer still works correctly for its primary purpose (finding crashes). A test has been added to document the expected behavior.

### Conservation Bounds Check with Empty Suites

**Location:** `src/flux_policy_tester/runner.py:82`

The conservation bounds check is skipped if both `config.tests` and `config.adversarial` are empty.

**Assessment:** This is reasonable behavior — there are no inputs to test against conservation bounds. A test has been added to document this.

---

## Test Results

### Before Fixes
- 31 tests passing (all original tests)
- Bug tests would have failed (not yet written)

### After Fixes
- 44 tests passing (31 original + 13 regression)
- 0 failures
- 6 warnings (pre-existing deprecation warnings for `datetime.utcnow()`)

```
======================== 44 passed, 6 warnings in 0.11s =========================
```

---

## Files Modified

1. `src/flux_policy_tester/__init__.py` — Fixed 3 bugs
2. `tests/test_regression_audit.py` — Added 13 regression tests (new file)

---

## Recommendations

1. **Consider adding signed/unsigned value helpers** — The codebase mixes signed and unsigned 32-bit values frequently. Adding helper functions like `to_signed32()` and `to_unsigned32()` would make the code clearer and less error-prone.

2. **Fix datetime deprecation warnings** — Update `runner.py` to use `datetime.now(timezone.utc)` instead of the deprecated `datetime.utcnow()`.

3. **Consider improving fuzzer coverage** — The current fuzzer coverage calculation is misleading. Consider either documenting it as "static opcode presence" or implementing actual execution tracing.

---

## Conclusion

The audit identified and fixed **3 confirmed bugs** in the VM implementation. All bugs were correctness issues that could lead to incorrect program execution. The fixes have been validated with comprehensive regression tests.

**Overall Assessment:** The codebase is now in good shape for v0.1.1 release. All critical bugs have been addressed, and the test suite provides good coverage.

---

*Signed:* Claude Opus 4.8
*Date:* 2026-07-19
