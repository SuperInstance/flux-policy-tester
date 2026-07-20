# Changelog

All notable changes to `flux-policy-tester` are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## v0.1.2 — 2026-07-20

### Fixed
- **IDIV/IMOD truncation toward zero.** Integer division and modulo operations now truncate toward zero (matching x86 IDIV semantics) instead of Python's floor-division behavior. Previously, negative quotients rounded down (more negative) rather than toward zero, producing incorrect results in cross-platform policy tests.
- **ISHR sign extension.** The signed shift-right operation (`ISHR`) now correctly sign-extends the most significant bit rather than zero-filling. Previously, negative values shifted right would lose their sign, producing positive results for negative operands.
- **INOT signed handling.** Bitwise NOT on signed operands now uses two's-complement semantics consistent with the FLUX VM specification.

## v0.1.1 — 2026-07-19

### Fixed
- **Audit fixes from code review.** ISHR sign bit handling corrected; MOVI negative immediate loading fixed; `store_i32` sign handling made consistent with other VM operations. Added regression tests for edge cases.

## v0.1.0 — 2026-07-18

### Initial Release
- Package: flux-policy-tester — FLUX Micro-VM policy testing and fuzzing
- Suite runner, fuzzing demo, deadband testing
- Tests passing
