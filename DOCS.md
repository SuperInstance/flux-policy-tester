# flux-policy-tester — Documentation

**FLUX bytecode policy testing framework: unit tests, property tests, fuzz tests, conservation bounds.**

> Companion guide to README.md. This document covers the API surface and testing methodology in depth.

---

## What this package does

`flux-policy-tester` is the testing layer for **FLUX bytecode policies** — the conservation-law programs that run inside the FLUX VM. A FLUX policy is short, deterministic bytecode (e.g. `MOVI R0, 8; SYSCALL; HALT` reads the current budget and blocks if exceeded). Policies need testing just like regular code.

Three testing modes:

1. **Unit tests** — assert that a specific policy produces a specific result given a specific input/output pair.
2. **Property tests** — assert invariants that should hold across many randomized inputs (e.g. "this length-bound policy always returns 0 when output is under budget").
3. **Fuzz tests** — feed adversarial inputs (giant strings, special characters, empty strings, unicode edge cases) and verify the policy either returns 0 (allow) or raises a deterministic error.

The goal: a FLUX policy that passes `flux-policy-tester` is reliable enough to deploy on the boat.

---

## Architecture context

This package sits at Tier 2 of the SuperInstance architecture:

| Tier | Package | Role |
|------|---------|------|
| 1 | FLUX_BYTECODE_SPEC.md | Canonical ISA specification |
| 2 | **flux-policy-tester (this)** | Verifies policies at deploy time |
| 3 | flux-vm (Python), fluxvm (Rust) | Run the policies in production |

It works against **any FLUX VM implementation** (Python, Rust, JavaScript). The tests are bytecode-level: a policy compiled to bytes runs against whichever VM is loaded.

---

## API reference

### `flux_policy_tester.suite.Suite`

A named collection of test cases for one policy.

```python
from flux_policy_tester import Suite

suite = Suite(name="length-budget", policy=length_budget_policy(max_tokens=500))
suite.case(input="hi", output="hello", expect_allowed=True)
suite.case(input="hi", output="x" * 1000, expect_allowed=False)
suite.run(vm=PythonVM())  # or any FLUX VM
suite.assert_all_passed()
```

### `flux_policy_tester.runner.run(policy, vm, cases)`

Run a list of `(input, output, expect_allowed)` tuples against one VM. Returns a `Result` object with per-case outcomes plus aggregate stats.

### `flux_policy_tester.fuzzer.fuzz(policy, vm, n_iterations=1000)`

Generate adversarial `(input, output)` pairs and run the policy. Records any non-deterministic outcomes (the same policy + same input must always return the same result) and any cycle-budget violations.

Three built-in fuzz generators:

- `fuzz.normal_text(policy, vm)` — random sentences with realistic length distributions.
- `fuzz.adversarial(policy, vm)` — empty strings, single characters, max-unicode, repeated bytes.
- `fuzz.length_extremes(policy, vm)` — outputs at 0, 1, 100, 10_000, 1_000_000 chars.

---

## Usage example

```python
from flux_policy_tester import Suite
from flux_policy_tester.fuzzer import fuzz, FuzzerConfig
from conservation_enforcer import length_budget_policy
from flux_vm import VM  # Python FLUX VM

policy = length_budget_policy(max_tokens=500)
suite = Suite(name="length-budget", policy=policy)

# Unit cases
suite.case("short prompt", "short answer", expect_allowed=True)
suite.case("short prompt", "x" * 1000, expect_allowed=False)

suite.run(vm=VM(), audit_path="policy_tests.jsonl")
suite.assert_all_passed()

# Fuzzing
config = FuzzerConfig(max_cycles=1_000_000, n_iterations=500)
result = fuzz(policy, vm=VM(), config=config)
assert result.deterministic, f"Non-deterministic outcomes: {result.divergences}"
assert result.cycle_budget_ok, f"Cycle budget violated: {result.violations}"
```

---

## Ecosystem

- **Tests:** `tests/` — `test_suite.py`, `test_runner.py`, `test_fuzzer.py`
- **Examples:** `examples/` — ready-to-run policies with full test coverage
- **Related:** `conservation-enforcer` (the policies being tested), `flux-vm` / `flux-core` / `flux-js` (the VMs being tested against)

## License

MIT — see `LICENSE`.
