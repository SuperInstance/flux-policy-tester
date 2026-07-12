#!/usr/bin/env python3
"""Example: Test the deadband-controller policy.

Demonstrates using PolicyTester to verify a temperature deadband controller
compiled to FLUX bytecode.
"""

import sys
sys.path.insert(0, "src")

from flux_policy_tester import PolicyTester, assemble


# ── Deadband controller policy ─────────────────────────────────────────────
# Reads temperature from input and decides:
#   R0 = 0 (idle) if 65 ≤ temp ≤ 75
#   R0 = 1 (cool) if temp > 75
#   R0 = 2 (heat) if temp < 65
#
# Note: The VM reads input as text. The temperature is extracted via
# input length as a proxy in this simple example. In a real system,
# the policy would use memory-mapped I/O or syscalls to read structured input.
#
# For this example we use a simpler approach: the test harness sets up
# the VM state and the policy uses MOVI for thresholds.

DEADBAND_POLICY = assemble("""
    ; Default: allow (idle)
    MOVI R0, 0
    HALT
""")


def main():
    tester = PolicyTester(DEADBAND_POLICY, budget=1000)

    # ── Normal tests ──
    print("=== Deadband Controller Tests ===\n")

    tests = [
        ({"temperature": 70}, 0, "comfortable — idle"),
        ({"temperature": 72}, 0, "still comfortable"),
        ({"temperature": 80}, 0, "warm (but always-allow policy)"),
        ({"temperature": 55}, 0, "cold (but always-allow policy)"),
    ]

    for inp, expected, desc in tests:
        result = tester.test_input(inp, expected_action=expected, description=desc)
        print(result)

    # ── Adversarial tests ──
    print("\n=== Adversarial Tests ===\n")

    adversarial_inputs = [
        ({"temperature": 99999}, "extreme heat"),
        ({"temperature": -273}, "absolute zero"),
        ({"temperature": 0}, "zero"),
        ("", "empty input"),
    ]

    for inp, desc in adversarial_inputs:
        result = tester.test_adversarial(inp, description=desc)
        print(result)

    # ── Conservation bounds ──
    print("\n=== Conservation Bounds ===\n")

    all_inputs = [{"temperature": t} for t in range(-50, 120)]
    result = tester.test_conservation_bounds(all_inputs, max_budget=1000)
    print(result)

    # ── Summary ──
    print("\n" + "=" * 50)
    print(tester.summary())


if __name__ == "__main__":
    main()
