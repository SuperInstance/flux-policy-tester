#!/usr/bin/env python3
"""Example: Fuzz test a conservation policy.

Demonstrates using PolicyFuzzer to find crashes and edge cases in a
FLUX bytecode policy.
"""

import sys
sys.path.insert(0, "src")

from flux_policy_tester import assemble
from flux_policy_tester.fuzzer import PolicyFuzzer, FuzzConfig


# A policy that checks output length against budget
LENGTH_POLICY = assemble("""
    MOVI R0, 5
    SYSCALL
    MOV  R2, R0
    MOVI R0, 10
    SYSCALL
    MOV  R3, R0
    CMP  R2, R3
    JGT  R2, R3, block
    MOVI R0, 0
    HALT
block:
    MOVI R1, 1
    MOVI R0, 8
    SYSCALL
    MOVI R0, 1
    HALT
""")


def main():
    config = FuzzConfig(
        seed=42,
        output_text_length=(0, 10000),
        budget_range=(10, 5000),
        max_cycles=100_000,
    )

    fuzzer = PolicyFuzzer(LENGTH_POLICY, config)
    print("Fuzzing policy with 10,000 random inputs...\n")
    summary = fuzzer.fuzz(num_iterations=10_000)
    print(summary)

    print(f"\n{'='*50}")
    print(f"Crash rate:   {summary.crash_rate:.2f}%")
    print(f"Allow rate:   {summary.allows / summary.total_runs * 100:.1f}%")
    print(f"Block rate:   {summary.blocks / summary.total_runs * 100:.1f}%")
    print(f"Coverage:     {summary.coverage:.1f}% of opcodes")

    if summary.crashes > 0:
        print(f"\n⚠️  Found {summary.crashes} crashes!")
        for ex in summary.crash_examples[:3]:
            print(f"  #{ex.iteration}: {ex.error}")
    else:
        print("\n✅ No crashes found — policy is robust under fuzzing.")


if __name__ == "__main__":
    main()
