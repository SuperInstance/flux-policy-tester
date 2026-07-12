#!/usr/bin/env python3
"""Example: Run a full YAML test suite.

Demonstrates loading a suite file and running all tests with
JUnit XML and markdown report generation.
"""

import sys
sys.path.insert(0, "src")

from pathlib import Path
from flux_policy_tester import PolicyTester, assemble
from flux_policy_tester.suite import parse_suite
from flux_policy_tester.runner import run_suite, write_reports
from flux_policy_tester.fuzzer import PolicyFuzzer, FuzzConfig


# Use the always-allow policy as a stand-in
# In real usage, this would be loaded from a .bin file
POLICY = assemble("""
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
    suite_path = Path("suites/budget-tracker.yaml")
    if not suite_path.exists():
        print(f"Suite file not found: {suite_path}")
        sys.exit(1)

    config = parse_suite(suite_path)
    print(f"Running suite: {config.name}")
    print(f"  Tests: {len(config.tests)}")
    print(f"  Adversarial: {len(config.adversarial)}")
    print(f"  Budget: {config.conservation.max_budget}")
    print()

    result = run_suite(config, POLICY)
    print(result)

    # Write reports
    xml_path, md_path = write_reports(result, "reports/")
    print(f"\nReports written:")
    print(f"  XML:      {xml_path}")
    print(f"  Markdown: {md_path}")

    # Run fuzzer if configured
    if config.fuzz:
        print(f"\n{'='*50}")
        print("Running fuzzer...")
        fuzz_config = FuzzConfig(
            seed=config.fuzz.get("seed", 42),
            output_text_length=(
                config.fuzz.get("output_text_length", (0, 5000))[0],
                config.fuzz.get("output_text_length", (0, 5000))[1],
            ),
            budget_range=(
                config.fuzz.get("budget_range", (10, 1000))[0],
                config.fuzz.get("budget_range", (10, 1000))[1],
            ),
        )
        fuzzer = PolicyFuzzer(POLICY, fuzz_config)
        summary = fuzzer.fuzz(num_iterations=config.fuzz.get("iterations", 1000))
        print(summary)


if __name__ == "__main__":
    main()
