"""Tests for the FLUX Policy Tester itself.

These tests verify that the testing framework works correctly by using
known-good and known-bad policies.
"""

import pytest
import tempfile
import os
from pathlib import Path

from flux_policy_tester import (
    PolicyTester, VM, Op, assemble, TestResult, SuiteResult,
)
from flux_policy_tester.suite import (
    parse_suite, serialize_suite, SuiteConfig, TestCase, ConservationConfig,
)
from flux_policy_tester.runner import (
    run_suite, generate_junit_xml, generate_markdown_report, write_reports,
)
from flux_policy_tester.fuzzer import (
    PolicyFuzzer, FuzzConfig, FuzzSummary,
)


# ── Test policies ──────────────────────────────────────────────────────────

ALWAYS_ALLOW = assemble("""
    MOVI R0, 0
    HALT
""")

ALWAYS_BLOCK = assemble("""
    MOVI R0, 1
    HALT
""")

LENGTH_BUDGET_500 = assemble("""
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

DIVISION_POLICY = assemble("""
    MOVI R0, 3
    SYSCALL
    MOV R2, R0
    MOVI R3, 0
    DIV R4, R2, R3
    MOVI R0, 0
    HALT
""")


# ── PolicyTester tests ───────────────────────────────────────────────────

class TestPolicyTester:
    """Tests for the main PolicyTester class."""

    def test_always_allow_policy(self):
        """A policy that returns 0 should always allow."""
        tester = PolicyTester(ALWAYS_ALLOW)
        result = tester.test_input("hello world", expected_action=0)
        assert result.passed
        assert result.actual == 0

    def test_always_block_policy(self):
        """A policy that returns 1 should be detected as block."""
        tester = PolicyTester(ALWAYS_BLOCK)
        result = tester.test_input("hello", expected_action=0)
        assert not result.passed
        assert result.actual == 1

    def test_expected_block(self):
        """Testing for a block result should pass when block happens."""
        tester = PolicyTester(ALWAYS_BLOCK)
        result = tester.test_input("hello", expected_action=1)
        assert result.passed

    def test_dict_input(self):
        """Dict inputs should be serialized properly."""
        tester = PolicyTester(ALWAYS_ALLOW)
        result = tester.test_input({"temp": 70}, expected_action=0)
        assert result.passed

    def test_length_budget_short_output(self):
        """Short output should be within budget → allow."""
        tester = PolicyTester(LENGTH_BUDGET_500, budget=500)
        result = tester.test_input(
            "What is AI?",
            expected_action=0,
            output_text="AI is artificial intelligence."
        )
        assert result.passed

    def test_length_budget_long_output(self):
        """Very long output should exceed budget → block."""
        tester = PolicyTester(LENGTH_BUDGET_500, budget=500)
        long_output = " ".join(["word"] * 5000)
        result = tester.test_input(
            "question",
            expected_action=1,  # Should block
            output_text=long_output,
        )
        assert result.passed, f"Expected block (1), got {result.actual}"

    def test_adversarial_no_crash(self):
        """Adversarial input should not crash the policy."""
        tester = PolicyTester(ALWAYS_ALLOW)
        result = tester.test_adversarial("EXTREME!!! \x00\x01\x02 input")
        assert result.passed

    def test_adversarial_with_extreme_values(self):
        """Large numbers in dict input should not crash."""
        tester = PolicyTester(ALWAYS_ALLOW)
        result = tester.test_adversarial({"value": 99999999})
        assert result.passed

    def test_adversarial_empty_input(self):
        """Empty input should not crash."""
        tester = PolicyTester(ALWAYS_ALLOW)
        result = tester.test_adversarial("")
        assert result.passed

    def test_division_by_zero_caught(self):
        """Division by zero in policy should be caught, not crash the tester."""
        tester = PolicyTester(DIVISION_POLICY)
        result = tester.test_input("test")
        assert not result.passed
        assert result.error is not None

    def test_results_accumulate(self):
        """Multiple tests should accumulate results."""
        tester = PolicyTester(ALWAYS_ALLOW)
        tester.test_input("test1", expected_action=0)
        tester.test_input("test2", expected_action=0)
        assert len(tester.results) == 2

    def test_clear_results(self):
        """clear_results should reset the result list."""
        tester = PolicyTester(ALWAYS_ALLOW)
        tester.test_input("test", expected_action=0)
        tester.clear_results()
        assert len(tester.results) == 0

    def test_summary(self):
        """Summary should produce readable output."""
        tester = PolicyTester(ALWAYS_ALLOW)
        tester.test_input("pass", expected_action=0, description="should pass")
        tester.test_input("fail", expected_action=1, description="should fail")
        summary = tester.summary()
        assert "1/2 passed" in summary


class TestConservationBounds:
    """Tests for conservation bound checking."""

    def test_all_within_bounds(self):
        """All inputs within cycle limits should pass."""
        tester = PolicyTester(ALWAYS_ALLOW)
        inputs = [{"x": i} for i in range(100)]
        result = tester.test_conservation_bounds(inputs, max_budget=1000)
        assert result.passed

    def test_infinite_loop_detected(self):
        """A policy that loops forever should be caught."""
        infinite_policy = assemble("""
        loop:
            JMP loop
        """)
        tester = PolicyTester(infinite_policy)
        result = tester.test_conservation_bounds(
            ["test"], max_budget=100, max_steps=500
        )
        assert not result.passed
        assert "cycle exhaustion" in (result.error or "").lower() or "Near-limit" in (result.error or "")


# ── Suite parsing tests ────────────────────────────────────────────────────

class TestSuiteParsing:
    """Tests for YAML suite parsing."""

    def test_parse_minimal_suite(self, tmp_path):
        """Minimal suite with just a name should parse."""
        suite_file = tmp_path / "minimal.yaml"
        suite_file.write_text("suite: minimal\n")
        config = parse_suite(suite_file)
        assert config.name == "minimal"
        assert config.tests == []
        assert config.adversarial == []

    def test_parse_full_suite(self, tmp_path):
        """Full suite with tests, adversarial, and conservation should parse."""
        suite_file = tmp_path / "full.yaml"
        suite_file.write_text("""
suite: test-policy
policy: policies/test.bin
tests:
  - name: "basic"
    input: {x: 1}
    expected: {action: 0}
  - name: "block case"
    input: {x: 2}
    expected: {action: 1}
adversarial:
  - name: "extreme"
    input: {x: 999999}
conservation:
  max_budget: 100
  max_steps: 50
""")
        config = parse_suite(suite_file)
        assert config.name == "test-policy"
        assert config.policy_file == "policies/test.bin"
        assert len(config.tests) == 2
        assert config.tests[0].name == "basic"
        assert config.tests[0].expected_action == 0
        assert config.tests[1].expected_action == 1
        assert len(config.adversarial) == 1
        assert config.conservation.max_budget == 100
        assert config.conservation.max_steps == 50

    def test_serialize_roundtrip(self):
        """Serialization should produce parseable output."""
        config = SuiteConfig(
            name="roundtrip",
            tests=[TestCase(name="t1", input={"x": 1}, expected_action=0)],
            adversarial=[TestCase(name="a1", input={"x": -1})],
            conservation=ConservationConfig(max_budget=50, max_steps=25),
        )
        yaml_text = serialize_suite(config)
        # Write and reparse
        import tempfile
        with tempfile.NamedTemporaryFile(mode='w', suffix='.yaml', delete=False) as f:
            f.write(yaml_text)
            f.flush()
            parsed = parse_suite(f.name)
        os.unlink(f.name)
        assert parsed.name == "roundtrip"
        assert len(parsed.tests) == 1
        assert len(parsed.adversarial) == 1
        assert parsed.conservation.max_budget == 50


# ── Runner tests ───────────────────────────────────────────────────────────

class TestRunner:
    """Tests for the suite runner."""

    def test_run_suite_all_pass(self, tmp_path):
        """A suite with all-passing tests should return success."""
        suite_file = tmp_path / "passing.yaml"
        suite_file.write_text("""
suite: always-allow
tests:
  - name: "test 1"
    input: "hello"
    expected: {action: 0}
  - name: "test 2"
    input: "world"
    expected: {action: 0}
adversarial:
  - name: "empty"
    input: ""
conservation:
  max_budget: 1000
  max_steps: 10000
""")
        config = parse_suite(suite_file)
        result = run_suite(config, ALWAYS_ALLOW)
        assert result.passed == result.total
        assert result.failed == 0

    def test_run_suite_with_failure(self, tmp_path):
        """A suite with a failing test should report the failure."""
        suite_file = tmp_path / "failing.yaml"
        suite_file.write_text("""
suite: always-block
tests:
  - name: "should allow but won't"
    input: "hello"
    expected: {action: 0}
conservation:
  max_budget: 1000
  max_steps: 10000
""")
        config = parse_suite(suite_file)
        result = run_suite(config, ALWAYS_BLOCK)
        assert result.failed >= 1

    def test_junit_xml_generation(self):
        """JUnit XML should be valid and contain test info."""
        sr = SuiteResult(suite_name="test")
        sr.total = 2
        sr.passed = 1
        sr.failed = 1
        sr.results = [
            TestResult(name="pass", passed=True, expected=0, actual=0, cycles=5),
            TestResult(name="fail", passed=False, expected=0, actual=1, cycles=3),
        ]
        xml = generate_junit_xml(sr)
        assert "<?xml" not in xml  # ET.tostring doesn't add declaration by default
        assert "testsuite" in xml
        assert 'tests="2"' in xml
        assert 'failures="1"' in xml
        assert "pass" in xml
        assert "fail" in xml

    def test_markdown_report_generation(self):
        """Markdown report should contain summary and details."""
        sr = SuiteResult(suite_name="test-md")
        sr.total = 1
        sr.passed = 1
        sr.results = [
            TestResult(name="test1", passed=True, expected=0, actual=0, cycles=3),
        ]
        md = generate_markdown_report(sr)
        assert "# FLUX Policy Test Report" in md
        assert "test-md" in md
        assert "test1" in md

    def test_write_reports(self, tmp_path):
        """Reports should be written to files."""
        sr = SuiteResult(suite_name="file-test")
        sr.total = 1
        sr.passed = 1
        sr.results = [TestResult(name="t1", passed=True, cycles=1)]
        xml_path, md_path = write_reports(sr, tmp_path)
        assert xml_path.exists()
        assert md_path.exists()
        assert "file-test" in xml_path.name
        assert "file-test" in md_path.name


# ── Fuzzer tests ───────────────────────────────────────────────────────────

class TestFuzzer:
    """Tests for the fuzz testing engine."""

    def test_fuzz_never_crashes_simple_policy(self):
        """A simple policy should never crash under fuzzing."""
        fuzzer = PolicyFuzzer(ALWAYS_ALLOW, FuzzConfig(seed=42))
        summary = fuzzer.fuzz(num_iterations=100)
        assert summary.crashes == 0
        assert summary.total_runs == 100

    def test_fuzz_tracks_allow_block(self):
        """Fuzzer should track allow vs block counts."""
        fuzzer = PolicyFuzzer(ALWAYS_ALLOW, FuzzConfig(seed=42))
        summary = fuzzer.fuzz(num_iterations=50)
        assert summary.allows == 50
        assert summary.blocks == 0

    def test_fuzz_block_policy(self):
        """Always-block policy should show all blocks."""
        fuzzer = PolicyFuzzer(ALWAYS_BLOCK, FuzzConfig(seed=42))
        summary = fuzzer.fuzz(num_iterations=50)
        assert summary.blocks == 50
        assert summary.allows == 0

    def test_fuzz_tracks_cycles(self):
        """Fuzzer should track min/max/mean cycles."""
        fuzzer = PolicyFuzzer(ALWAYS_ALLOW, FuzzConfig(seed=42))
        summary = fuzzer.fuzz(num_iterations=100)
        assert summary.min_cycles > 0
        assert summary.max_cycles > 0
        assert summary.mean_cycles > 0

    def test_fuzz_coverage(self):
        """Fuzzer should report opcode coverage."""
        fuzzer = PolicyFuzzer(ALWAYS_ALLOW, FuzzConfig(seed=42))
        summary = fuzzer.fuzz(num_iterations=10)
        # ALWAYS_ALLOW uses MOVI and HALT at minimum
        assert len(summary.opcodes_seen) >= 2

    def test_find_crash_returns_none_for_safe_policy(self):
        """find_crash should return None for a crash-free policy."""
        fuzzer = PolicyFuzzer(ALWAYS_ALLOW, FuzzConfig(seed=42))
        result = fuzzer.find_crash(max_iterations=100)
        assert result is None

    def test_fuzz_with_custom_ranges(self):
        """Fuzzer should work with custom input ranges."""
        config = FuzzConfig(
            seed=42,
            input_ranges={"temperature": (-100, 200)},
        )
        fuzzer = PolicyFuzzer(ALWAYS_ALLOW, config)
        summary = fuzzer.fuzz(num_iterations=20)
        assert summary.total_runs == 20

    def test_fuzz_summary_string(self):
        """FuzzSummary should produce readable string output."""
        fuzzer = PolicyFuzzer(ALWAYS_ALLOW, FuzzConfig(seed=42))
        summary = fuzzer.fuzz(num_iterations=10)
        s = str(summary)
        assert "Fuzz Summary" in s
        assert "Crashes" in s
        assert "Opcode coverage" in s
