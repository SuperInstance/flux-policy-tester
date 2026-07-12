"""Test suite runner — executes suites and produces reports.

Produces two output formats:
1. JUnit-style XML (for CI integration)
2. Markdown report (for human review)

Both are written to files or returned as strings.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from typing import Optional

from . import PolicyTester, TestResult, SuiteResult
from .suite import SuiteConfig, TestCase


def run_suite(config: SuiteConfig, policy_bytecode: bytes) -> SuiteResult:
    """Execute all tests in a suite configuration.

    Args:
        config: Parsed suite configuration.
        policy_bytecode: The FLUX bytecode to test.

    Returns:
        SuiteResult with all test outcomes.
    """
    result = SuiteResult(suite_name=config.name)
    tester = PolicyTester(
        policy_bytecode,
        budget=config.conservation.max_budget,
    )

    # ── Normal tests ──
    for tc in config.tests:
        tr = tester.test_input(
            input_data=tc.input,
            expected_action=tc.expected_action if tc.expected_action is not None else 0,
            description=tc.description,
            name=tc.name,
        )
        result.results.append(tr)
        result.total += 1
        if tr.passed:
            result.passed += 1
        elif tr.error:
            result.errored += 1
        else:
            result.failed += 1

    # ── Adversarial tests ──
    for tc in config.adversarial:
        # For adversarial tests, we can either expect a specific action
        # or just check that the policy doesn't crash
        if tc.expected_action is not None:
            tr = tester.test_input(
                input_data=tc.input,
                expected_action=tc.expected_action,
                description=tc.description or f"adversarial: {tc.name}",
                name=tc.name,
            )
        else:
            tr = tester.test_adversarial(
                input_data=tc.input,
                description=tc.description or f"adversarial: {tc.name}",
            )
            tr.name = tc.name

        result.results.append(tr)
        result.total += 1
        if tr.passed:
            result.passed += 1
        elif tr.error:
            result.errored += 1
        else:
            result.failed += 1

    # ── Conservation bounds check ──
    if config.tests or config.adversarial:
        all_inputs = [tc.input for tc in config.tests + config.adversarial]
        cons_result = tester.test_conservation_bounds(
            all_inputs,
            max_budget=config.conservation.max_budget,
            max_steps=config.conservation.max_steps,
        )
        if not cons_result.passed:
            result.conservation_passed = False
            result.results.append(cons_result)
            result.total += 1
            result.failed += 1
        else:
            result.total += 1
            result.passed += 1
            result.results.append(cons_result)

    return result


def generate_junit_xml(result: SuiteResult) -> str:
    """Generate JUnit-style XML report.

    Compatible with CI systems (Jenkins, GitHub Actions, etc.).
    """
    testsuite = ET.Element("testsuite", {
        "name": result.suite_name,
        "tests": str(result.total),
        "failures": str(result.failed),
        "errors": str(result.errored),
        "time": "0",  # We don't track wall time
        "timestamp": datetime.utcnow().isoformat(),
    })

    for tr in result.results:
        testcase = ET.SubElement(testsuite, "testcase", {
            "name": tr.name,
            "classname": result.suite_name,
            "time": "0",
        })
        if not tr.passed:
            if tr.error:
                failure = ET.SubElement(testcase, "error", {
                    "message": tr.error,
                })
                failure.text = tr.error
            else:
                failure = ET.SubElement(testcase, "failure", {
                    "message": f"expected={tr.expected} actual={tr.actual}",
                })
                failure.text = (
                    f"Expected: {tr.expected}\n"
                    f"  Actual: {tr.actual}\n"
                    f"  Cycles: {tr.cycles}"
                )
                if tr.violation_reason:
                    failure.text += f"\n  Violation: {tr.violation_reason}"

        # Add system output with cycles info
        sysout = ET.SubElement(testcase, "system-out")
        sysout.text = f"cycles={tr.cycles}"

    return ET.tostring(testsuite, encoding="unicode")


def generate_markdown_report(result: SuiteResult) -> str:
    """Generate a human-readable markdown report.

    Includes summary table, individual test details, and conservation analysis.
    """
    lines = [
        f"# FLUX Policy Test Report: {result.suite_name}",
        "",
        f"**Generated:** {datetime.utcnow().isoformat()}Z",
        "",
        "## Summary",
        "",
        f"| Metric | Value |",
        f"|--------|-------|",
        f"| Total tests | {result.total} |",
        f"| Passed | {result.passed} ✅ |",
        f"| Failed | {result.failed} ❌ |",
        f"| Errored | {result.errored} |",
        f"| Success rate | {result.success_rate:.1f}% |",
        f"| Conservation | {'✅ Within bounds' if result.conservation_passed else '⚠️ VIOLATED'} |",
        "",
        "## Test Details",
        "",
    ]

    for tr in result.results:
        icon = "✅" if tr.passed else "❌"
        lines.append(f"### {icon} {tr.name}")
        lines.append("")
        if tr.description:
            lines.append(f"*{tr.description}*")
            lines.append("")

        lines.append(f"| Field | Value |")
        lines.append(f"|-------|-------|")
        lines.append(f"| Expected | `{tr.expected}` |")
        lines.append(f"| Actual | `{tr.actual}` |")
        lines.append(f"| Cycles | {tr.cycles} |")
        if tr.error:
            lines.append(f"| Error | `{tr.error}` |")
        if tr.violation_reason:
            lines.append(f"| Violation | {tr.violation_reason} |")
        lines.append("")

    # Conservation analysis section
    lines.append("## Conservation Analysis")
    lines.append("")
    if result.conservation_passed:
        lines.append("All executions stayed within declared conservation bounds. ✅")
    else:
        lines.append("⚠️ **Conservation bounds were violated!**")
        lines.append("")
        lines.append("This means the policy either:")
        lines.append("- Exceeded the cycle budget (possible infinite loop)")
        lines.append("- Exceeded the conservation budget")
        lines.append("- Failed to terminate on some inputs")
    lines.append("")

    # Cycle statistics
    all_cycles = [tr.cycles for tr in result.results if tr.cycles > 0]
    if all_cycles:
        lines.append("### Cycle Statistics")
        lines.append("")
        lines.append(f"| Stat | Value |")
        lines.append(f"|------|-------|")
        lines.append(f"| Min | {min(all_cycles)} |")
        lines.append(f"| Max | {max(all_cycles)} |")
        lines.append(f"| Mean | {sum(all_cycles) / len(all_cycles):.1f} |")
        lines.append("")

    return "\n".join(lines)


def write_reports(
    result: SuiteResult,
    output_dir: str | Path,
    suite_name: Optional[str] = None,
) -> tuple[Path, Path]:
    """Write both XML and markdown reports to files.

    Args:
        result: Suite result to report.
        output_dir: Directory for report files.
        suite_name: Override suite name for filenames.

    Returns:
        (xml_path, markdown_path)
    """
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    name = suite_name or result.suite_name
    xml_path = out / f"{name}-junit.xml"
    md_path = out / f"{name}-report.md"

    xml_path.write_text(generate_junit_xml(result))
    md_path.write_text(generate_markdown_report(result))

    return xml_path, md_path
