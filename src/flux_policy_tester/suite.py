"""YAML test suite format for FLUX policy testing.

Suite files are YAML documents that define a complete test suite for a
FLUX policy. Each suite includes:

- Normal test cases (input → expected output)
- Adversarial test cases (edge cases, extreme values)
- Conservation bounds (budget and step limits)

Example suite file:

    suite: deadband-controller
    policy: policies/deadband.bin
    tests:
      - name: "temperature in deadband"
        input: {temperature: 70}
        expected: {action: 0}
      - name: "temperature above threshold"
        input: {temperature: 80}
        expected: {action: 1}
    adversarial:
      - name: "extreme high"
        input: {temperature: 99999}
        expected: {action: 1}
    conservation:
      max_budget: 100
      max_steps: 50
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional


@dataclass
class TestCase:
    """A single test case in a suite."""
    name: str
    input: dict[str, Any] | str
    expected: Any = None
    expected_action: Optional[int] = None
    description: str = ""


@dataclass
class ConservationConfig:
    """Conservation bounds for a suite."""
    max_budget: int = 1000
    max_steps: int = 100_000


@dataclass
class SuiteConfig:
    """Parsed test suite configuration."""
    name: str
    policy_file: Optional[str] = None
    tests: list[TestCase] = field(default_factory=list)
    adversarial: list[TestCase] = field(default_factory=list)
    conservation: ConservationConfig = field(default_factory=ConservationConfig)
    fuzz: Optional[dict[str, Any]] = None

    @property
    def total_cases(self) -> int:
        return len(self.tests) + len(self.adversarial)


def parse_suite(path: str | Path) -> SuiteConfig:
    """Parse a YAML suite file into a SuiteConfig.

    Args:
        path: Path to the YAML file.

    Returns:
        SuiteConfig ready for execution.
    """
    import yaml

    p = Path(path)
    with open(p) as f:
        data = yaml.safe_load(f)

    if not data:
        raise ValueError(f"Empty suite file: {path}")

    suite_name = data.get("suite", p.stem)
    policy_file = data.get("policy")

    # Parse normal tests
    tests: list[TestCase] = []
    for t in data.get("tests", []):
        name = t.get("name", "")
        inp = t.get("input", {})
        expected = t.get("expected", {})
        expected_action = None
        if isinstance(expected, dict) and "action" in expected:
            expected_action = expected["action"]
        elif isinstance(expected, int):
            expected_action = expected
        description = t.get("description", "")
        tests.append(TestCase(
            name=name, input=inp, expected=expected,
            expected_action=expected_action, description=description,
        ))

    # Parse adversarial tests
    adversarial: list[TestCase] = []
    for t in data.get("adversarial", []):
        name = t.get("name", "")
        inp = t.get("input", {})
        expected = t.get("expected", {})
        expected_action = None
        if isinstance(expected, dict) and "action" in expected:
            expected_action = expected["action"]
        elif isinstance(expected, int):
            expected_action = expected
        description = t.get("description", "")
        adversarial.append(TestCase(
            name=name, input=inp, expected=expected,
            expected_action=expected_action, description=description,
        ))

    # Parse conservation config
    cons_data = data.get("conservation", {})
    conservation = ConservationConfig(
        max_budget=cons_data.get("max_budget", 1000),
        max_steps=cons_data.get("max_steps", 100_000),
    )

    # Parse fuzz config
    fuzz = data.get("fuzz")

    return SuiteConfig(
        name=suite_name,
        policy_file=policy_file,
        tests=tests,
        adversarial=adversarial,
        conservation=conservation,
        fuzz=fuzz,
    )


def serialize_suite(config: SuiteConfig) -> str:
    """Serialize a SuiteConfig back to YAML.

    Useful for generating suite files programmatically.
    """
    import yaml

    data: dict[str, Any] = {
        "suite": config.name,
    }

    if config.policy_file:
        data["policy"] = config.policy_file

    if config.tests:
        data["tests"] = []
        for t in config.tests:
            entry: dict[str, Any] = {"name": t.name}
            if t.input:
                entry["input"] = t.input
            if t.expected_action is not None:
                entry["expected"] = {"action": t.expected_action}
            elif t.expected:
                entry["expected"] = t.expected
            if t.description:
                entry["description"] = t.description
            data["tests"].append(entry)

    if config.adversarial:
        data["adversarial"] = []
        for t in config.adversarial:
            entry = {"name": t.name}
            if t.input:
                entry["input"] = t.input
            if t.expected_action is not None:
                entry["expected"] = {"action": t.expected_action}
            elif t.expected:
                entry["expected"] = t.expected
            if t.description:
                entry["description"] = t.description
            data["adversarial"].append(entry)

    data["conservation"] = {
        "max_budget": config.conservation.max_budget,
        "max_steps": config.conservation.max_steps,
    }

    if config.fuzz:
        data["fuzz"] = config.fuzz

    return yaml.dump(data, default_flow_style=False, sort_keys=False)
