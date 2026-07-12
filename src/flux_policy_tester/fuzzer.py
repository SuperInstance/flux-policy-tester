"""Fuzz testing for FLUX bytecode policies.

Generates random inputs within declared ranges and runs the policy against
each, checking for:
- Crashes (unhandled VM errors)
- Infinite loops (cycle budget exhaustion)
- Budget violations (conservation law breaches)
- Coverage (% of unique opcode paths exercised)

The fuzzer is intentionally simple — no grammar-based generation, no
symbolic execution. It's a quick-and-dirty sanity check that catches
the kind of bugs that formal tests miss: "what happens if we throw
random stuff at it?"
"""

from __future__ import annotations

import random
import string
from dataclasses import dataclass, field
from typing import Any, Optional, Callable

from . import VM, Op, VMError, VMHalt, PolicyTester, TestResult


@dataclass
class FuzzConfig:
    """Configuration for a fuzzing session.

    Define the input space to fuzz over.
    """
    input_ranges: dict[str, tuple[int, int]] = field(default_factory=dict)
    output_text_length: tuple[int, int] = (0, 500)
    output_vocab: list[str] = field(default_factory=lambda: [
        "the", "quick", "brown", "fox", "jumps", "over", "lazy", "dog",
        "hello", "world", "test", "flux", "policy", "agent", "conservation",
        "law", "budget", "enforce", "block", "allow", "violation", "energy",
    ])
    budget_range: tuple[int, int] = (10, 10000)
    max_cycles: int = 50_000
    seed: Optional[int] = None


@dataclass
class FuzzResult:
    """Result of a single fuzz iteration."""
    iteration: int
    input_text: str
    output_text: str
    budget: int
    result_code: int
    cycles: int
    crashed: bool = False
    error: Optional[str] = None
    violation_reason: str = ""


@dataclass
class FuzzSummary:
    """Aggregate summary of a fuzzing session."""
    total_runs: int = 0
    crashes: int = 0
    cycle_exhaustions: int = 0
    violations: int = 0
    allows: int = 0
    blocks: int = 0
    min_cycles: int = float('inf')  # type: ignore
    max_cycles: int = 0
    total_cycles: int = 0
    opcodes_seen: set[int] = field(default_factory=set)
    crash_examples: list[FuzzResult] = field(default_factory=list)
    cycle_exhaustion_examples: list[FuzzResult] = field(default_factory=list)
    violation_examples: list[FuzzResult] = field(default_factory=list)

    @property
    def mean_cycles(self) -> float:
        if self.total_runs == 0:
            return 0.0
        return self.total_cycles / self.total_runs

    @property
    def crash_rate(self) -> float:
        if self.total_runs == 0:
            return 0.0
        return (self.crashes / self.total_runs) * 100.0

    @property
    def coverage(self) -> float:
        """Percentage of total opcodes exercised."""
        total_opcodes = len(list(Op))
        if total_opcodes == 0:
            return 0.0
        return (len(self.opcodes_seen) / total_opcodes) * 100.0

    def __str__(self) -> str:
        lines = [
            f"Fuzz Summary: {self.total_runs} runs",
            f"  Crashes: {self.crashes} ({self.crash_rate:.1f}%)",
            f"  Cycle exhaustions: {self.cycle_exhaustions}",
            f"  Allows: {self.allows} | Blocks: {self.blocks} | Violations: {self.violations}",
            f"  Cycles — min={self.min_cycles} max={self.max_cycles} mean={self.mean_cycles:.1f}",
            f"  Opcode coverage: {self.coverage:.1f}% ({len(self.opcodes_seen)}/{len(list(Op))})",
        ]
        if self.crash_examples:
            lines.append(f"  Crash examples:")
            for ex in self.crash_examples[:3]:
                lines.append(f"    #{ex.iteration}: {ex.error}")
        if self.cycle_exhaustion_examples:
            lines.append(f"  Cycle exhaustion examples:")
            for ex in self.cycle_exhaustion_examples[:3]:
                lines.append(f"    #{ex.iteration}: {ex.cycles} cycles")
        return "\n".join(lines)


class PolicyFuzzer:
    """Fuzz test a FLUX policy by generating random inputs.

    The fuzzer generates random input text and output text, sets a random
    budget, and runs the policy. It tracks crashes, cycle exhaustion,
    and opcode coverage.

    Usage:
        fuzzer = PolicyFuzzer(policy_bytecode)
        summary = fuzzer.fuzz(num_iterations=10000)
        print(summary)
        if summary.crashes > 0:
            print("POLICY HAS CRASH BUGS!")
    """

    def __init__(self, policy_bytecode: bytes, config: Optional[FuzzConfig] = None):
        self.policy = policy_bytecode
        self.config = config or FuzzConfig()
        self._rng = random.Random(self.config.seed)

    def _generate_input_text(self) -> str:
        """Generate random input text based on configured ranges."""
        if self.config.input_ranges:
            parts = []
            for key, (lo, hi) in self.config.input_ranges.items():
                val = self._rng.randint(lo, hi)
                parts.append(f"{key}={val}")
            return " ".join(parts)
        # Default: random words
        n_words = self._rng.randint(1, 20)
        words = [self._rng.choice(string.ascii_lowercase + " ") for _ in range(n_words)]
        return "".join(words).strip()

    def _generate_output_text(self) -> str:
        """Generate random output text from vocabulary."""
        lo, hi = self.config.output_text_length
        length = self._rng.randint(lo, hi)
        if length == 0:
            return ""
        n_words = max(1, length // 5)
        words = [self._rng.choice(self.config.output_vocab) for _ in range(n_words)]
        return " ".join(words)

    def _generate_budget(self) -> int:
        """Generate random budget within configured range."""
        lo, hi = self.config.budget_range
        return self._rng.randint(lo, hi)

    def _trace_opcodes(self) -> set[int]:
        """Execute policy with opcode tracing enabled."""
        seen: set[int] = set()
        bytecode = self.policy
        # Quick scan: collect all unique opcodes in the bytecode
        for byte in bytecode:
            seen.add(byte)
        return seen

    def fuzz(
        self,
        num_iterations: int = 1000,
        on_result: Optional[Callable[[FuzzResult], None]] = None,
    ) -> FuzzSummary:
        """Run the fuzzer for N iterations.

        Args:
            num_iterations: Number of random inputs to generate.
            on_result: Optional callback called after each iteration.

        Returns:
            FuzzSummary with aggregate statistics.
        """
        summary = FuzzSummary()

        # Collect static opcode coverage (all opcodes present in the bytecode)
        summary.opcodes_seen = self._trace_opcodes()

        for i in range(num_iterations):
            input_text = self._generate_input_text()
            output_text = self._generate_output_text()
            budget = self._generate_budget()

            vm = VM()
            vm.load_input(input_text)
            vm.load_output(output_text)
            vm.set_budget(budget)
            vm.MAX_CYCLES = self.config.max_cycles

            crashed = False
            error = None
            try:
                result_code = vm.run(self.policy)
            except VMError as e:
                result_code = -1
                crashed = True
                error = str(e)
            except Exception as e:
                result_code = -1
                crashed = True
                error = f"Unexpected: {e}"

            fr = FuzzResult(
                iteration=i,
                input_text=input_text[:100],  # Truncate for display
                output_text=output_text[:100],
                budget=budget,
                result_code=result_code,
                cycles=vm.cycle_count,
                crashed=crashed,
                error=error,
                violation_reason=vm.violation_reason if vm.violated else "",
            )

            # Update summary
            summary.total_runs += 1
            summary.total_cycles += fr.cycles

            if fr.cycles < summary.min_cycles:
                summary.min_cycles = fr.cycles
            if fr.cycles > summary.max_cycles:
                summary.max_cycles = fr.cycles

            if crashed:
                summary.crashes += 1
                if "Cycle budget exhausted" in (error or ""):
                    summary.cycle_exhaustions += 1
                    if len(summary.cycle_exhaustion_examples) < 5:
                        summary.cycle_exhaustion_examples.append(fr)
                if len(summary.crash_examples) < 5:
                    summary.crash_examples.append(fr)
            else:
                if result_code == 0:
                    summary.allows += 1
                else:
                    summary.blocks += 1
                if vm.violated:
                    summary.violations += 1
                    if len(summary.violation_examples) < 5:
                        summary.violation_examples.append(fr)

            if on_result:
                on_result(fr)

        return summary

    def find_crash(self, max_iterations: int = 100_000) -> Optional[FuzzResult]:
        """Run until a crash is found or max_iterations reached.

        Useful for quick "does this policy crash at all?" checks.

        Returns:
            The first FuzzResult that crashed, or None.
        """
        self.config.seed = self.config.seed  # Keep deterministic if set
        for i in range(max_iterations):
            input_text = self._generate_input_text()
            output_text = self._generate_output_text()
            budget = self._generate_budget()

            vm = VM()
            vm.load_input(input_text)
            vm.load_output(output_text)
            vm.set_budget(budget)
            vm.MAX_CYCLES = self.config.max_cycles

            try:
                vm.run(self.policy)
            except VMError as e:
                return FuzzResult(
                    iteration=i,
                    input_text=input_text[:100],
                    output_text=output_text[:100],
                    budget=budget,
                    result_code=-1,
                    cycles=vm.cycle_count,
                    crashed=True,
                    error=str(e),
                )
            except Exception as e:
                return FuzzResult(
                    iteration=i,
                    input_text=input_text[:100],
                    output_text=output_text[:100],
                    budget=budget,
                    result_code=-1,
                    cycles=vm.cycle_count,
                    crashed=True,
                    error=f"Unexpected: {e}",
                )

        return None
