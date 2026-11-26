"""Pipeline stage definitions and short-circuit policy."""

from __future__ import annotations

from dataclasses import dataclass

from promptsentinel.core.types import Verdict


@dataclass
class StagePolicy:
    """Controls whether later stages run when an earlier stage hits."""

    short_circuit_on_malicious: bool = False
    """If True, skip PIGuard when rules already flag malicious (faster CI)."""

    require_both_for_benign: bool = False
    """If True, both stages must agree on benign to pass."""


def should_skip_piguard(rule_verdict: Verdict, policy: StagePolicy) -> bool:
    return policy.short_circuit_on_malicious and rule_verdict == Verdict.MALICIOUS
