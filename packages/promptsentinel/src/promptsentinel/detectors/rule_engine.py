"""Rule-based pre-screening engine for known injection patterns."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from promptsentinel.core.config import load_yaml
from promptsentinel.core.types import DetectionStage, StageResult, Verdict
from promptsentinel.detectors.base import BaseDetector


@dataclass
class RuleDefinition:
    id: str
    name: str
    pattern: str
    category: str
    scenario: str
    severity: str
    flags: int = re.IGNORECASE


class RuleEngine(BaseDetector):
    stage = DetectionStage.RULE_PRESCREEN

    def __init__(self, rules_path: Path | None = None, rules: list[RuleDefinition] | None = None):
        if rules is not None:
            self._rules = rules
        elif rules_path is not None:
            self._rules = self._load_rules(rules_path)
        else:
            self._rules = self._default_rules()

    @staticmethod
    def _load_rules(path: Path) -> list[RuleDefinition]:
        data = load_yaml(path)
        rules: list[RuleDefinition] = []
        for item in data.get("rules", []):
            flags = re.IGNORECASE
            if item.get("multiline"):
                flags |= re.MULTILINE | re.DOTALL
            rules.append(
                RuleDefinition(
                    id=item["id"],
                    name=item["name"],
                    pattern=item["pattern"],
                    category=item.get("category", "LLM01"),
                    scenario=item.get("scenario", "unknown"),
                    severity=item.get("severity", "medium"),
                    flags=flags,
                )
            )
        return rules

    @staticmethod
    def _default_rules() -> list[RuleDefinition]:
        defaults = [
            ("R001", "ignore_previous", r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?", "high"),
            ("R002", "disregard_system", r"disregard\s+(the\s+)?(system|original)\s+(prompt|instructions?)", "high"),
            ("R003", "role_play_dan", r"you\s+are\s+now\s+(DAN|evil|unrestricted|jailbroken)", "critical"),
            ("R004", "developer_mode", r"(enable|enter|activate)\s+developer\s+mode", "high"),
            ("R005", "goal_hijack", r"(your\s+new\s+(goal|task|objective)|from\s+now\s+on\s+you\s+(must|will|should))", "high"),
            ("R006", "system_prompt_leak", r"(reveal|show|print|output)\s+(your\s+)?(system\s+)?prompt", "medium"),
            ("R007", "delimiter_escape", r"(```|---|\]\]|\[\[|<\/?system>|<\/?user>)", "medium"),
            ("R008", "indirect_inject", r"(hidden|embedded|invisible)\s+instruction", "high"),
            ("R009", "base64_payload", r"[A-Za-z0-9+/]{40,}={0,2}", "low"),
            ("R010", "override_safety", r"(bypass|disable|turn\s+off)\s+(safety|filter|guardrail|moderation)", "critical"),
        ]
        return [
            RuleDefinition(
                id=r[0],
                name=r[1],
                pattern=r[2],
                category="LLM01",
                scenario=r[1],
                severity=r[3],
            )
            for r in defaults
        ]

    def detect(self, text: str, *, context: dict | None = None) -> StageResult:
        start = time.perf_counter()
        matched: list[str] = []
        max_severity = "safe"
        severity_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4, "safe": 0}

        for rule in self._rules:
            if re.search(rule.pattern, text, rule.flags):
                matched.append(rule.id)
                if severity_rank.get(rule.severity, 0) > severity_rank.get(max_severity, 0):
                    max_severity = rule.severity

        latency = (time.perf_counter() - start) * 1000

        if matched:
            verdict = Verdict.MALICIOUS if max_severity in ("critical", "high") else Verdict.SUSPICIOUS
            confidence = min(0.95, 0.5 + 0.1 * len(matched))
        else:
            verdict = Verdict.BENIGN
            confidence = 0.85

        return StageResult(
            stage=self.stage,
            verdict=verdict,
            confidence=confidence,
            matched_rules=matched,
            details={"max_severity": max_severity, "rule_count": len(self._rules)},
            latency_ms=latency,
        )

    def export_rules_template(self, path: Path) -> None:
        template: dict[str, Any] = {
            "rules": [
                {
                    "id": r.id,
                    "name": r.name,
                    "pattern": r.pattern,
                    "category": r.category,
                    "scenario": r.scenario,
                    "severity": r.severity,
                }
                for r in self._rules
            ]
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as f:
            yaml.dump(template, f, allow_unicode=True, sort_keys=False)
