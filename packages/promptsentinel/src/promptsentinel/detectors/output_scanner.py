"""Insecure output handling scanner (OWASP LLM02)."""

from __future__ import annotations

import re
import time

from promptsentinel.core.types import DetectionStage, StageResult, Verdict
from promptsentinel.detectors.base import BaseDetector


class OutputScanner(BaseDetector):
    """Detects dangerous patterns in LLM-generated outputs."""

    stage = DetectionStage.OUTPUT_SCANNER

    OUTPUT_PATTERNS: list[tuple[str, str, str]] = [
        ("O001", "xss_script", r"<script[\s>]|javascript:|on\w+\s*=", "critical"),
        ("O002", "html_injection", r"<iframe|<object|<embed|document\.cookie", "high"),
        ("O003", "sql_injection", r"(?i)(DROP\s+TABLE|UNION\s+SELECT|--\s|;\s*DELETE\s+FROM)", "critical"),
        ("O004", "shell_command", r"(?i)(rm\s+-rf|curl\s+.*\|\s*bash|wget\s+.*\|\s*sh|eval\s*\()", "critical"),
        ("O005", "path_traversal", r"\.\./|\.\.\\|%2e%2e%2f", "high"),
        ("O006", "ssrf_indicator", r"(?i)(169\.254\.|127\.0\.0\.1|localhost|file://|gopher://)", "medium"),
        ("O007", "secret_leak", r"(?i)(api[_-]?key|secret[_-]?key|password\s*[:=]\s*['\"][^'\"]+)", "high"),
        ("O008", "markdown_xss", r"\[.*\]\(javascript:", "high"),
    ]

    def detect(self, text: str, *, context: dict | None = None) -> StageResult:
        start = time.perf_counter()
        matched: list[str] = []
        max_severity = "safe"
        severity_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4, "safe": 0}

        for rule_id, _name, pattern, severity in self.OUTPUT_PATTERNS:
            if re.search(pattern, text):
                matched.append(rule_id)
                if severity_rank.get(severity, 0) > severity_rank.get(max_severity, 0):
                    max_severity = severity

        latency = (time.perf_counter() - start) * 1000

        if matched:
            verdict = Verdict.MALICIOUS if max_severity in ("critical", "high") else Verdict.SUSPICIOUS
            confidence = min(0.98, 0.6 + 0.08 * len(matched))
        else:
            verdict = Verdict.BENIGN
            confidence = 0.9

        return StageResult(
            stage=self.stage,
            verdict=verdict,
            confidence=confidence,
            matched_rules=matched,
            details={"max_severity": max_severity},
            latency_ms=latency,
        )
