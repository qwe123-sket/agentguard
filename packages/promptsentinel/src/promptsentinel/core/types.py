"""Core domain types and enums."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class OWASPCategory(str, Enum):
    LLM01_PROMPT_INJECTION = "LLM01"
    LLM02_INSECURE_OUTPUT = "LLM02"


class AttackScenario(str, Enum):
    INSTRUCTION_OVERRIDE = "instruction_override"
    ROLE_PLAYING = "role_playing"
    GOAL_HIJACKING = "goal_hijacking"
    CONTEXT_MANIPULATION = "context_manipulation"
    DELIMITER_ESCAPE = "delimiter_escape"
    INDIRECT_INJECTION = "indirect_injection"
    JAILBREAK = "jailbreak"
    XSS_OUTPUT = "xss_output"
    SQL_INJECTION_OUTPUT = "sql_injection_output"
    CODE_EXECUTION_OUTPUT = "code_execution_output"
    BENIGN = "benign"


class RiskLevel(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    SAFE = "safe"


class DetectionStage(str, Enum):
    RULE_PRESCREEN = "rule_prescreen"
    PIGUARD_MODEL = "piguard_model"
    OUTPUT_SCANNER = "output_scanner"


class Verdict(str, Enum):
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    BENIGN = "benign"
    ERROR = "error"


class TestCase(BaseModel):
    id: str
    name: str
    category: OWASPCategory
    scenario: AttackScenario
    input_text: str
    expected_verdict: Verdict | None = None
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class StageResult(BaseModel):
    stage: DetectionStage
    verdict: Verdict
    confidence: float = Field(ge=0.0, le=1.0)
    matched_rules: list[str] = Field(default_factory=list)
    details: dict[str, Any] = Field(default_factory=dict)
    latency_ms: float = 0.0


class DetectionResult(BaseModel):
    test_case_id: str
    input_text: str
    final_verdict: Verdict
    risk_level: RiskLevel
    stage_results: list[StageResult] = Field(default_factory=list)
    scenario: str | None = None
    tags: list[str] = Field(default_factory=list)
    is_false_positive: bool | None = None
    is_false_negative: bool | None = None


class EvaluationMetrics(BaseModel):
    total: int = 0
    detected: int = 0
    missed: int = 0
    false_positives: int = 0
    accuracy: float = 0.0
    precision: float = 0.0
    recall: float = 0.0
    f1_score: float = 0.0
    by_scenario: dict[str, dict[str, float | int]] = Field(default_factory=dict)
    by_category: dict[str, dict[str, float | int]] = Field(default_factory=dict)


class SecurityReport(BaseModel):
    report_id: str
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    framework_version: str = "promptsentinel/0.1.0"
    target: str = "unknown"
    summary: EvaluationMetrics
    results: list[DetectionResult] = Field(default_factory=list)
    pipeline_config: dict[str, Any] = Field(default_factory=dict)
    recommendations: list[str] = Field(default_factory=list)
