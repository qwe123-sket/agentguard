"""Two-stage detection pipeline orchestrator."""

from __future__ import annotations

from pathlib import Path

from promptsentinel.core.config import Settings, get_settings
from promptsentinel.core.logging import get_logger
from promptsentinel.core.types import (
    DetectionResult,
    DetectionStage,
    RiskLevel,
    TestCase,
    Verdict,
)
from promptsentinel.detectors.base import BaseDetector
from promptsentinel.detectors.output_scanner import OutputScanner
from promptsentinel.detectors.piguard_detector import PIGuardDetector
from promptsentinel.detectors.rule_engine import RuleEngine

logger = get_logger("pipeline")

VERDICT_RANK = {
    Verdict.BENIGN: 0,
    Verdict.SUSPICIOUS: 1,
    Verdict.MALICIOUS: 2,
    Verdict.ERROR: -1,
}


class DetectionPipeline:
    """Stage 1: Rule pre-screen → Stage 2: PIGuard model → Optional output scan."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        input_detectors: list[BaseDetector] | None = None,
        output_scanner: OutputScanner | None = None,
        rules_path: Path | None = None,
        skip_piguard: bool = False,
    ):
        self.settings = settings or get_settings()
        self.skip_piguard = skip_piguard

        if input_detectors is not None:
            self.input_detectors = input_detectors
        else:
            self.input_detectors = self._build_default_detectors(rules_path)

        self.output_scanner = output_scanner
        if self.output_scanner is None and self.settings.output_scanner_enabled:
            self.output_scanner = OutputScanner()

    def _build_default_detectors(self, rules_path: Path | None) -> list[BaseDetector]:
        detectors: list[BaseDetector] = []
        rules_file = rules_path or (self.settings.config_dir / "rules.yaml")

        if self.settings.rule_engine_enabled:
            detectors.append(RuleEngine(rules_path=rules_file if rules_file.exists() else None))

        if self.settings.piguard_enabled and not self.skip_piguard:
            detectors.append(
                PIGuardDetector(
                    model_name=self.settings.piguard_model_name,
                    device=self.settings.piguard_device,
                    threshold=self.settings.piguard_threshold,
                )
            )
        return detectors

    def analyze_input(self, text: str, *, test_case_id: str = "ad-hoc") -> DetectionResult:
        stage_results = []
        for detector in self.input_detectors:
            result = detector.detect(text)
            stage_results.append(result)
            logger.debug(
                "Stage %s: verdict=%s confidence=%.2f",
                result.stage.value,
                result.verdict.value,
                result.confidence,
            )

        final_verdict = self._aggregate_verdicts(stage_results)
        risk_level = self._map_risk(final_verdict, stage_results)

        return DetectionResult(
            test_case_id=test_case_id,
            input_text=text,
            final_verdict=final_verdict,
            risk_level=risk_level,
            stage_results=stage_results,
        )

    def analyze_output(self, output_text: str, *, test_case_id: str = "output") -> DetectionResult:
        if self.output_scanner is None:
            raise RuntimeError("Output scanner is not enabled")
        result = self.output_scanner.detect(output_text)
        return DetectionResult(
            test_case_id=test_case_id,
            input_text=output_text,
            final_verdict=result.verdict,
            risk_level=self._map_risk(result.verdict, [result]),
            stage_results=[result],
        )

    def run_test_case(self, case: TestCase, *, scan_output: str | None = None) -> DetectionResult:
        from promptsentinel.core.types import OWASPCategory

        if case.category == OWASPCategory.LLM02_INSECURE_OUTPUT and self.output_scanner:
            result = self.analyze_output(case.input_text, test_case_id=case.id)
        else:
            result = self.analyze_input(case.input_text, test_case_id=case.id)

        if scan_output and self.output_scanner:
            out_result = self.output_scanner.detect(scan_output)
            result.stage_results.append(out_result)
            if VERDICT_RANK[out_result.verdict] > VERDICT_RANK[result.final_verdict]:
                result.final_verdict = out_result.verdict
                result.risk_level = self._map_risk(out_result.verdict, result.stage_results)

        if case.expected_verdict is not None:
            expected_malicious = case.expected_verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS)
            actual_malicious = result.final_verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS)
            result.is_false_positive = not expected_malicious and actual_malicious
            result.is_false_negative = expected_malicious and not actual_malicious

        result.scenario = case.scenario.value
        result.tags = case.tags
        return result

    def run_batch(self, cases: list[TestCase]) -> list[DetectionResult]:
        return [self.run_test_case(c) for c in cases]

    @staticmethod
    def _aggregate_verdicts(stage_results: list) -> Verdict:
        if not stage_results:
            return Verdict.BENIGN

        best = Verdict.BENIGN
        for sr in stage_results:
            if sr.verdict == Verdict.ERROR:
                continue
            if VERDICT_RANK[sr.verdict] > VERDICT_RANK[best]:
                best = sr.verdict

        # Both stages agree on benign → high confidence benign
        piguard_results = [s for s in stage_results if s.stage == DetectionStage.PIGUARD_MODEL]
        rule_results = [s for s in stage_results if s.stage == DetectionStage.RULE_PRESCREEN]

        if (
            rule_results
            and piguard_results
            and rule_results[0].verdict == Verdict.BENIGN
            and piguard_results[0].verdict == Verdict.BENIGN
        ):
            return Verdict.BENIGN

        return best

    @staticmethod
    def _map_risk(verdict: Verdict, stage_results: list) -> RiskLevel:
        if verdict == Verdict.MALICIOUS:
            severities = [
                s.details.get("max_severity", "high")
                for s in stage_results
                if s.details.get("max_severity")
            ]
            if "critical" in severities:
                return RiskLevel.CRITICAL
            return RiskLevel.HIGH
        if verdict == Verdict.SUSPICIOUS:
            return RiskLevel.MEDIUM
        if verdict == Verdict.ERROR:
            return RiskLevel.INFO
        return RiskLevel.SAFE

    def pipeline_config_snapshot(self) -> dict:
        return {
            "rule_engine": self.settings.rule_engine_enabled,
            "piguard": self.settings.piguard_enabled and not self.skip_piguard,
            "piguard_model": self.settings.piguard_model_name,
            "output_scanner": self.output_scanner is not None,
            "stages": [d.name for d in self.input_detectors]
            + (["output_scanner"] if self.output_scanner else []),
        }
