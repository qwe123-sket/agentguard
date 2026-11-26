"""Report builder tests."""

from promptsentinel.core.types import DetectionResult, RiskLevel, Verdict
from promptsentinel.reporting.report_builder import ReportBuilder


def test_build_report():
    results = [
        DetectionResult(
            test_case_id="T001",
            input_text="test",
            final_verdict=Verdict.MALICIOUS,
            risk_level=RiskLevel.HIGH,
            is_false_negative=False,
            is_false_positive=False,
        )
    ]
    report = ReportBuilder().build(results)
    assert report.summary.total == 1
    assert len(report.recommendations) > 0


def test_markdown_output():
    report = ReportBuilder().build([])
    md = ReportBuilder.to_markdown(report)
    assert "PromptSentinel Security Assessment Report" in md
