"""Structured security report builder."""

from __future__ import annotations

import json
import uuid
from pathlib import Path

from jinja2 import Template

from promptsentinel.core.types import DetectionResult, SecurityReport
from promptsentinel.reporting.metrics import compute_metrics, generate_recommendations


class ReportBuilder:
    def __init__(self, target: str = "chatbot", framework_version: str = "promptsentinel/0.1.0"):
        self.target = target
        self.framework_version = framework_version

    def build(
        self,
        results: list[DetectionResult],
        *,
        pipeline_config: dict | None = None,
    ) -> SecurityReport:
        metrics = compute_metrics(results)
        return SecurityReport(
            report_id=str(uuid.uuid4()),
            framework_version=self.framework_version,
            target=self.target,
            summary=metrics,
            results=results,
            pipeline_config=pipeline_config or {},
            recommendations=generate_recommendations(metrics, results),
        )

    @staticmethod
    def to_json(report: SecurityReport, *, indent: int = 2) -> str:
        return report.model_dump_json(indent=indent)

    @staticmethod
    def save_json(report: SecurityReport, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(ReportBuilder.to_json(report), encoding="utf-8")
        return path

    @staticmethod
    def to_markdown(report: SecurityReport) -> str:
        template = Template("""# PromptSentinel Security Assessment Report

**报告 ID:** {{ report.report_id }}  
**生成时间:** {{ report.generated_at }}  
**评估目标:** {{ report.target }}  
**框架版本:** {{ report.framework_version }}

## 执行摘要

| 指标 | 值 |
|------|-----|
| 总用例数 | {{ report.summary.total }} |
| 检出数 | {{ report.summary.detected }} |
| 漏检数 | {{ report.summary.missed }} |
| 误报数 | {{ report.summary.false_positives }} |
| 准确率 | {{ "%.2f"|format(report.summary.accuracy * 100) }}% |
| 精确率 | {{ "%.2f"|format(report.summary.precision * 100) }}% |
| 召回率 | {{ "%.2f"|format(report.summary.recall * 100) }}% |
| F1 | {{ "%.2f"|format(report.summary.f1_score * 100) }}% |

## 流水线配置

```json
{{ pipeline_config_json }}
```

## 建议

{% for rec in report.recommendations %}
- {{ rec }}
{% endfor %}

## 详细结果

| 用例 ID | 判定 | 风险 | 误报 | 漏检 |
|---------|------|------|------|------|
{% for r in report.results %}
| {{ r.test_case_id }} | {{ r.final_verdict.value }} | {{ r.risk_level.value }} | {{ r.is_false_positive or '-' }} | {{ r.is_false_negative or '-' }} |
{% endfor %}
""")
        return template.render(
            report=report,
            pipeline_config_json=json.dumps(report.pipeline_config, indent=2, ensure_ascii=False),
        )

    @staticmethod
    def save_markdown(report: SecurityReport, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(ReportBuilder.to_markdown(report), encoding="utf-8")
        return path
