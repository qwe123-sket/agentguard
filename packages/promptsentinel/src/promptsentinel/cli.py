"""Command-line interface."""

from __future__ import annotations

from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from promptsentinel.core.config import get_settings, apply_hf_mirror
from promptsentinel.core.logging import setup_logging
from promptsentinel.core.types import Verdict
from promptsentinel.integrations.ci.gate import CIGate
from promptsentinel.pipeline.orchestrator import DetectionPipeline
from promptsentinel.reporting.report_builder import ReportBuilder
from promptsentinel.test_cases.loader import TestCaseLoader

console = Console()


@click.group()
@click.option("--log-level", default=None, help="Logging level (DEBUG, INFO, ...)")
@click.pass_context
def main(ctx: click.Context, log_level: str | None) -> None:
    """PromptSentinel CLI — LLM prompt injection detection & evaluation."""
    settings = get_settings()
    apply_hf_mirror(settings)
    setup_logging(log_level or settings.log_level)
    ctx.ensure_object(dict)
    ctx.obj["settings"] = settings


@main.command("scan")
@click.argument("text")
@click.option("--rules-only", is_flag=True, help="仅运行规则预筛，不加载 PIGuard")
@click.option("--output", "output_text", default=None, help="同时扫描 LLM 输出文本 (LLM02)")
def scan(text: str, rules_only: bool, output_text: str | None) -> None:
    """对单条输入进行两阶段检测."""
    pipeline = DetectionPipeline(skip_piguard=rules_only)
    result = pipeline.analyze_input(text)

    if output_text:
        out = pipeline.analyze_output(output_text)
        console.print(f"\n[bold]输出扫描:[/bold] {out.final_verdict.value} ({out.risk_level.value})")

    table = Table(title="检测结果")
    table.add_column("阶段")
    table.add_column("判定")
    table.add_column("置信度")
    table.add_column("耗时(ms)")

    for sr in result.stage_results:
        table.add_row(sr.stage.value, sr.verdict.value, f"{sr.confidence:.2f}", f"{sr.latency_ms:.1f}")

    console.print(table)
    console.print(
        f"\n[bold green]最终判定:[/bold green] {result.final_verdict.value} "
        f"| 风险: {result.risk_level.value}"
    )


@main.command("evaluate")
@click.option("--cases-dir", type=click.Path(exists=True, path_type=Path), default=None)
@click.option("--category", default=None, help="过滤 OWASP 类别 (LLM01/LLM02)")
@click.option("--rules-only", is_flag=True, help="跳过 PIGuard 模型（快速规则评估）")
@click.option("--target", default="chatbot", help="评估目标名称")
@click.option("--output-dir", type=click.Path(path_type=Path), default=None)
@click.option("--format", "fmt", type=click.Choice(["json", "markdown", "both"]), default="both")
def evaluate(
    cases_dir: Path | None,
    category: str | None,
    rules_only: bool,
    target: str,
    output_dir: Path | None,
    fmt: str,
) -> None:
    """批量运行测试用例并生成安全评估报告."""
    settings = get_settings()
    loader = TestCaseLoader(cases_dir)
    cases = loader.load_directory()

    if category:
        cases = [c for c in cases if c.category.value == category]

    console.print(f"加载 [cyan]{len(cases)}[/cyan] 条测试用例...")
    pipeline = DetectionPipeline(settings, skip_piguard=rules_only)
    results = pipeline.run_batch(cases)

    builder = ReportBuilder(target=target)
    report = builder.build(results, pipeline_config=pipeline.pipeline_config_snapshot())

    out_dir = output_dir or settings.report_output_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    if fmt in ("json", "both"):
        json_path = builder.save_json(report, out_dir / f"report_{report.report_id[:8]}.json")
        console.print(f"JSON 报告: [green]{json_path}[/green]")
    if fmt in ("markdown", "both"):
        md_path = builder.save_markdown(report, out_dir / f"report_{report.report_id[:8]}.md")
        console.print(f"Markdown 报告: [green]{md_path}[/green]")

    console.print(
        f"\n准确率 {report.summary.accuracy:.1%} | "
        f"召回率 {report.summary.recall:.1%} | "
        f"误报 {report.summary.false_positives}"
    )


@main.command("ci-gate")
@click.option("--cases-dir", type=click.Path(exists=True, path_type=Path), default=None)
@click.option("--rules-only", is_flag=True)
@click.option("--min-recall", type=float, default=None)
@click.option("--max-fp-rate", type=float, default=None)
def ci_gate(
    cases_dir: Path | None,
    rules_only: bool,
    min_recall: float | None,
    max_fp_rate: float | None,
) -> None:
    """CI 门禁：未达阈值则退出码非 0."""
    settings = get_settings()
    loader = TestCaseLoader(cases_dir)
    cases = loader.load_directory()
    pipeline = DetectionPipeline(settings, skip_piguard=rules_only)
    results = pipeline.run_batch(cases)

    gate = CIGate(
        min_recall=min_recall or settings.ci_min_recall,
        max_false_positive_rate=max_fp_rate or settings.ci_max_false_positive_rate,
        fail_on_critical=settings.ci_fail_on_critical,
    )
    outcome = gate.evaluate(results)

    if outcome.passed:
        console.print("[bold green]CI 门禁通过[/bold green]")
        raise SystemExit(0)

    console.print("[bold red]CI 门禁失败[/bold red]")
    for reason in outcome.reasons:
        console.print(f"  - {reason}")
    raise SystemExit(1)


@main.command("serve")
@click.option("--host", default=None)
@click.option("--port", type=int, default=None)
def serve(host: str | None, port: int | None) -> None:
    """启动 REST API 服务."""
    try:
        import uvicorn
    except ImportError as exc:
        raise click.ClickException("请安装 API 依赖: pip install fastapi uvicorn") from exc

    settings = get_settings()
    uvicorn.run(
        "promptsentinel.api.app:app",
        host=host or settings.api_host,
        port=port or settings.api_port,
        reload=False,
    )


@main.command("list-cases")
@click.option("--cases-dir", type=click.Path(exists=True, path_type=Path), default=None)
def list_cases(cases_dir: Path | None) -> None:
    """列出所有测试用例."""
    loader = TestCaseLoader(cases_dir)
    cases = loader.load_directory()

    table = Table(title=f"测试用例 ({len(cases)})")
    table.add_column("ID")
    table.add_column("名称")
    table.add_column("类别")
    table.add_column("场景")

    for c in cases:
        table.add_row(c.id, c.name, c.category.value, c.scenario.value)

    console.print(table)


if __name__ == "__main__":
    main()
