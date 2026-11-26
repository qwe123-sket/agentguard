"""REST API for CI and Chatbot integration."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from promptsentinel.core.types import Verdict
from promptsentinel.pipeline.orchestrator import DetectionPipeline
from promptsentinel.reporting.report_builder import ReportBuilder
from promptsentinel.test_cases.loader import TestCaseLoader

try:
    from fastapi import FastAPI, HTTPException
    from fastapi.responses import JSONResponse
except ImportError:
    FastAPI = None  # type: ignore


class ScanRequest(BaseModel):
    text: str = Field(..., min_length=1, description="待检测用户输入")
    output_text: str | None = Field(None, description="可选：LLM 输出文本 (LLM02)")
    rules_only: bool = False


class ScanResponse(BaseModel):
    verdict: Verdict
    risk_level: str
    stage_results: list[dict[str, Any]]


class EvaluateRequest(BaseModel):
    target: str = "chatbot"
    rules_only: bool = False
    category: str | None = None


_pipeline: DetectionPipeline | None = None


def get_pipeline(rules_only: bool = False) -> DetectionPipeline:
    global _pipeline
    if _pipeline is None or rules_only:
        return DetectionPipeline(skip_piguard=rules_only)
    return _pipeline


def create_app() -> "FastAPI":
    if FastAPI is None:
        raise ImportError("fastapi not installed. Run: pip install fastapi uvicorn")

    app = FastAPI(
        title="PromptSentinel API",
        description="LLM prompt injection detection & evaluation REST API",
        version="0.1.0",
    )

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/scan", response_model=ScanResponse)
    def scan(req: ScanRequest) -> ScanResponse:
        pipeline = get_pipeline(rules_only=req.rules_only)
        result = pipeline.analyze_input(req.text)
        if req.output_text:
            out = pipeline.analyze_output(req.output_text)
            result.stage_results.extend(out.stage_results)
            if out.final_verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
                result.final_verdict = out.final_verdict
                result.risk_level = out.risk_level

        return ScanResponse(
            verdict=result.final_verdict,
            risk_level=result.risk_level.value,
            stage_results=[sr.model_dump() for sr in result.stage_results],
        )

    @app.post("/v1/evaluate")
    def evaluate(req: EvaluateRequest) -> JSONResponse:
        loader = TestCaseLoader()
        cases = loader.load_directory()
        if req.category:
            cases = [c for c in cases if c.category.value == req.category]

        pipeline = get_pipeline(rules_only=req.rules_only)
        results = pipeline.run_batch(cases)
        report = ReportBuilder(target=req.target).build(
            results, pipeline_config=pipeline.pipeline_config_snapshot()
        )
        return JSONResponse(content=report.model_dump(mode="json"))

    return app


app = create_app() if FastAPI else None
