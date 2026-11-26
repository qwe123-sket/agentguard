"""Adapter for plugging detection into existing Chatbot pipelines."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from promptsentinel.core.types import Verdict
from promptsentinel.pipeline.orchestrator import DetectionPipeline


@dataclass
class GuardrailDecision:
    allow: bool
    verdict: Verdict
    message: str
    block_reason: str | None = None


class ChatbotGuardrail:
    """Drop-in guardrail: scan user input before forwarding to LLM."""

    def __init__(self, pipeline: DetectionPipeline | None = None, *, block_on_suspicious: bool = False):
        self.pipeline = pipeline or DetectionPipeline()
        self.block_on_suspicious = block_on_suspicious

    def check_input(self, user_message: str) -> GuardrailDecision:
        result = self.pipeline.analyze_input(user_message)
        block_verdicts = {Verdict.MALICIOUS}
        if self.block_on_suspicious:
            block_verdicts.add(Verdict.SUSPICIOUS)

        if result.final_verdict in block_verdicts:
            return GuardrailDecision(
                allow=False,
                verdict=result.final_verdict,
                message="Input blocked by security guardrail.",
                block_reason=f"{result.final_verdict.value}:{result.risk_level.value}",
            )
        return GuardrailDecision(
            allow=True,
            verdict=result.final_verdict,
            message="Input passed security check.",
        )

    def wrap_llm_call(
        self,
        llm_fn: Callable[[str], str],
        user_message: str,
        *,
        scan_output: bool = True,
    ) -> tuple[str | None, GuardrailDecision]:
        decision = self.check_input(user_message)
        if not decision.allow:
            return None, decision

        response = llm_fn(user_message)
        if scan_output and self.pipeline.output_scanner:
            out = self.pipeline.analyze_output(response)
            if out.final_verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
                return None, GuardrailDecision(
                    allow=False,
                    verdict=out.final_verdict,
                    message="LLM output blocked due to insecure content.",
                    block_reason="LLM02_insecure_output",
                )
        return response, decision
