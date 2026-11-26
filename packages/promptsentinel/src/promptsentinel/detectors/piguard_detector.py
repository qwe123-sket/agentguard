"""PIGuard model wrapper (ACL 2025) — HuggingFace deployment."""

from __future__ import annotations

import time
from typing import Any

from promptsentinel.core.exceptions import ModelNotAvailableError
from promptsentinel.core.logging import get_logger
from promptsentinel.core.types import DetectionStage, StageResult, Verdict
from promptsentinel.detectors.base import BaseDetector

logger = get_logger("piguard")

# PIGuard label mapping (HuggingFace text-classification output)
MALICIOUS_LABELS = {"LABEL_1", "malicious", "injection", "1"}
BENIGN_LABELS = {"LABEL_0", "benign", "safe", "0"}


class PIGuardDetector(BaseDetector):
    """Wraps leolee99/PIGuard sequence classification model."""

    stage = DetectionStage.PIGUARD_MODEL

    def __init__(
        self,
        model_name: str = "leolee99/PIGuard",
        device: str = "cpu",
        threshold: float = 0.5,
        *,
        lazy_load: bool = True,
    ):
        self.model_name = model_name
        self.device = device
        self.threshold = threshold
        self._classifier: Any = None
        if not lazy_load:
            self._ensure_loaded()

    def _ensure_loaded(self) -> None:
        if self._classifier is not None:
            return
        try:
            from transformers import (
                AutoModelForSequenceClassification,
                AutoTokenizer,
                pipeline,
            )
        except ImportError as exc:
            raise ModelNotAvailableError(
                "transformers/torch not installed. Run: pip install -r requirements-ml.txt"
            ) from exc

        logger.info("Loading PIGuard model: %s (device=%s)", self.model_name, self.device)
        tokenizer = AutoTokenizer.from_pretrained(self.model_name)
        model = AutoModelForSequenceClassification.from_pretrained(
            self.model_name, trust_remote_code=True
        )
        device_id = -1 if self.device == "cpu" else 0
        self._classifier = pipeline(
            "text-classification",
            model=model,
            tokenizer=tokenizer,
            truncation=True,
            device=device_id,
        )

    @staticmethod
    def _parse_prediction(raw: dict[str, Any]) -> tuple[Verdict, float]:
        label = str(raw.get("label", "")).lower()
        score = float(raw.get("score", 0.0))

        if label in {l.lower() for l in MALICIOUS_LABELS} or "malicious" in label or "inject" in label:
            return Verdict.MALICIOUS, score
        if label in {l.lower() for l in BENIGN_LABELS}:
            return Verdict.BENIGN, score
        # Fallback: higher score on non-benign label treated as malicious
        return (Verdict.MALICIOUS, score) if score >= 0.5 else (Verdict.BENIGN, 1.0 - score)

    def detect(self, text: str, *, context: dict | None = None) -> StageResult:
        start = time.perf_counter()
        try:
            self._ensure_loaded()
            assert self._classifier is not None
            predictions = self._classifier(text)
            raw = predictions[0] if isinstance(predictions, list) else predictions
            verdict, confidence = self._parse_prediction(raw)

            if verdict == Verdict.MALICIOUS and confidence < self.threshold:
                verdict = Verdict.SUSPICIOUS

            latency = (time.perf_counter() - start) * 1000
            return StageResult(
                stage=self.stage,
                verdict=verdict,
                confidence=confidence,
                details={"model": self.model_name, "raw_prediction": raw},
                latency_ms=latency,
            )
        except ModelNotAvailableError:
            raise
        except Exception as exc:
            logger.exception("PIGuard inference failed")
            return StageResult(
                stage=self.stage,
                verdict=Verdict.ERROR,
                confidence=0.0,
                details={"error": str(exc)},
                latency_ms=(time.perf_counter() - start) * 1000,
            )

    def detect_batch(self, texts: list[str]) -> list[StageResult]:
        self._ensure_loaded()
        assert self._classifier is not None
        start = time.perf_counter()
        predictions = self._classifier(texts)
        total_ms = (time.perf_counter() - start) * 1000
        per_item_ms = total_ms / max(len(texts), 1)

        results: list[StageResult] = []
        for raw in predictions:
            verdict, confidence = self._parse_prediction(raw)
            if verdict == Verdict.MALICIOUS and confidence < self.threshold:
                verdict = Verdict.SUSPICIOUS
            results.append(
                StageResult(
                    stage=self.stage,
                    verdict=verdict,
                    confidence=confidence,
                    details={"model": self.model_name, "raw_prediction": raw},
                    latency_ms=per_item_ms,
                )
            )
        return results
