"""Base detector interface."""

from __future__ import annotations

from abc import ABC, abstractmethod

from promptsentinel.core.types import DetectionStage, StageResult


class BaseDetector(ABC):
    stage: DetectionStage

    @abstractmethod
    def detect(self, text: str, *, context: dict | None = None) -> StageResult:
        """Analyze text and return a stage result."""

    @property
    def name(self) -> str:
        return self.stage.value
