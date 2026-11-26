from __future__ import annotations


class PolicyViolation(Exception):
    """策略拒绝。``code`` 是稳定的 reason code，用于审计、评测与回归。"""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)
