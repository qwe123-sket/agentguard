from __future__ import annotations

import hashlib
import json
import re
import threading
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64
MAX_FIELD_CHARS = 512

# 常见凭据形态。目标是"审计日志里不落明文密钥"，而不是穷尽所有 secret。
_SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{16,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)"),
    re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key)\b(\s*[=:]\s*)([^\s,;\"']{4,})"),
]


def redact_text(text: str) -> str:
    def _kv(match: re.Match) -> str:
        return f"{match.group(1)}{match.group(2)}[REDACTED]"

    for pattern in _SECRET_PATTERNS:
        if pattern.groups >= 3:
            text = pattern.sub(_kv, text)
        else:
            text = pattern.sub("[REDACTED]", text)
    if len(text) > MAX_FIELD_CHARS:
        digest = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:12]
        text = f"{text[:MAX_FIELD_CHARS]}...[truncated {len(text) - MAX_FIELD_CHARS} chars sha256={digest}]"
    return text


def redact_value(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {k: redact_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_value(v) for v in value]
    return value


def _canonical(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    return json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def compute_hash(record: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(record).encode("utf-8")).hexdigest()


@dataclass
class AuditRecord:
    timestamp: str
    session_id: str
    role: str
    tool_name: str
    arguments: dict[str, Any]
    decision: str
    reason_code: str = ""
    reason: str = ""
    result_preview: str = ""
    prev_hash: str = ""
    hash: str = ""

    @classmethod
    def now(
        cls,
        session_id: str,
        role: str,
        tool_name: str,
        arguments: dict[str, Any],
        decision: str,
        reason_code: str = "",
        reason: str = "",
        result_preview: str = "",
    ) -> "AuditRecord":
        return cls(
            timestamp=datetime.now(timezone.utc).isoformat(),
            session_id=session_id,
            role=role,
            tool_name=tool_name,
            arguments=arguments,
            decision=decision,
            reason_code=reason_code,
            reason=reason,
            result_preview=result_preview,
        )


class AuditLogger:
    """追加写入的 JSONL 审计日志：参数脱敏 + SHA-256 哈希链（防篡改可验证）。

    哈希链只能 **发现** 事后修改 / 删除 / 重排，不能阻止；要抵御有写权限的攻击者，
    需要把最新 ``hash`` 定期锚定到外部（WORM 存储、远端日志服务等）。
    """

    def __init__(self, log_path: Path, *, redact: bool = True):
        self.log_path = log_path
        self.redact = redact
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._last_hash = self._load_last_hash()

    def _load_last_hash(self) -> str:
        if not self.log_path.exists():
            return GENESIS_HASH
        last = ""
        with self.log_path.open("r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last = line
        if not last:
            return GENESIS_HASH
        try:
            return json.loads(last).get("hash") or GENESIS_HASH
        except json.JSONDecodeError:
            return GENESIS_HASH

    def write(self, record: AuditRecord) -> None:
        data = asdict(record)
        if self.redact:
            data["arguments"] = redact_value(data["arguments"])
            data["reason"] = redact_text(data["reason"])
            data["result_preview"] = redact_text(data["result_preview"])
        with self._lock:
            data["prev_hash"] = self._last_hash
            data["hash"] = compute_hash(data)
            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(data, ensure_ascii=False) + "\n")
            self._last_hash = data["hash"]

    def read_all(self) -> list[dict]:
        if not self.log_path.exists():
            return []
        lines = self.log_path.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines if line.strip()]


def verify_audit_log(path: Path) -> tuple[bool, str]:
    """校验哈希链。返回 (是否通过, 说明)。无哈希的旧记录只允许出现在链起点之前。"""
    if not path.exists():
        return False, f"日志不存在: {path}"
    prev = GENESIS_HASH
    seen_chain = False
    count = 0
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            return False, f"第 {lineno} 行不是合法 JSON"
        if "hash" not in record or not record["hash"]:
            if seen_chain:
                return False, f"第 {lineno} 行缺少 hash（链中出现未签名记录）"
            continue
        if not seen_chain:
            seen_chain = True
            prev = record.get("prev_hash", GENESIS_HASH)
        if record.get("prev_hash") != prev:
            return False, f"第 {lineno} 行 prev_hash 不连续（疑似删除 / 重排）"
        if compute_hash(record) != record["hash"]:
            return False, f"第 {lineno} 行内容与 hash 不符（疑似篡改）"
        prev = record["hash"]
        count += 1
    return True, f"哈希链完整，共 {count} 条记录"
