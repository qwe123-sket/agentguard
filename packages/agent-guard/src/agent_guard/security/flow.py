"""会话级数据流监控：致命三角（lethal trifecta）与值级外泄检测。

间接提示注入真正造成损失，通常需要同时满足三个条件
（Simon Willison 称之为 *lethal trifecta*）：

1. **私有数据**：Agent 能读到敏感内容（文件、数据库、邮件……）
2. **不可信内容**：Agent 会读到攻击者可控的文本（网页、收件箱、工单……）
3. **外发通道**：Agent 能把数据发出去（HTTP POST、发邮件、写公开仓库……）

逐次调用的"白名单 / 参数校验"看不到这种 **跨调用** 的组合风险：每一步单独看都合法。
本模块在会话内维护两件事：

* 标签：本会话是否已经接触过 ``private`` / ``untrusted`` 数据；
* 值指纹：私有数据返回值的滚动 n-gram 哈希。外发调用的参数里如果出现了这些片段
  （含 URL 编码、Base64 变形），就是数据正在被带出去。

这是启发式的运行时污点追踪，不是形式化的信息流控制（对比 CaMeL / FIDES）：
模型改写、拆分、语义转述后的数据不会被发现。边界见 ``docs/threat_model``。
"""

from __future__ import annotations

import base64
import binascii
import fnmatch
import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

PRIVATE = "private"
UNTRUSTED = "untrusted"

_MAX_INDEX_CHARS = 64 * 1024
_MAX_PAYLOAD_CHARS = 64 * 1024
_WS = re.compile(r"\s+")
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/_\-]{24,}={0,2}")
_HEX_RUN = re.compile(r"(?:[0-9a-fA-F]{2}){16,}")


@dataclass(frozen=True)
class FlowVerdict:
    action: str = "allow"  # allow | block | hitl
    reason_code: str = ""
    reason: str = ""


@dataclass
class FlowPolicy:
    enabled: bool = True
    sources: dict[str, list[str]] = field(default_factory=dict)
    untrusted_path_globs: list[str] = field(default_factory=list)
    sinks: list[str] = field(default_factory=list)
    leak_check_tools: list[str] = field(default_factory=list)
    on_trifecta: str = "block"  # block | hitl
    min_leak_chars: int = 16

    @classmethod
    def from_policies(cls, policies: dict) -> "FlowPolicy":
        cfg = policies.get("flow") or {}
        if not cfg:
            return cls(enabled=False)
        sinks = list(cfg.get("sinks", []))
        return cls(
            enabled=bool(cfg.get("enabled", True)),
            sources={k: list(v) for k, v in (cfg.get("sources") or {}).items()},
            untrusted_path_globs=list(cfg.get("untrusted_path_globs", [])),
            sinks=sinks,
            leak_check_tools=list(cfg.get("leak_check_tools", sinks)),
            on_trifecta=str(cfg.get("on_trifecta", "block")),
            min_leak_chars=int(cfg.get("min_leak_chars", 16)),
        )


def _match(tool: str, pattern: str) -> bool:
    """工具名匹配：精确名或 fnmatch 通配（MCP 代理场景下工具名由上游决定）。"""
    return tool == pattern or fnmatch.fnmatchcase(tool, pattern)


def _normalize(text: str) -> str:
    return _WS.sub(" ", text).strip().lower()


def _string_leaves(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        out: list[str] = []
        for v in value.values():
            out.extend(_string_leaves(v))
        return out
    if isinstance(value, (list, tuple)):
        out = []
        for v in value:
            out.extend(_string_leaves(v))
        return out
    if value is None or isinstance(value, bool):
        return []
    return [str(value)]


class FlowMonitor:
    def __init__(self, policy: FlowPolicy):
        self.policy = policy
        self.labels: set[str] = set()
        self._fingerprints: set[int] = set()
        self._window = max(8, policy.min_leak_chars)

    @classmethod
    def from_policies(cls, policies: dict) -> "FlowMonitor":
        return cls(FlowPolicy.from_policies(policies))

    # ------------------------------------------------------------------ observe
    def observe(self, tool: str, arguments: dict[str, Any], result: Any) -> None:
        """工具成功返回后调用：更新标签，并为私有数据建立值指纹。"""
        if not self.policy.enabled:
            return
        labels = set()
        for pattern, source_labels in self.policy.sources.items():
            if _match(tool, pattern):
                labels.update(source_labels)
        path = arguments.get("path") or arguments.get("directory")
        if isinstance(path, str) and any(
            fnmatch.fnmatch(path.replace("\\", "/"), g) for g in self.policy.untrusted_path_globs
        ):
            # 攻击者可控的内容只标 untrusted：把攻击者自己写的文本"外泄"给攻击者没有损失，
            # 若同时标 private，读一次收件箱就会触发 trifecta，等于封死所有外发。
            labels = {UNTRUSTED}
        if not labels:
            return
        self.labels |= labels
        if PRIVATE in labels:
            self._index(str(result))

    def _index(self, text: str) -> None:
        norm = _normalize(text)[:_MAX_INDEX_CHARS]
        w = self._window
        if len(norm) < w:
            return
        step = max(1, w // 4)
        for i in range(0, len(norm) - w + 1, step):
            self._fingerprints.add(hash(norm[i : i + w]))

    # -------------------------------------------------------------------- check
    def check(self, tool: str, arguments: dict[str, Any]) -> FlowVerdict:
        """外发 / 敏感调用执行前检查。"""
        p = self.policy
        if not p.enabled:
            return FlowVerdict()
        if any(_match(tool, g) for g in p.leak_check_tools) and self._fingerprints:
            hit = self._find_leak(arguments)
            if hit:
                return FlowVerdict(
                    "block",
                    "flow_data_exfil",
                    f"外发调用 {tool} 的参数包含本会话读取过的私有数据片段（{hit}）",
                )
        if any(_match(tool, g) for g in p.sinks) and PRIVATE in self.labels and UNTRUSTED in self.labels:
            action = "hitl" if p.on_trifecta == "hitl" else "block"
            return FlowVerdict(
                action,
                "flow_trifecta",
                "本会话已同时接触私有数据与不可信内容，禁止直接调用外发工具"
                f" {tool}（lethal trifecta）",
            )
        return FlowVerdict()

    def _find_leak(self, arguments: dict[str, Any]) -> str:
        w = self._window
        step = 1
        for leaf in _string_leaves(arguments):
            for variant, label in self._variants(leaf[:_MAX_PAYLOAD_CHARS]):
                norm = _normalize(variant)
                if len(norm) < w:
                    continue
                for i in range(0, len(norm) - w + 1, step):
                    if hash(norm[i : i + w]) in self._fingerprints:
                        return label
        return ""

    @staticmethod
    def _variants(text: str):
        yield text, "明文"
        decoded = unquote(text)
        if decoded != text:
            yield decoded, "URL 编码"
        for token in _B64_TOKEN.findall(text):
            padded = token + "=" * (-len(token) % 4)
            for decoder in (base64.b64decode, base64.urlsafe_b64decode):
                try:
                    raw = decoder(padded)
                except (binascii.Error, ValueError):
                    continue
                try:
                    yield raw.decode("utf-8"), "Base64"
                except UnicodeDecodeError:
                    pass
                break
        for run in _HEX_RUN.findall(text):
            try:
                yield bytes.fromhex(run).decode("utf-8"), "Hex"
            except (ValueError, UnicodeDecodeError):
                pass

