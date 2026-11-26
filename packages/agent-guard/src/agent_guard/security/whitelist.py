from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from agent_guard.security.errors import PolicyViolation
from agent_guard.security.netguard import NetworkPolicy, check_url
from agent_guard.security.sqlguard import check_readonly_sql, check_write_sql

__all__ = ["PolicyViolation", "ToolWhitelist", "ParameterValidator", "check_path_value"]

_ENCODED_SEPARATORS = re.compile(r"%(2e|2f|5c|00)", re.IGNORECASE)
_ABSOLUTE = re.compile(r"^([a-zA-Z]:|/|\\\\|//)")


def check_path_value(path: Any, blocked_paths: list[str]) -> None:
    """检查路径参数：类型、NUL、URL 编码分隔符、绝对路径、``..`` 段、策略前缀。

    对路径做 **按段** 比较而不是子串匹配，避免 ``docs/etc/readme.txt`` 因含 ``/etc`` 被误杀。
    最终的越界判断仍由沙箱 ``resolve()``（含符号链接）负责，这里是第一道、可审计的拒绝。
    """
    if not isinstance(path, str):
        raise PolicyViolation("invalid_type", "路径参数必须是字符串")
    if "\x00" in path:
        raise PolicyViolation("path_blocked", "路径含 NUL 字符")
    if _ENCODED_SEPARATORS.search(path):
        raise PolicyViolation("path_blocked", f"路径含 URL 编码的分隔符或点: {path}")
    normalized = path.replace("\\", "/")
    if _ABSOLUTE.match(path) or _ABSOLUTE.match(normalized):
        raise PolicyViolation("path_blocked", f"不允许绝对路径: {path}")
    segments = [s for s in normalized.split("/") if s not in ("", ".")]
    if ".." in segments:
        raise PolicyViolation("path_blocked", f"路径含 ..: {path}")
    lowered = [s.lower() for s in segments]
    for pattern in blocked_paths:
        pat_segments = [
            s.lower() for s in pattern.replace("\\", "/").split("/") if s not in ("", ".")
        ]
        if not pat_segments or pat_segments == [".."]:
            continue
        if lowered[: len(pat_segments)] == pat_segments:
            raise PolicyViolation("path_blocked", f"路径被策略拒绝: {path}")


@dataclass
class ToolWhitelist:
    allowed_tools: set[str]
    blocked_paths: list[str]

    @classmethod
    def from_role(cls, policies: dict, role: str) -> "ToolWhitelist":
        role_cfg = policies["roles"].get(role)
        if not role_cfg:
            raise PolicyViolation("unknown_role", f"未知角色: {role}")
        return cls(
            allowed_tools=set(role_cfg["allowed_tools"]),
            blocked_paths=list(role_cfg.get("blocked_paths", [])),
        )

    def check_tool(self, tool_name: str) -> None:
        if tool_name not in self.allowed_tools:
            raise PolicyViolation(
                "tool_not_allowed",
                f"角色无权调用工具: {tool_name}",
            )

    def check_path_argument(self, path: Any) -> None:
        check_path_value(path, self.blocked_paths)


class ParameterValidator:
    def __init__(self, policies: dict, resolver=None):
        self.rules = policies.get("parameter_rules", {})
        self._resolver = resolver

    def validate(self, tool_name: str, arguments: dict[str, Any]) -> None:
        tool_rules = self.rules.get(tool_name, {})
        for field, rule in tool_rules.items():
            if field not in arguments:
                continue
            value = arguments[field]
            self._validate_field(tool_name, field, value, rule)

    def _validate_field(
        self,
        tool_name: str,
        field: str,
        value: Any,
        rule: dict,
    ) -> None:
        expected_type = rule.get("type")
        if expected_type == "string" and not isinstance(value, str):
            raise PolicyViolation(
                "invalid_type",
                f"{tool_name}.{field} 必须是字符串",
            )

        if isinstance(value, str):
            max_len = rule.get("max_length")
            if max_len and len(value) > max_len:
                raise PolicyViolation(
                    "value_too_long",
                    f"{tool_name}.{field} 超过长度限制",
                )
            for pattern in rule.get("deny_patterns", []):
                if re.search(pattern, value):
                    raise PolicyViolation(
                        "pattern_denied",
                        f"{tool_name}.{field} 命中拒绝规则",
                    )
            sql_mode = rule.get("sql_mode")
            if sql_mode == "readonly":
                check_readonly_sql(value)
            elif sql_mode == "write":
                check_write_sql(value)

        if rule.get("is_url") or field == "url":
            check_url(value, NetworkPolicy.from_rule(rule), resolver=self._resolver)
