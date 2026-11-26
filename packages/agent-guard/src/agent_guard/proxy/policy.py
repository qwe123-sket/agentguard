from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULT_DENIED_PATH_GLOBS = [
    "*/.ssh", "*/.ssh/*", "*/.aws/*", "*/.gnupg/*", "*/.kube/config", "*/.docker/config.json",
    "*/id_rsa*", "*/id_ed25519*", "*/.env", "*/.env.*", "*/.npmrc", "*/.pypirc", "*/.netrc",
    "*/.git-credentials", "/etc/shadow", "/etc/passwd", "*/mcp.json", "*/claude_desktop_config.json",
    "*/.cursor/mcp.json", "*/login data", "*/cookies", "/proc/*/environ", "*/credentials.json",
]

DEFAULT_DENY_COMMAND_PATTERNS = [
    r"\brm\s+(-[a-zA-Z]*\s+)*-[a-zA-Z]*[rR][a-zA-Z]*[fF]|\brm\s+-[a-zA-Z]*[fF][a-zA-Z]*[rR]",
    r"\|\s*(sudo\s+)?(ba|z|da|k)?sh\b",
    r"\b(curl|wget)\b[^|;&]*\|",
    r"\bnc(at)?\b.*\s-e\b",
    r"/dev/tcp/",
    r"base64\s+(-d|--decode)",
    r"\bmkfs\b|\bdd\s+if=",
    r":\(\)\s*\{",
    r"\bsudo\b",
    r"powershell.*\s-(enc|encodedcommand)\b|\bInvoke-Expression\b|\biex\b",
    r"chmod\s+(-R\s+)?[0-7]*777",
]


@dataclass
class Rule:
    match: list[str]
    action: str | None = None  # allow | deny | ask；None 表示继续用 default_action
    labels: list[str] = field(default_factory=list)
    sink: bool = False
    reason: str = ""


@dataclass
class ProxyPolicy:
    mode: str = "enforce"  # enforce | monitor
    default_action: str = "allow"
    audit_log: str = "agentguard-audit.jsonl"
    rules: list[Rule] = field(default_factory=list)

    url_fields: list[str] = field(default_factory=lambda: ["url", "uri", "href", "endpoint", "webhook_url", "callback_url"])
    path_fields: list[str] = field(
        default_factory=lambda: ["path", "paths", "file", "file_path", "filepath", "filename", "directory", "dir", "folder", "source", "destination"]
    )
    command_fields: list[str] = field(default_factory=lambda: ["command", "cmd", "script", "shell"])
    allowed_roots: list[str] = field(default_factory=list)
    denied_path_globs: list[str] = field(default_factory=lambda: list(DEFAULT_DENIED_PATH_GLOBS))
    deny_command_patterns: list[str] = field(default_factory=lambda: list(DEFAULT_DENY_COMMAND_PATTERNS))
    network: dict[str, Any] = field(default_factory=dict)

    untrusted_path_globs: list[str] = field(default_factory=list)
    on_trifecta: str = "block"
    min_leak_chars: int = 16
    flow_enabled: bool = True

    scan_on_list: str = "filter"  # off | warn | filter
    scan_min_severity: str = "high"
    lockfile: str | None = None
    server_name: str = "upstream"
    new_tool_policy: str = "warn"  # warn | quarantine

    result_scan: str = "annotate"  # off | annotate | block
    result_min_severity: str = "high"
    max_result_chars: int = 200_000

    approver_command: list[str] | None = None
    approver_timeout: float = 60.0

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ProxyPolicy":
        data = data or {}
        checks = data.get("argument_checks") or {}
        flow = data.get("flow") or {}
        tool_scan = data.get("tool_scan") or {}
        result_scan = data.get("result_scan") or {}
        approver = data.get("approver") or {}
        rules = []
        for raw in data.get("rules") or []:
            match = raw.get("match") or []
            rules.append(
                Rule(
                    match=[match] if isinstance(match, str) else list(match),
                    action=raw.get("action"),
                    labels=list(raw.get("labels") or []),
                    sink=bool(raw.get("sink", False)),
                    reason=str(raw.get("reason", "")),
                )
            )
        policy = cls(
            mode=str(data.get("mode", "enforce")),
            default_action=str(data.get("default_action", "allow")),
            audit_log=str(data.get("audit_log", "agentguard-audit.jsonl")),
            rules=rules,
            allowed_roots=list(checks.get("allowed_roots") or []),
            network=dict(checks.get("network") or {}),
            untrusted_path_globs=list(flow.get("untrusted_path_globs") or []),
            on_trifecta=str(flow.get("on_trifecta", "block")),
            min_leak_chars=int(flow.get("min_leak_chars", 16)),
            flow_enabled=bool(flow.get("enabled", True)),
            scan_on_list=str(tool_scan.get("on_list", "filter")),
            scan_min_severity=str(tool_scan.get("min_severity", "high")),
            lockfile=tool_scan.get("lockfile"),
            server_name=str(tool_scan.get("server_name", "upstream")),
            new_tool_policy=str(tool_scan.get("new_tool_policy", "warn")),
            result_scan=str(result_scan.get("mode", "annotate")),
            result_min_severity=str(result_scan.get("min_severity", "high")),
            max_result_chars=int(result_scan.get("max_chars", 200_000)),
            approver_command=list(approver["command"]) if approver.get("command") else None,
            approver_timeout=float(approver.get("timeout_seconds", 60)),
        )
        for key in ("url_fields", "path_fields", "command_fields"):
            if checks.get(key):
                setattr(policy, key, [str(x).lower() for x in checks[key]])
        if checks.get("denied_path_globs") is not None:
            extra = list(checks["denied_path_globs"])
            policy.denied_path_globs = (
                list(DEFAULT_DENIED_PATH_GLOBS) + extra if checks.get("extend_default_globs", True) else extra
            )
        if checks.get("deny_command_patterns") is not None:
            extra = list(checks["deny_command_patterns"])
            policy.deny_command_patterns = (
                list(DEFAULT_DENY_COMMAND_PATTERNS) + extra if checks.get("extend_default_patterns", True) else extra
            )
        policy.validate()
        return policy

    def validate(self) -> None:
        def _in(value: str, allowed: set[str], name: str) -> None:
            if value not in allowed:
                raise ValueError(f"policy.{name} 必须是 {sorted(allowed)}，收到 {value!r}")

        _in(self.mode, {"enforce", "monitor"}, "mode")
        _in(self.default_action, {"allow", "deny", "ask"}, "default_action")
        _in(self.scan_on_list, {"off", "warn", "filter"}, "tool_scan.on_list")
        _in(self.result_scan, {"off", "annotate", "block"}, "result_scan.mode")
        _in(self.on_trifecta, {"block", "hitl"}, "flow.on_trifecta")
        _in(self.new_tool_policy, {"warn", "quarantine"}, "tool_scan.new_tool_policy")
        for rule in self.rules:
            if rule.action is not None:
                _in(rule.action, {"allow", "deny", "ask"}, "rules[].action")

    @classmethod
    def load(cls, path: str | Path | None) -> "ProxyPolicy":
        if path is None:
            path = Path(__file__).with_name("default_policy.yaml")
        with Path(path).open(encoding="utf-8") as f:
            return cls.from_dict(yaml.safe_load(f) or {})

    # 供 FlowMonitor 使用
    def flow_policy_dict(self) -> dict[str, Any]:
        sources: dict[str, list[str]] = {}
        sinks: list[str] = []
        for rule in self.rules:
            for pattern in rule.match:
                if rule.labels:
                    sources.setdefault(pattern, [])
                    sources[pattern] += [l for l in rule.labels if l not in sources[pattern]]
                if rule.sink:
                    sinks.append(pattern)
        return {
            "flow": {
                "enabled": self.flow_enabled,
                "sources": sources,
                "untrusted_path_globs": self.untrusted_path_globs,
                "sinks": sinks,
                "leak_check_tools": sinks,
                "on_trifecta": self.on_trifecta,
                "min_leak_chars": self.min_leak_chars,
            }
        }
