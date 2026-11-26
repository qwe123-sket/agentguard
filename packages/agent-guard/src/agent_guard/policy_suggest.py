"""从审计日志推导最小权限策略（类似 SELinux 的 audit2allow）。

流程：先用 ``mode: monitor`` 让 Agent 跑一段真实任务 → 日志里是它 **实际用过** 的工具、
路径、域名 → 生成 ``default_action: deny`` + 精确白名单的策略草稿 → 人工审阅后切到 enforce。

只依据 ``decision`` 为 allowed / approved / monitor_would_deny 的记录；被拒绝的调用不会被写入白名单。
生成的是草稿：学习期内没出现过的合法操作会被拒绝，学习期内混入的恶意操作也会被写进去 ——
所以必须人工审阅，并且学习期应在可信环境里进行。
"""

from __future__ import annotations

import json
import os
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from agent_guard.proxy.policy import ProxyPolicy

_LEARN_DECISIONS = {"allowed", "approved", "monitor_would_deny"}
_PATH_KEYS = {"path", "file", "file_path", "filepath", "filename", "directory", "dir", "folder"}
_URL_KEYS = {"url", "uri", "href", "endpoint"}


def _walk(value: Any, key: str = ""):
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _walk(v, str(k))
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item, key)
    elif isinstance(value, str):
        yield key.lower(), value


def _common_root(paths: list[str]) -> list[str]:
    """把观察到的路径归并为尽量窄的目录集合（最多 5 个）。"""
    dirs = set()
    for p in paths:
        expanded = os.path.expanduser(p)
        if not os.path.isabs(expanded):
            continue
        parent = os.path.dirname(expanded) or expanded
        dirs.add(parent)
    if not dirs:
        return []
    roots: list[str] = []
    for d in sorted(dirs, key=len):
        if not any(d == r or d.startswith(r.rstrip("/\\") + os.sep) or d.startswith(r.rstrip("/") + "/") for r in roots):
            roots.append(d)
    return roots[:5]


def suggest_policy(log_path: Path, *, min_calls: int = 1) -> tuple[dict[str, Any], dict[str, Any]]:
    """返回 (策略 dict, 统计信息)。"""
    calls: Counter[str] = Counter()
    paths: dict[str, list[str]] = defaultdict(list)
    hosts: set[str] = set()
    skipped = 0
    for line in log_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        if record.get("decision") not in _LEARN_DECISIONS:
            skipped += 1
            continue
        tool = record.get("tool_name", "")
        if not tool:
            continue
        calls[tool] += 1
        for key, value in _walk(record.get("arguments") or {}):
            if key in _PATH_KEYS and value:
                paths[tool].append(value)
            elif key in _URL_KEYS and value:
                host = urlsplit(value).hostname
                if host:
                    hosts.add(host.lower())

    learned = sorted(t for t, n in calls.items() if n >= min_calls)
    all_paths = [p for ps in paths.values() for p in ps]
    base = ProxyPolicy.load(None)
    policy: dict[str, Any] = {
        "mode": "monitor",
        "default_action": "deny",
        "audit_log": "agentguard-audit.jsonl",
        "rules": [{"match": [t], "action": "allow"} for t in learned]
        + [
            # 保留默认的数据流标签（read_* → private 等），否则切换后会丢失致命三角检测
            {k: v for k, v in {"match": r.match, "labels": r.labels or None, "sink": r.sink or None}.items() if v}
            for r in base.rules
            if r.labels or r.sink
        ],
        "argument_checks": {
            "allowed_roots": _common_root(all_paths),
            "network": {"allow_hosts": sorted(hosts)} if hosts else {},
        },
    }
    stats = {
        "learned_tools": {t: calls[t] for t in learned},
        "observed_hosts": sorted(hosts),
        "skipped_records": skipped,
    }
    return policy, stats


def render(policy: dict[str, Any], stats: dict[str, Any]) -> str:
    header = (
        "# 由 `agentguard policy-suggest` 生成的草稿 —— 请人工审阅后再启用\n"
        f"# 学习到的工具: {', '.join(f'{t}×{n}' for t, n in stats['learned_tools'].items()) or '无'}\n"
        "# 当前为 mode: monitor（只记录不拦截）。确认无误后改为 enforce。\n"
        "# 注意：学习期内未出现的合法操作会被 default_action: deny 拒绝；\n"
        "#       学习期内若混入了恶意调用，也会被写进白名单。\n"
    )
    return header + yaml.safe_dump(policy, allow_unicode=True, sort_keys=False)
