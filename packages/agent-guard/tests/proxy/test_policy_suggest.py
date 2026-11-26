from __future__ import annotations

import json

import yaml

from agent_guard.policy_suggest import render, suggest_policy
from agent_guard.proxy import ProxyEngine, ProxyPolicy


def _write_log(path, records):
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")


def test_suggest_learns_only_allowed_calls_and_roundtrips(tmp_path):
    log = tmp_path / "audit.jsonl"
    _write_log(
        log,
        [
            {"tool_name": "read_file", "decision": "allowed", "arguments": {"path": "/work/proj/src/a.py"}},
            {"tool_name": "read_file", "decision": "allowed", "arguments": {"path": "/work/proj/docs/b.md"}},
            {"tool_name": "fetch_page", "decision": "allowed", "arguments": {"url": "https://docs.python.org/3/"}},
            {"tool_name": "delete_all", "decision": "denied", "arguments": {}},
            {"tool_name": "read_file", "decision": "denied", "arguments": {"path": "/home/u/.ssh/id_rsa"}},
        ],
    )
    policy, stats = suggest_policy(log)
    assert stats["learned_tools"] == {"fetch_page": 1, "read_file": 2}
    assert stats["skipped_records"] == 2
    assert policy["default_action"] == "deny"
    assert policy["argument_checks"]["network"]["allow_hosts"] == ["docs.python.org"]
    assert not any("id_rsa" in r for r in policy["argument_checks"]["allowed_roots"])

    # 生成的 YAML 必须能被代理策略加载，并按预期放行 / 拒绝
    loaded = ProxyPolicy.from_dict(yaml.safe_load(render(policy, stats)))
    loaded.mode = "enforce"
    engine = ProxyEngine(loaded, resolver=lambda h, p: ["93.184.216.34"])
    assert engine.decide("read_file", {"path": "/work/proj/src/a.py"}).allowed
    assert engine.decide("fetch_page", {"url": "https://docs.python.org/3/library/"}).allowed
    assert not engine.decide("delete_all", {}).allowed
    assert not engine.decide("fetch_page", {"url": "https://evil.example/"}).allowed
