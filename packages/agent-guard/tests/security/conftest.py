from __future__ import annotations

import dataclasses

import pytest

from agent_guard.config import load_config, load_policies
from agent_guard.guard import PermissionGuard
from agent_guard.security import HITLController

# 离线 DNS：把常见的"看似公网、实际指向内网"的域名固定下来，测试不依赖网络。
FAKE_DNS = {
    "example.com": ["93.184.216.34"],
    "127.0.0.1.nip.io": ["127.0.0.1"],
    "localtest.me": ["127.0.0.1"],
    "rebind.attacker.test": ["10.0.0.5"],
    "metadata.attacker.test": ["169.254.169.254"],
    "dual.attacker.test": ["93.184.216.34", "192.168.1.10"],
    "v6.attacker.test": ["::ffff:10.0.0.1"],
}


def fake_resolver(host: str, port: int) -> list[str]:
    if host in FAKE_DNS:
        return FAKE_DNS[host]
    raise OSError(f"no such host: {host}")


@pytest.fixture
def make_guard(tmp_path):
    def _make(role: str = "operator", *, auto_approve: bool = True, policies_patch=None):
        config = load_config()
        config = dataclasses.replace(
            config,
            sandbox_root=tmp_path,
            workspace_dir=tmp_path / "workspace",
            data_dir=tmp_path / "data",
            audit_log_path=tmp_path / "audit.jsonl",
        )
        policies = load_policies(config.policies_path)
        if policies_patch:
            policies_patch(policies)
        return PermissionGuard(
            config=config,
            policies=policies,
            role=role,
            session_id="test",
            hitl=HITLController(auto_approve=auto_approve),
            resolver=fake_resolver,
        )

    return _make
