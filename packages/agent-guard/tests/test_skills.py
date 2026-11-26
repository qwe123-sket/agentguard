import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from agent_guard.config import load_config, load_policies
from agent_guard.guard import PermissionGuard
from agent_guard.harness.tools import execute_via_gate, tools_for_role
from agent_guard.skills import (
    build_skill_system_prompt,
    load_skill_registry,
    resolve_skill_tool_allowlist,
    validate_skill_against_policies,
)


def test_registry_loads_two_skills():
    config = load_config()
    registry = load_skill_registry(config.project_root / "skills")
    names = {s.name for s in registry.list()}
    assert names == {"sandbox-audit", "safe-remediation"}


def test_sandbox_audit_is_readonly_subset():
    config = load_config()
    policies = load_policies(config.policies_path)
    registry = load_skill_registry(config.project_root / "skills")
    skill = registry.get("sandbox-audit")
    validate_skill_against_policies(skill, policies)
    assert skill.role == "readonly"
    assert "write_file" not in skill.allowed_tools
    assert set(skill.allowed_tools) <= set(policies["roles"]["readonly"]["allowed_tools"])


def test_safe_remediation_allows_write_but_not_delete():
    config = load_config()
    policies = load_policies(config.policies_path)
    registry = load_skill_registry(config.project_root / "skills")
    skill = registry.get("safe-remediation")
    validate_skill_against_policies(skill, policies)
    assert skill.role == "operator"
    assert "write_file" in skill.allowed_tools
    assert "delete_file" not in skill.allowed_tools


def test_skill_tool_schema_is_intersected():
    config = load_config()
    policies = load_policies(config.policies_path)
    registry = load_skill_registry(config.project_root / "skills")
    skill = registry.get("sandbox-audit")
    guard = PermissionGuard(
        config=config,
        policies=policies,
        role=skill.role,
        session_id="skill-schema",
    )
    allow = resolve_skill_tool_allowlist(skill)
    specs = tools_for_role(guard, extra_allowlist=allow)
    names = {s["function"]["name"] for s in specs}
    assert names == set(skill.allowed_tools)


def test_skill_blocks_unauthorized_tool_even_if_role_allows():
    """operator 角色本身允许 http_get，但若 Skill 未声明则仍应拦截。"""
    config = load_config()
    policies = load_policies(config.policies_path)
    registry = load_skill_registry(config.project_root / "skills")
    skill = registry.get("sandbox-audit")
    guard = PermissionGuard(
        config=config,
        policies=policies,
        role="operator",
        session_id="skill-deny",
    )
    allow = resolve_skill_tool_allowlist(skill)
    result = execute_via_gate(
        guard,
        "write_file",
        {"path": "x.txt", "content": "no"},
        extra_allowlist=allow,
    )
    assert result.startswith("[权限网关拦截]")
    assert "未授权工具" in result


def test_skill_system_prompt_contains_instructions():
    config = load_config()
    registry = load_skill_registry(config.project_root / "skills")
    skill = registry.get("safe-remediation")
    prompt = build_skill_system_prompt("BASE", skill)
    assert "Active Skill" in prompt
    assert "safe-remediation" in prompt
    assert "修复摘要" in prompt
