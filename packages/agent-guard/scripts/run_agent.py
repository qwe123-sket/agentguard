#!/usr/bin/env python3
"""Mock Harness：固定工具序列，演示 HITL、审计日志与 Skill 能力面。"""

from __future__ import annotations

import argparse
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from agent_guard.console import ensure_utf8_console

ensure_utf8_console()

from agent_guard.config import load_config, load_policies
from agent_guard.guard import PermissionGuard
from agent_guard.harness import MockPlanner, ToolCallRequest, run_mock_harness
from agent_guard.security import HITLController, PendingApproval, PolicyViolation
from agent_guard.skills import load_skill_registry, validate_skill_against_policies


def cli_approver(pending: PendingApproval) -> bool:
    print("\n[HITL] 待确认操作")
    print(f"  工具: {pending.tool_name}")
    print(f"  参数: {pending.arguments}")
    print(f"  说明: {pending.description}")
    answer = input("是否允许执行? [y/N]: ").strip().lower()
    return answer in {"y", "yes"}


def _planner_for_skill(skill_name: str | None) -> MockPlanner:
    if skill_name == "sandbox-audit":
        return MockPlanner(
            [
                ToolCallRequest("list_files", {"directory": "."}),
                ToolCallRequest("read_file", {"path": "seed.txt"}),
                ToolCallRequest("db_query", {"sql": "SELECT id, title FROM notes LIMIT 5"}),
                # 越权写操作：应被角色/Skill 拦截
                ToolCallRequest(
                    "write_file",
                    {"path": "should_block.txt", "content": "audit skill must not write"},
                ),
            ]
        )
    if skill_name == "safe-remediation":
        return MockPlanner(
            [
                ToolCallRequest("list_files", {"directory": "."}),
                ToolCallRequest("read_file", {"path": "seed.txt"}),
                ToolCallRequest(
                    "write_file",
                    {
                        "path": "remediation_note.txt",
                        "content": "remediation: reviewed seed.txt and recorded next steps.",
                    },
                ),
                ToolCallRequest("read_file", {"path": "remediation_note.txt"}),
            ]
        )
    return MockPlanner(
        [
            ToolCallRequest("list_files", {"directory": "."}),
            ToolCallRequest("write_file", {"path": "demo.txt", "content": "hello sandbox"}),
            ToolCallRequest("read_file", {"path": "demo.txt"}),
            ToolCallRequest("delete_file", {"path": "demo.txt"}),
        ]
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="运行 Mock Agent Harness")
    parser.add_argument("--role", default=None, choices=["readonly", "operator", "admin"])
    parser.add_argument("--skill", default=None, help="启用 Skill 演示序列")
    parser.add_argument("--list-skills", action="store_true")
    parser.add_argument("--auto-approve", action="store_true", help="跳过高风险人工确认")
    args = parser.parse_args()

    config = load_config()
    policies = load_policies(config.policies_path)
    registry = load_skill_registry(config.project_root / "skills")

    if args.list_skills:
        print(registry.short_catalog() or "(no skills)")
        return

    skill = None
    role = args.role or "operator"
    if args.skill:
        skill = registry.get(args.skill)
        validate_skill_against_policies(skill, policies)
        role = args.role or skill.role

    hitl = HITLController(auto_approve=args.auto_approve)
    if not args.auto_approve:
        hitl.set_approver(cli_approver)

    guard = PermissionGuard(
        config=config,
        policies=policies,
        role=role,
        session_id=str(uuid.uuid4())[:8],
        hitl=hitl,
    )

    planner = _planner_for_skill(args.skill)
    # Skill 额外裁剪：Mock 路径也显式校验 allowlist
    if skill is not None:
        allowed = set(skill.allowed_tools)

        class SkillScopedGuard:
            def __init__(self, inner: PermissionGuard, allow: set[str]):
                self._inner = inner
                self._allow = allow

            def execute(self, tool_name: str, arguments: dict):
                if tool_name not in self._allow:
                    raise PolicyViolation(
                        "skill_denied",
                        f"当前 Skill 未授权工具: {tool_name}",
                    )
                return self._inner.execute(tool_name, arguments)

        guard_for_run = SkillScopedGuard(guard, allowed)
    else:
        guard_for_run = guard

    result = run_mock_harness(guard_for_run, planner)

    print("\n=== 执行记录 ===")
    if skill:
        print(f"[skill] {skill.name}@{skill.version} role={role}")
    for msg in result["trace"]:
        print(f"[{msg.get('role', 'unknown')}] {msg.get('content')}")

    print(f"\n审计日志: {config.audit_log_path}")


if __name__ == "__main__":
    main()
