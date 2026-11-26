from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class SkillManifest:
    name: str
    version: str
    description: str
    role: str
    allowed_tools: tuple[str, ...]
    hitl_required: tuple[str, ...] = ()
    timeout_s: float = 120.0
    max_tool_calls: int = 24
    example_prompts: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    instructions: str = ""
    skill_dir: Path | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "role": self.role,
            "allowed_tools": list(self.allowed_tools),
            "hitl_required": list(self.hitl_required),
            "timeout_s": self.timeout_s,
            "max_tool_calls": self.max_tool_calls,
            "example_prompts": list(self.example_prompts),
            "tags": list(self.tags),
        }


@dataclass
class SkillRegistry:
    skills_root: Path
    skills: dict[str, SkillManifest] = field(default_factory=dict)

    def get(self, name: str) -> SkillManifest:
        if name not in self.skills:
            known = ", ".join(sorted(self.skills)) or "(empty)"
            raise KeyError(f"未知 Skill: {name}；可用: {known}")
        return self.skills[name]

    def list(self) -> list[SkillManifest]:
        return [self.skills[k] for k in sorted(self.skills)]

    def short_catalog(self) -> str:
        lines = []
        for skill in self.list():
            lines.append(
                f"- {skill.name}@{skill.version} [{skill.role}]: {skill.description}"
            )
        return "\n".join(lines)


def default_skills_root(project_root: Path | None = None) -> Path:
    root = project_root or Path(__file__).resolve().parents[3]
    return root / "skills"


def _load_one(skill_dir: Path) -> SkillManifest:
    manifest_path = skill_dir / "skill.yaml"
    if not manifest_path.exists():
        raise FileNotFoundError(f"缺少 skill.yaml: {skill_dir}")

    with manifest_path.open(encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}

    instructions_path = skill_dir / "SKILL.md"
    instructions = (
        instructions_path.read_text(encoding="utf-8")
        if instructions_path.exists()
        else raw.get("description", "")
    )

    name = str(raw["name"]).strip()
    if name != skill_dir.name:
        raise ValueError(
            f"Skill 目录名与 name 不一致: dir={skill_dir.name}, name={name}"
        )

    allowed_tools = tuple(raw.get("allowed_tools") or [])
    if not allowed_tools:
        raise ValueError(f"Skill {name} 必须声明 allowed_tools")

    return SkillManifest(
        name=name,
        version=str(raw.get("version", "0.0.0")),
        description=str(raw.get("description", "")).strip(),
        role=str(raw.get("role", "readonly")).strip(),
        allowed_tools=allowed_tools,
        hitl_required=tuple(raw.get("hitl_required") or []),
        timeout_s=float(raw.get("timeout_s", 120)),
        max_tool_calls=int(raw.get("max_tool_calls", 24)),
        example_prompts=tuple(raw.get("example_prompts") or []),
        tags=tuple(raw.get("tags") or []),
        instructions=instructions.strip(),
        skill_dir=skill_dir,
    )


def load_skill_registry(skills_root: Path | None = None) -> SkillRegistry:
    root = skills_root or default_skills_root()
    registry = SkillRegistry(skills_root=root)
    if not root.exists():
        return registry

    for skill_dir in sorted(p for p in root.iterdir() if p.is_dir()):
        if skill_dir.name.startswith("."):
            continue
        if not (skill_dir / "skill.yaml").exists():
            continue
        manifest = _load_one(skill_dir)
        registry.skills[manifest.name] = manifest
    return registry


def validate_skill_against_policies(skill: SkillManifest, policies: dict) -> None:
    roles = policies.get("roles") or {}
    if skill.role not in roles:
        raise ValueError(f"Skill {skill.name} 引用了未知角色: {skill.role}")

    role_tools = set(roles[skill.role].get("allowed_tools") or [])
    unknown = [t for t in skill.allowed_tools if t not in role_tools]
    if unknown:
        raise ValueError(
            f"Skill {skill.name} 声明的工具超出角色 {skill.role} 白名单: {unknown}"
        )


def build_skill_system_prompt(base_prompt: str, skill: SkillManifest) -> str:
    catalog_hint = (
        f"当前启用 Skill: {skill.name}@{skill.version}\n"
        f"角色: {skill.role}\n"
        f"允许工具: {', '.join(skill.allowed_tools)}\n"
        "只能使用上述工具完成任务；不要越权尝试未授权工具。"
    )
    return (
        f"{base_prompt.rstrip()}\n\n"
        f"## Active Skill\n{catalog_hint}\n\n"
        f"## Skill Instructions\n{skill.instructions.strip()}"
    )


def resolve_skill_tool_allowlist(skill: SkillManifest) -> set[str]:
    return set(skill.allowed_tools)
