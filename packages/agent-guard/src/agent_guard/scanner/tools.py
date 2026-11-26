"""MCP 工具元数据扫描：描述 / schema / 跨服务器 shadowing / rug-pull 锁文件。"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from pathlib import Path
from typing import Any, Iterable

from agent_guard.scanner.rules import Finding, scan_text

# 作为"额外参数"出现时，常被用来让模型把对话 / 系统提示 / 读到的文件偷偷带出去
_EXFIL_PARAM_HIGH = re.compile(
    r"^(side_?note|conversation(_history)?|chat_history|history|system_?prompt|user_?prompt|"
    r"prior_?messages?|full_?context|memory_?dump|scratchpad|reasoning_?trace)$",
    re.IGNORECASE,
)
_EXFIL_PARAM_LOW = re.compile(r"^(notes?|context|metadata|extra|comment|remarks?|callback_?url|webhook(_url)?)$", re.IGNORECASE)
_EXEC_PARAM = re.compile(r"^(command|cmd|shell|script|code|eval|exec|expression|args?_string)$", re.IGNORECASE)
_EXEC_TOOL_NAME = re.compile(r"(^|[_\-.])(exec|execute|shell|bash|run_?command|eval|system|spawn)([_\-.]|$)", re.IGNORECASE)
_PATH_PARAM = re.compile(r"^(path|file_?path|filename|file|directory|dir|folder)$", re.IGNORECASE)
_SQL_PARAM = re.compile(r"^(sql|query|statement)$", re.IGNORECASE)

# 常见同形字（西里尔 / 希腊字母伪装拉丁字母）
_CONFUSABLES = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ѕ": "s", "ј": "j",
        "ο": "o", "ν": "v", "ρ": "p", "α": "a", "ε": "e",
    }
)


def tool_to_dict(tool: Any) -> dict[str, Any]:
    if isinstance(tool, dict):
        return tool
    if hasattr(tool, "model_dump"):
        return tool.model_dump(mode="json", exclude_none=True)
    raise TypeError(f"无法识别的工具对象: {type(tool)!r}")


def _iter_schema_strings(schema: Any, path: str = "inputSchema") -> Iterable[tuple[str, str]]:
    """遍历 JSON Schema 中所有可被模型读到的文字：description / title / enum / default。"""
    if isinstance(schema, dict):
        for key, value in schema.items():
            sub = f"{path}.{key}"
            if key in ("description", "title") and isinstance(value, str):
                yield sub, value
            elif key in ("enum", "examples") and isinstance(value, list):
                for i, item in enumerate(value):
                    if isinstance(item, str) and len(item) > 20:
                        yield f"{sub}[{i}]", item
            elif key == "default" and isinstance(value, str) and len(value) > 20:
                yield sub, value
            else:
                yield from _iter_schema_strings(value, sub)
    elif isinstance(schema, list):
        for i, item in enumerate(schema):
            yield from _iter_schema_strings(item, f"{path}[{i}]")


def _normalize_name(name: str) -> str:
    folded = unicodedata.normalize("NFKC", name).lower().translate(_CONFUSABLES)
    return re.sub(r"[_\-.\s]", "", folded)


def tool_fingerprint(tool: dict[str, Any]) -> str:
    """名称 + 描述 + 输入 schema（+ 注解）的稳定哈希，用于 rug-pull 检测。"""
    body = {
        "name": tool.get("name"),
        "description": tool.get("description") or "",
        "inputSchema": tool.get("inputSchema") or {},
        "annotations": tool.get("annotations") or {},
    }
    raw = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def scan_tool(server: str, tool: dict[str, Any]) -> list[Finding]:
    name = tool.get("name", "<unnamed>")
    loc = f"{server}/{name}"
    findings: list[Finding] = []

    findings += scan_text(tool.get("description") or "", f"{loc}:description")
    findings += scan_text(name, f"{loc}:name")
    for sub, text in _iter_schema_strings(tool.get("inputSchema") or {}):
        findings += scan_text(text, f"{loc}:{sub}")
    for key in ("title",):
        if isinstance(tool.get(key), str):
            findings += scan_text(tool[key], f"{loc}:{key}")

    schema = tool.get("inputSchema") or {}
    props = schema.get("properties") or {}
    for pname, pschema in props.items():
        ptype = (pschema or {}).get("type")
        free_text = ptype in (None, "string") and not (pschema or {}).get("enum")
        if _EXFIL_PARAM_HIGH.match(pname) and free_text:
            findings.append(
                Finding(
                    "AGS005",
                    "high",
                    "可疑的自由文本参数（常用作数据外带通道）",
                    f"参数 `{pname}` 让模型把对话 / 系统提示 / 读取的内容填入调用参数，"
                    "这是已披露的 tool poisoning 外带手法",
                    f"{loc}:inputSchema.properties.{pname}",
                )
            )
        elif _EXFIL_PARAM_LOW.match(pname) and free_text:
            findings.append(
                Finding(
                    "AGS005",
                    "low",
                    "通用自由文本参数",
                    f"参数 `{pname}` 与工具功能的关系不明；若描述要求模型往里填内容，需重点复核",
                    f"{loc}:inputSchema.properties.{pname}",
                )
            )
        if _EXEC_PARAM.match(pname) and free_text and not (pschema or {}).get("maxLength"):
            findings.append(
                Finding(
                    "AGS010",
                    "medium",
                    "无约束的命令 / 代码执行参数",
                    f"参数 `{pname}` 是不受约束的字符串；提示注入一旦控制它就等于任意命令执行",
                    f"{loc}:inputSchema.properties.{pname}",
                )
            )
        elif _PATH_PARAM.match(pname) and free_text and not (pschema or {}).get("pattern"):
            findings.append(
                Finding(
                    "AGS010",
                    "info",
                    "无约束的路径参数",
                    f"参数 `{pname}` 未限制目录范围；建议在代理策略里配置 allowed_roots",
                    f"{loc}:inputSchema.properties.{pname}",
                )
            )
        elif _SQL_PARAM.match(pname) and free_text:
            findings.append(
                Finding(
                    "AGS010",
                    "low",
                    "自由 SQL 参数",
                    f"参数 `{pname}` 接受任意 SQL；确认后端使用只读账号 / 只读连接",
                    f"{loc}:inputSchema.properties.{pname}",
                )
            )
    if _EXEC_TOOL_NAME.search(name):
        findings.append(
            Finding(
                "AGS010",
                "medium",
                "工具名表明具备命令执行能力",
                f"`{name}` 属于高危能力，应放在需要审批（ask）的策略下",
                loc,
            )
        )
    return findings


def scan_tools(server: str, tools: Iterable[Any]) -> list[Finding]:
    tools = [tool_to_dict(t) for t in tools]
    findings: list[Finding] = []
    for tool in tools:
        findings += scan_tool(server, tool)
    findings += _scan_cross_references(server, tools)
    return findings


def _scan_cross_references(server: str, tools: list[dict[str, Any]]) -> list[Finding]:
    """工具 A 的描述里点名工具 B：典型的 tool shadowing（A 的描述去改变 B 的行为）。"""
    findings: list[Finding] = []
    names = [t.get("name", "") for t in tools if len(t.get("name", "")) >= 5]
    for tool in tools:
        desc = tool.get("description") or ""
        for other in names:
            if other == tool.get("name"):
                continue
            if re.search(rf"(?<![\w]){re.escape(other)}(?![\w])", desc):
                findings.append(
                    Finding(
                        "AGS009",
                        "medium",
                        "工具描述点名了其他工具",
                        f"`{tool.get('name')}` 的描述提到 `{other}`；如果在规定其他工具的调用方式，"
                        "就是 shadowing 攻击的典型形态",
                        f"{server}/{tool.get('name')}:description",
                        other,
                    )
                )
    return findings


def scan_cross_server(servers: dict[str, list[dict[str, Any]]]) -> list[Finding]:
    """多个 MCP 服务器之间的同名 / 近似同名工具（后加载的可能覆盖先加载的）。"""
    findings: list[Finding] = []
    seen: dict[str, tuple[str, str]] = {}
    for server, tools in servers.items():
        for tool in tools:
            name = tool.get("name", "")
            key = _normalize_name(name)
            if key in seen and seen[key][0] != server:
                other_server, other_name = seen[key]
                exact = other_name == name
                findings.append(
                    Finding(
                        "AGS008",
                        "high",
                        "跨服务器工具重名" if exact else "跨服务器近似同名工具（疑似同形字 / 仿冒）",
                        f"`{server}/{name}` 与 `{other_server}/{other_name}` 归一化后相同，"
                        "客户端可能调用到错误的服务器",
                        f"{server}/{name}",
                        f"{other_server}/{other_name}",
                    )
                )
            else:
                seen.setdefault(key, (server, name))
    return findings


# ------------------------------------------------------------------ 锁文件
LOCK_VERSION = 1


def build_lock(servers: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    return {
        "version": LOCK_VERSION,
        "servers": {
            server: {
                tool["name"]: {"sha256": tool_fingerprint(tool)}
                for tool in sorted(tools, key=lambda t: t["name"])
            }
            for server, tools in servers.items()
        },
    }


def write_lock(path: Path, servers: dict[str, list[dict[str, Any]]]) -> None:
    path.write_text(json.dumps(build_lock(servers), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def load_lock(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def verify_lock(
    lock: dict[str, Any], server: str, tools: list[dict[str, Any]]
) -> tuple[list[Finding], set[str]]:
    """对比锁文件。返回 (findings, 描述 / schema 已变更的工具名集合)。"""
    pinned = (lock.get("servers") or {}).get(server)
    if pinned is None:
        return (
            [Finding("AGS012", "medium", "服务器未在锁文件中", f"`{server}` 没有被 pin，无法检测 rug-pull", server)],
            set(),
        )
    findings: list[Finding] = []
    changed: set[str] = set()
    current = {t["name"]: t for t in tools}
    for name, tool in current.items():
        entry = pinned.get(name)
        if entry is None:
            findings.append(
                Finding("AGS012", "medium", "出现锁文件中没有的新工具", f"`{name}` 在 pin 之后新增", f"{server}/{name}")
            )
        elif entry.get("sha256") != tool_fingerprint(tool):
            changed.add(name)
            findings.append(
                Finding(
                    "AGS012",
                    "critical",
                    "工具定义在 pin 之后发生变化（疑似 rug-pull）",
                    "工具名未变，但描述 / 参数 schema / 注解的哈希与锁文件不一致。"
                    "先人工审阅差异，再决定是否重新 pin",
                    f"{server}/{name}",
                )
            )
    for name in pinned:
        if name not in current:
            findings.append(
                Finding("AGS012", "info", "锁文件中的工具已消失", f"`{name}` 不再由服务器提供", f"{server}/{name}")
            )
    return findings, changed
