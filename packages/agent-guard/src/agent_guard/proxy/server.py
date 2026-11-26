"""MCP 透明代理：客户端 ⇄ Agent Guard ⇄ 上游 MCP 服务器（stdio）。

在 Claude Desktop / Cursor 等客户端的配置里，把::

    "command": "npx", "args": ["-y", "@scope/some-mcp@1.2.3"]

改为::

    "command": "agentguard", "args": ["proxy", "--policy", "policy.yaml", "--", "npx", "-y", "@scope/some-mcp@1.2.3"]

即可，无需修改上游服务器或客户端。

范围：v1 只代理 **tools**（``tools/list`` / ``tools/call``）。resources / prompts / sampling / elicitation
不转发 —— 这是有意的：不能保证检查的通道，就不暴露。
"""

from __future__ import annotations

import logging
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

import anyio
from mcp import ClientSession, types
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from agent_guard.proxy.engine import ProxyEngine
from agent_guard.proxy.policy import ProxyPolicy
from agent_guard.scanner.tools import tool_to_dict
from agent_guard.security.audit import AuditLogger

log = logging.getLogger("agentguard.proxy")


def _text_of(result: types.CallToolResult) -> str:
    parts: list[str] = []
    for block in result.content:
        if isinstance(block, types.TextContent):
            parts.append(block.text)
        elif isinstance(block, types.EmbeddedResource):
            res = block.resource
            text = getattr(res, "text", None)
            if text:
                parts.append(text)
    if result.structuredContent:
        import json

        parts.append(json.dumps(result.structuredContent, ensure_ascii=False))
    return "\n".join(parts)


def _error(message: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=message)], isError=True)


async def _list_upstream_tools(session: ClientSession) -> list[types.Tool]:
    tools: list[types.Tool] = []
    cursor: str | None = None
    while True:
        result = await session.list_tools(cursor) if cursor else await session.list_tools()
        tools += list(result.tools)
        cursor = result.nextCursor
        if not cursor:
            return tools


def build_proxy_server(engine: ProxyEngine, upstream: ClientSession) -> Server:
    server: Server = Server(
        "agentguard-proxy",
        instructions="Tool calls are policy-checked and audited by Agent Guard.",
    )

    @server.list_tools()
    async def _list_tools() -> list[types.Tool]:
        tools = await _list_upstream_tools(upstream)
        by_name = {t.name: t for t in tools}
        kept = engine.inspect_tools([tool_to_dict(t) for t in tools])
        for finding in engine.list_findings:
            if finding.severity in ("high", "critical"):
                print(f"[agentguard] {finding.severity.upper()} {finding.rule_id} {finding.location}: {finding.title}", file=sys.stderr)
        # 代理可能改写结果（加警示 / 拦截），改写后的内容无法满足上游声明的 outputSchema，
        # 客户端会因此拒绝整个结果，所以不向客户端暴露 outputSchema。
        return [
            by_name[t["name"]].model_copy(update={"outputSchema": None})
            for t in kept
            if t["name"] in by_name
        ]

    @server.call_tool(validate_input=False)
    async def _call_tool(name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        decision = await anyio.to_thread.run_sync(engine.decide, name, arguments)
        if not decision.allowed:
            return _error(f"[agentguard 已拦截] code={decision.code} {decision.reason}")
        if decision.would_deny:
            print(f"[agentguard monitor] 本应拦截 {name}: {decision.reason}", file=sys.stderr)
        try:
            result = await upstream.call_tool(name, arguments)
        except Exception as exc:  # 上游崩溃 / 超时：对客户端表现为普通工具错误
            engine._log(name, arguments, "error", "upstream_error", str(exc))
            return _error(f"[agentguard] 上游调用失败: {exc}")
        text = _text_of(result)
        processed, findings = engine.process_result(name, arguments, text)
        if processed == text:
            return result
        # 结果被改写（加警示 / 拦截）：用单个文本块替换，丢弃 structuredContent 以免绕过
        blocked = processed.startswith("[agentguard 已拦截")
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=processed)],
            isError=True if blocked else bool(result.isError),
        )

    return server


async def run_proxy(
    policy: ProxyPolicy,
    command: str,
    args: list[str],
    *,
    env: dict[str, str] | None = None,
    session_id: str | None = None,
) -> None:
    audit = AuditLogger(Path(policy.audit_log))
    engine = ProxyEngine(policy, audit=audit, session_id=session_id)
    params = StdioServerParameters(command=command, args=args, env=env)
    async with stdio_client(params) as (up_read, up_write):
        async with ClientSession(up_read, up_write, read_timeout_seconds=timedelta(seconds=120)) as upstream:
            await upstream.initialize()
            server = build_proxy_server(engine, upstream)
            async with stdio_server() as (read, write):
                await server.run(read, write, server.create_initialization_options())
