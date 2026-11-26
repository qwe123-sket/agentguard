"""启动（或连接）MCP 服务器并取回 ``tools/list``。

注意：``scan`` 会 **运行** 配置里的服务器命令来获取工具定义。对不信任的配置，
请先用 ``agentguard scan --config x.json --static`` 做不执行任何命令的静态审计，
或在容器 / 虚拟机里执行。
"""

from __future__ import annotations

import asyncio
import os
from datetime import timedelta
from typing import Any

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from agent_guard.scanner.tools import tool_to_dict


async def _list_all_tools(session: ClientSession) -> list[dict[str, Any]]:
    tools: list[dict[str, Any]] = []
    cursor = None
    while True:
        result = await session.list_tools(cursor) if cursor else await session.list_tools()
        tools += [tool_to_dict(t) for t in result.tools]
        cursor = getattr(result, "nextCursor", None)
        if not cursor:
            return tools


async def fetch_tools_stdio(
    command: str,
    args: list[str] | None = None,
    env: dict[str, str] | None = None,
    *,
    timeout: float = 30.0,
) -> list[dict[str, Any]]:
    merged_env = {**os.environ, **(env or {})} if env else None
    params = StdioServerParameters(command=command, args=list(args or []), env=merged_env)

    async def _run() -> list[dict[str, Any]]:
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=timedelta(seconds=timeout)) as session:
                await session.initialize()
                return await _list_all_tools(session)

    return await asyncio.wait_for(_run(), timeout=timeout + 5)


def fetch_tools_stdio_sync(command: str, args: list[str] | None = None, env: dict[str, str] | None = None, *, timeout: float = 30.0):
    return asyncio.run(fetch_tools_stdio(command, args, env, timeout=timeout))
