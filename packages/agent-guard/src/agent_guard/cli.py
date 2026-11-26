"""``agentguard`` 命令行入口。

    agentguard scan --config ~/.cursor/mcp.json --static      # 不执行任何命令，只审计配置
    agentguard scan --config ~/.cursor/mcp.json               # 启动各服务器，取回 tools/list 并扫描
    agentguard scan -- npx -y @scope/some-mcp@1.2.3           # 扫描单个服务器
    agentguard scan --tools-json tools.json                   # 扫描已保存的 tools/list
    agentguard pin --out agentguard.lock.json -- <server cmd> # 固定工具定义（rug-pull 检测）
    agentguard verify --lock agentguard.lock.json -- <cmd>
    agentguard proxy --policy policy.yaml -- <server cmd>     # 作为 MCP 代理运行
    agentguard audit-verify logs/audit.jsonl                  # 校验审计日志哈希链
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from agent_guard.scanner import (
    SEVERITY_ORDER,
    Finding,
    filter_findings,
    load_lock,
    max_severity,
    scan_config,
    scan_cross_server,
    scan_tools,
    to_json,
    to_sarif,
    to_text,
    verify_lock,
    write_lock,
)

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def _split_command(argv: list[str]) -> tuple[list[str], list[str]]:
    if "--" in argv:
        i = argv.index("--")
        return argv[:i], argv[i + 1 :]
    return argv, []


def _fetch(command: str, args: list[str], env: dict[str, str] | None = None, timeout: float = 30.0):
    from agent_guard.scanner.live import fetch_tools_stdio_sync

    return fetch_tools_stdio_sync(command, args, env, timeout=timeout)


def _collect_servers(ns: argparse.Namespace, cmd: list[str]) -> tuple[dict[str, list[dict[str, Any]]], list[Finding]]:
    """返回 {server: tools} 与采集过程中的 findings（配置审计 / 连接失败）。"""
    servers: dict[str, list[dict[str, Any]]] = {}
    findings: list[Finding] = []
    if getattr(ns, "tools_json", None):
        data = json.loads(Path(ns.tools_json).read_text(encoding="utf-8"))
        if isinstance(data, dict) and "tools" in data:
            servers["tools-json"] = data["tools"]
        elif isinstance(data, dict) and all(isinstance(v, list) for v in data.values()):
            servers.update(data)
        else:
            servers["tools-json"] = data
    if getattr(ns, "config", None):
        cfg_servers, cfg_findings = scan_config(Path(ns.config))
        findings += cfg_findings
        if not getattr(ns, "static", False):
            for name, cfg in cfg_servers.items():
                if not isinstance(cfg, dict) or not cfg.get("command"):
                    continue
                try:
                    servers[name] = _fetch(cfg["command"], list(cfg.get("args") or []), cfg.get("env"), ns.timeout)
                except Exception as exc:  # noqa: BLE001 - 连接失败不应中断其余服务器的扫描
                    findings.append(Finding("AGC009", "info", "无法连接服务器取回工具列表", str(exc)[:200], f"config:{name}"))
    if cmd:
        try:
            servers["cli"] = _fetch(cmd[0], cmd[1:], None, ns.timeout)
        except Exception as exc:  # noqa: BLE001
            print(f"无法连接服务器: {exc}", file=sys.stderr)
            raise SystemExit(EXIT_ERROR)
    return servers, findings


def cmd_scan(ns: argparse.Namespace, cmd: list[str]) -> int:
    if not (ns.config or ns.tools_json or cmd):
        print("需要 --config、--tools-json 或 `-- <server command>`", file=sys.stderr)
        return EXIT_ERROR
    servers, findings = _collect_servers(ns, cmd)
    for name, tools in servers.items():
        findings += scan_tools(name, tools)
    if len(servers) > 1:
        findings += scan_cross_server(servers)
    if ns.lock:
        lock = load_lock(Path(ns.lock))
        for name, tools in servers.items():
            lock_findings, _ = verify_lock(lock, name, tools)
            findings += lock_findings
    findings = filter_findings(findings, ns.min_severity)
    artifact = ns.config or ns.tools_json or "mcp-server"
    if ns.format == "json":
        out = to_json(findings, servers={k: len(v) for k, v in servers.items()})
    elif ns.format == "sarif":
        out = to_sarif(findings, artifact=str(artifact))
    else:
        total = sum(len(v) for v in servers.values())
        out = to_text(findings, color=sys.stdout.isatty() and not ns.output, summary_of=f"已扫描 {len(servers)} 个服务器 / {total} 个工具")
    if ns.output:
        Path(ns.output).write_text(out + "\n", encoding="utf-8")
        print(f"已写入 {ns.output}（{len(findings)} 项）", file=sys.stderr)
    else:
        print(out)
    if ns.fail_on != "never" and findings and SEVERITY_ORDER[max_severity(findings)] >= SEVERITY_ORDER[ns.fail_on]:
        return EXIT_FINDINGS
    return EXIT_OK


def cmd_pin(ns: argparse.Namespace, cmd: list[str]) -> int:
    servers, _ = _collect_servers(ns, cmd)
    if not servers:
        print("没有可固定的服务器", file=sys.stderr)
        return EXIT_ERROR
    if "cli" in servers and ns.name:
        servers[ns.name] = servers.pop("cli")
    write_lock(Path(ns.out), servers)
    print(f"已固定 {len(servers)} 个服务器 / {sum(len(v) for v in servers.values())} 个工具 -> {ns.out}")
    print("请先人工审阅工具描述，再把锁文件提交到版本库。")
    return EXIT_OK


def cmd_verify(ns: argparse.Namespace, cmd: list[str]) -> int:
    servers, _ = _collect_servers(ns, cmd)
    lock = load_lock(Path(ns.lock))
    if "cli" in servers and ns.name:
        servers[ns.name] = servers.pop("cli")
    findings: list[Finding] = []
    for name, tools in servers.items():
        lock_findings, _ = verify_lock(lock, name, tools)
        findings += lock_findings
    findings = filter_findings(findings, "medium")
    print(to_text(findings, summary_of="锁文件一致"))
    return EXIT_FINDINGS if findings else EXIT_OK


def cmd_proxy(ns: argparse.Namespace, cmd: list[str]) -> int:
    if not cmd:
        print("用法: agentguard proxy [--policy FILE] -- <上游服务器命令>", file=sys.stderr)
        return EXIT_ERROR
    from agent_guard.proxy import ProxyPolicy
    from agent_guard.proxy.server import run_proxy

    policy = ProxyPolicy.load(ns.policy)
    if ns.monitor:
        policy.mode = "monitor"
    if ns.audit_log:
        policy.audit_log = ns.audit_log
    if ns.lock:
        policy.lockfile = ns.lock
    if ns.server_name:
        policy.server_name = ns.server_name
    try:
        asyncio.run(run_proxy(policy, cmd[0], cmd[1:]))
    except KeyboardInterrupt:
        pass
    return EXIT_OK


def cmd_audit_verify(ns: argparse.Namespace, cmd: list[str]) -> int:
    from agent_guard.security import verify_audit_log

    ok, message = verify_audit_log(Path(ns.log))
    print(("OK  " if ok else "FAIL ") + message)
    return EXIT_OK if ok else EXIT_FINDINGS


def cmd_policy_suggest(ns: argparse.Namespace, cmd: list[str]) -> int:
    from agent_guard.policy_suggest import render, suggest_policy

    policy, stats = suggest_policy(Path(ns.log), min_calls=ns.min_calls)
    text = render(policy, stats)
    if ns.output:
        Path(ns.output).write_text(text, encoding="utf-8")
        print(f"已写入 {ns.output}：{len(stats['learned_tools'])} 个工具", file=sys.stderr)
    else:
        print(text)
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agentguard", description="MCP / Agent 工具调用安全：扫描、代理、审计")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_source(p: argparse.ArgumentParser) -> None:
        p.add_argument("--config", help="MCP 客户端配置（含 mcpServers 的 JSON）")
        p.add_argument("--tools-json", help="已保存的 tools/list 结果（JSON）")
        p.add_argument("--timeout", type=float, default=30.0, help="连接服务器的超时秒数")

    p = sub.add_parser("scan", help="扫描 MCP 配置 / 工具定义")
    add_source(p)
    p.add_argument("--static", action="store_true", help="只做配置静态审计，不启动任何服务器命令")
    p.add_argument("--lock", help="同时对比锁文件（rug-pull 检测）")
    p.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    p.add_argument("--output", "-o")
    p.add_argument("--min-severity", choices=list(SEVERITY_ORDER), default="low")
    p.add_argument("--fail-on", choices=["never", *SEVERITY_ORDER], default="high", help="达到该级别时返回退出码 1（CI 门禁）")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("pin", help="固定当前工具定义，生成锁文件")
    add_source(p)
    p.add_argument("--out", default="agentguard.lock.json")
    p.add_argument("--name", help="单服务器模式下写入锁文件的服务器名（需与代理的 server_name 一致）")
    p.add_argument("--static", action="store_true")
    p.set_defaults(func=cmd_pin)

    p = sub.add_parser("verify", help="对比锁文件，检测工具定义是否被篡改")
    add_source(p)
    p.add_argument("--lock", required=True)
    p.add_argument("--name")
    p.add_argument("--static", action="store_true")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("proxy", help="作为 MCP 代理运行（-- 之后是上游服务器命令）")
    p.add_argument("--policy", help="策略文件，默认使用内置策略")
    p.add_argument("--monitor", action="store_true", help="只记录不拦截（覆盖策略里的 mode）")
    p.add_argument("--audit-log")
    p.add_argument("--lock", help="锁文件，启用 rug-pull 检测")
    p.add_argument("--server-name", help="锁文件中的服务器名")
    p.set_defaults(func=cmd_proxy)

    p = sub.add_parser("policy-suggest", help="从审计日志生成最小权限策略草稿")
    p.add_argument("log")
    p.add_argument("--output", "-o")
    p.add_argument("--min-calls", type=int, default=1)
    p.set_defaults(func=cmd_policy_suggest)

    p = sub.add_parser("audit-verify", help="校验审计日志哈希链")
    p.add_argument("log")
    p.set_defaults(func=cmd_audit_verify)
    return parser


def main(argv: list[str] | None = None) -> int:
    from agent_guard.console import ensure_utf8_console

    ensure_utf8_console()
    argv = list(sys.argv[1:] if argv is None else argv)
    own, cmd = _split_command(argv)
    ns = build_parser().parse_args(own)
    return ns.func(ns, cmd)


if __name__ == "__main__":
    raise SystemExit(main())
