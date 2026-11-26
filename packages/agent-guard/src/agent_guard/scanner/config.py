"""MCP 客户端配置（Claude Desktop / Cursor / VS Code 的 ``mcpServers``）静态审计。

不启动任何服务器：只看"这份配置会让机器运行什么"。重点是供应链与权限面：
未固定版本的 ``npx -y``、``curl | sh``、明文密钥、明文 HTTP 远端、根目录挂载等。
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from agent_guard.scanner.rules import Finding

_SECRET_VALUE = re.compile(
    r"(sk-[A-Za-z0-9_\-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9\-]{10,}|"
    r"AIza[0-9A-Za-z_\-]{30,}|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})"
)
_SECRET_KEY = re.compile(r"(?i)(api[_-]?key|secret|token|password|passwd|authorization)")
_PIPE_TO_SHELL = re.compile(r"(curl|wget)[^|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\$\(\s*(curl|wget)\b", re.IGNORECASE)
_SHELL_WRAPPERS = {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
_DANGEROUS_FLAGS = re.compile(
    r"--(dangerously[\w\-]*|no-sandbox|allow-all|disable-security|insecure|unsafe[\w\-]*|trust-all)\b"
)
_BROAD_ROOTS = {"/", "~", "$HOME", "%USERPROFILE%", "c:\\", "c:/", "\\"}
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


def _pinned(spec: str, runner: str) -> bool:
    spec = spec.strip()
    if runner in ("npx", "bunx", "pnpm dlx"):
        # @scope/pkg@1.2.3 或 pkg@1.2.3；只有 @latest / 无版本都算未固定
        body = spec[1:] if spec.startswith("@") else spec
        if "@" not in body:
            return False
        version = body.rsplit("@", 1)[1]
        return bool(re.match(r"^v?\d+\.\d+", version))
    if runner in ("uvx", "pipx"):
        return bool(re.search(r"(==|@)\s*\d+\.\d+", spec))
    return True


def _server_findings(name: str, cfg: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    loc = f"config:{name}"
    command = str(cfg.get("command") or "")
    args = [str(a) for a in cfg.get("args") or []]
    base = Path(command.replace("\\", "/")).name.lower() if command else ""
    base_noext = re.sub(r"\.(exe|cmd|bat)$", "", base)
    joined = " ".join([command, *args])

    # 供应链：未固定版本
    runner = None
    pkg = None
    if base_noext in ("npx", "bunx"):
        runner = base_noext
        pkg = next((a for a in args if not a.startswith("-")), None)
    elif base_noext in ("uvx", "pipx"):
        runner = base_noext
        pkg = next((a for a in args if not a.startswith("-") and a != "run"), None)
    if runner and pkg and not _pinned(pkg, runner):
        findings.append(
            Finding(
                "AGC001",
                "medium",
                "MCP 服务器包未固定版本",
                f"`{runner} {pkg}` 每次启动都可能拉取最新版；包被接管或发布恶意更新（rug-pull）后会直接执行。"
                "请固定到具体版本，并配合 `agentguard pin` 锁定工具定义",
                loc,
                joined[:120],
            )
        )

    if _PIPE_TO_SHELL.search(joined):
        findings.append(
            Finding("AGC002", "critical", "配置通过 curl | sh 执行远程脚本", "每次启动都会执行网络上的任意代码", loc, joined[:120])
        )
    if base_noext in {Path(w).stem for w in _SHELL_WRAPPERS} and any(a in ("-c", "/c", "-Command", "-command") for a in args):
        findings.append(
            Finding("AGC006", "medium", "通过 shell -c 启动服务器", "命令字符串经过 shell 解析，参数拼接存在注入面；建议直接指定可执行文件与参数数组", loc, joined[:120])
        )
    flag = _DANGEROUS_FLAGS.search(joined)
    if flag:
        findings.append(
            Finding("AGC007", "medium", "使用了关闭安全检查的启动参数", f"参数 {flag.group(0)} 会削弱服务器自带的保护", loc, flag.group(0))
        )

    # 容器逃逸面
    if base_noext == "docker" and "run" in args:
        risky = [
            a for a in args if a in ("--privileged", "--network=host", "--net=host", "--pid=host", "--cap-add=ALL")
        ]
        for i, a in enumerate(args):
            if a in ("-v", "--volume") and i + 1 < len(args):
                src = args[i + 1].split(":", 1)[0]
                if src in ("/", "C:\\", "C:/") or src.rstrip("/\\") in ("/var/run/docker.sock",):
                    risky.append(f"-v {args[i + 1]}")
            if a == "--network" and i + 1 < len(args) and args[i + 1] == "host":
                risky.append("--network host")
        if risky:
            findings.append(
                Finding("AGC008", "high", "docker 运行参数削弱隔离", f"发现 {', '.join(risky)}", loc, joined[:120])
            )

    # 根目录 / 家目录级文件访问
    if "filesystem" in joined.lower() or "server-filesystem" in joined:
        for a in args:
            if a in _BROAD_ROOTS or a.lower().rstrip("/\\") in {"c:", "/users", "/home"}:
                findings.append(
                    Finding("AGC005", "high", "文件系统服务器挂载了过宽的根目录", f"允许目录 `{a}` 让 Agent 可读取密钥、浏览器数据与其他项目", loc, a)
                )

    # 密钥
    env = cfg.get("env") or {}
    headers = cfg.get("headers") or {}
    for source, mapping in (("env", env), ("headers", headers)):
        for key, value in mapping.items():
            value = str(value)
            if _SECRET_VALUE.search(value) or (
                _SECRET_KEY.search(key) and value and not value.startswith(("${", "$", "<", "%")) and len(value) >= 16
            ):
                findings.append(
                    Finding(
                        "AGC003",
                        "high",
                        "配置中包含明文凭据",
                        f"{source}.{key} 看起来是硬编码密钥；该文件常被同步、截图或被恶意工具读取。"
                        "请改用环境变量引用或系统密钥链",
                        loc,
                        f"{key}=<{len(value)} chars>",
                    )
                )

    # 远端服务器
    url = cfg.get("url") or cfg.get("serverUrl")
    if url:
        parts = urlsplit(str(url))
        host = (parts.hostname or "").lower()
        if parts.scheme == "http" and host not in _LOCAL_HOSTS:
            findings.append(
                Finding("AGC004", "high", "远端 MCP 服务器使用明文 HTTP", "工具调用与返回值（含凭据）可被网络中间人读取或篡改", loc, str(url)[:120])
            )
        if not headers and host not in _LOCAL_HOSTS:
            findings.append(
                Finding("AGC004", "low", "远端 MCP 服务器未配置认证头", "确认该服务器通过其他方式（OAuth / mTLS）认证", loc, str(url)[:120])
            )
    return findings


def extract_servers(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    for key in ("mcpServers", "servers", "mcp_servers"):
        if isinstance(data.get(key), dict):
            return data[key]
    if isinstance(data.get("mcp"), dict):
        return extract_servers(data["mcp"])
    return {}


def scan_config(path: Path) -> tuple[dict[str, dict[str, Any]], list[Finding]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    servers = extract_servers(data)
    findings: list[Finding] = []
    if not servers:
        findings.append(Finding("AGC000", "info", "未在配置中找到 mcpServers", f"{path}", str(path)))
    for name, cfg in servers.items():
        if isinstance(cfg, dict):
            findings += _server_findings(name, cfg)
    return servers, findings
