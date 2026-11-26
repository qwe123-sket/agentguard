"""SSRF 防护：IP 归一化、解析后校验、连接期固定 IP。

常见的"字符串黑名单"做法（``host in {"127.0.0.1", "localhost"}``）会被下列写法绕过：

* ``127.1`` / ``2130706433`` / ``0x7f000001`` / ``0177.0.0.1``（inet_aton 兼容写法）
* ``localhost.``（FQDN 末尾点）、``127.0.0.1.nip.io``（解析到回环的公网域名）
* ``[::ffff:127.0.0.1]``（IPv4-mapped IPv6）、``64:ff9b::7f00:1``（NAT64）
* ``100.64.0.0/10``（运营商 NAT，``is_private`` 为 False 但并非公网）
* DNS rebinding：校验时解析到公网地址，连接时解析到内网地址

本模块的做法：

1. 在 **校验层** 把 host 归一化后判断，并解析 DNS，所有结果都必须是全球可路由地址；
2. 在 **连接层** 用自定义 ``httpcore`` 网络后端：解析、校验、再直接用校验过的 IP 建连
   （TLS SNI / Host 头仍使用原域名），校验与连接之间不存在第二次解析窗口。
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from typing import Callable, Iterable
from urllib.parse import urlsplit

import httpcore
import httpx

from agent_guard.security.errors import PolicyViolation

Resolver = Callable[[str, int], list[str]]

DEFAULT_DENY_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".lan",
    ".home.arpa",
    ".intranet",
    ".corp",
)

_NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")


class NetworkPolicyError(PolicyViolation):
    """网络策略拒绝（reason code 稳定，便于审计与回归）。"""


@dataclass(frozen=True)
class NetworkPolicy:
    allow_schemes: tuple[str, ...] = ("http", "https")
    deny_hosts: frozenset[str] = frozenset()
    deny_host_suffixes: tuple[str, ...] = DEFAULT_DENY_SUFFIXES
    deny_private_networks: bool = True
    resolve_dns: bool = True

    @classmethod
    def from_rule(cls, rule: dict | None) -> "NetworkPolicy":
        rule = rule or {}
        suffixes = rule.get("deny_host_suffixes")
        return cls(
            allow_schemes=tuple(rule.get("allow_schemes") or ("http", "https")),
            deny_hosts=frozenset(normalize_hostname(h) for h in rule.get("deny_hosts", [])),
            deny_host_suffixes=tuple(suffixes) if suffixes is not None else DEFAULT_DENY_SUFFIXES,
            deny_private_networks=bool(rule.get("deny_private_networks", True)),
            resolve_dns=bool(rule.get("resolve_dns", True)),
        )


def normalize_hostname(host: str) -> str:
    host = host.strip().strip("[]").lower()
    host = host.split("%", 1)[0]  # IPv6 zone id
    host = host.rstrip(".")
    return host


def _parse_legacy_number(token: str) -> int | None:
    try:
        if token.lower().startswith("0x"):
            return int(token, 16)
        if len(token) > 1 and token.startswith("0") and token.isdigit():
            return int(token, 8)
        if token.isdigit():
            return int(token, 10)
    except ValueError:
        return None
    return None


def parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """把 host 解析为 IP；识别 inet_aton 的缩写 / 十进制 / 十六进制 / 八进制写法。"""
    host = normalize_hostname(host)
    if not host:
        return None
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    if ":" in host:
        return None
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    numbers = [_parse_legacy_number(p) for p in parts]
    if any(n is None for n in numbers):
        return None
    *head, last = numbers  # type: ignore[misc]
    if any(n > 255 for n in head):
        return None
    if last >= 256 ** (4 - len(head)):
        return None
    value = 0
    for n in head:
        value = (value << 8) | n
    value = (value << (8 * (4 - len(head)))) | last
    return ipaddress.IPv4Address(value)


def _unwrap(ip: ipaddress.IPv4Address | ipaddress.IPv6Address):
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        if ip in _NAT64_PREFIX:
            return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if ip.sixtofour is not None:
            return ip.sixtofour
    return ip


def is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    ip = _unwrap(ip)
    return bool(ip.is_global and not ip.is_multicast)


def system_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    seen: list[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in seen:
            seen.append(addr)
    return seen


def check_host(
    host: str,
    policy: NetworkPolicy,
    *,
    port: int = 80,
    resolver: Resolver | None = None,
    resolve: bool | None = None,
) -> list[str]:
    """校验 host 并返回可用于建连的、已校验的 IP 列表。"""
    name = normalize_hostname(host)
    if not name:
        raise NetworkPolicyError("url_invalid", "URL 缺少 host")
    if name in policy.deny_hosts:
        raise NetworkPolicyError("host_denied", f"URL host 被拒绝: {host}")
    for suffix in policy.deny_host_suffixes:
        if name == suffix.lstrip(".") or name.endswith(suffix):
            raise NetworkPolicyError("host_denied", f"URL host 后缀被拒绝: {host}")

    literal = parse_ip_literal(name)
    if literal is not None:
        unwrapped = _unwrap(literal)
        if str(unwrapped) in policy.deny_hosts or str(literal) in policy.deny_hosts:
            raise NetworkPolicyError("host_denied", f"URL host 被拒绝: {host}")
        if policy.deny_private_networks and not is_public_ip(literal):
            raise NetworkPolicyError(
                "private_network_denied", f"URL 指向非公网地址: {host}"
            )
        return [str(literal)]

    do_resolve = policy.resolve_dns if resolve is None else resolve
    if not do_resolve:
        return []
    try:
        addresses = (resolver or system_resolver)(name, port)
    except OSError as exc:
        raise NetworkPolicyError("dns_unresolvable", f"DNS 解析失败: {host} ({exc})")
    if not addresses:
        raise NetworkPolicyError("dns_unresolvable", f"DNS 无结果: {host}")
    validated: list[str] = []
    for addr in addresses:
        try:
            ip = ipaddress.ip_address(addr.split("%", 1)[0])
        except ValueError:
            raise NetworkPolicyError("dns_unresolvable", f"DNS 返回非法地址: {addr}")
        if str(_unwrap(ip)) in policy.deny_hosts:
            raise NetworkPolicyError("host_denied", f"解析结果被拒绝: {host} -> {addr}")
        if policy.deny_private_networks and not is_public_ip(ip):
            raise NetworkPolicyError(
                "private_network_denied", f"{host} 解析到非公网地址 {addr}"
            )
        validated.append(str(ip))
    return validated


def check_url(
    url: str,
    policy: NetworkPolicy,
    *,
    resolver: Resolver | None = None,
) -> None:
    """URL 级校验：scheme、解析歧义字符、凭据、host / IP / DNS。"""
    if not isinstance(url, str) or not url:
        raise NetworkPolicyError("url_invalid", "URL 为空或类型错误")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F or ch == "\\" for ch in url):
        raise NetworkPolicyError("url_invalid", "URL 含空白、控制字符或反斜杠")
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise NetworkPolicyError("url_invalid", f"URL 无法解析: {exc}")
    if policy.allow_schemes and parts.scheme.lower() not in policy.allow_schemes:
        raise NetworkPolicyError("scheme_denied", f"URL 协议不允许: {parts.scheme}")
    if "@" in parts.netloc:
        raise NetworkPolicyError(
            "url_credentials_denied", "URL 不允许携带 userinfo（常用于 host 混淆）"
        )
    if not host:
        raise NetworkPolicyError("url_invalid", "URL 缺少 host")
    default_port = 443 if parts.scheme.lower() == "https" else 80
    check_host(host, policy, port=port or default_port, resolver=resolver)


class _GuardedBackend(httpcore.SyncBackend):
    """解析 -> 校验 -> 用校验过的 IP 建连；SNI 与 Host 仍保持原域名。"""

    def __init__(self, policy: NetworkPolicy, resolver: Resolver | None = None):
        super().__init__()
        self._policy = policy
        self._resolver = resolver

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        ips = check_host(host, self._policy, port=port, resolver=self._resolver, resolve=True)
        last_exc: Exception | None = None
        for ip in ips:
            try:
                return super().connect_tcp(
                    ip,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except httpcore.ConnectError as exc:
                last_exc = exc
        raise last_exc or httpcore.ConnectError(f"无法连接 {host}")


def build_guarded_client(
    policy: NetworkPolicy | None = None,
    *,
    timeout: float = 10.0,
    resolver: Resolver | None = None,
) -> httpx.Client:
    """返回强制经过网络策略的 httpx.Client：不跟随重定向、不读取代理环境变量。"""
    policy = policy or NetworkPolicy()
    transport = httpx.HTTPTransport()
    pool = getattr(transport, "_pool", None)
    if pool is None or not hasattr(pool, "_network_backend"):
        # 依赖版本变化时必须失败关闭，而不是悄悄退回未保护的客户端。
        raise RuntimeError("当前 httpx/httpcore 版本不支持 IP 固定，拒绝创建不安全客户端")
    pool._network_backend = _GuardedBackend(policy, resolver)
    return httpx.Client(
        transport=transport,
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
    )
