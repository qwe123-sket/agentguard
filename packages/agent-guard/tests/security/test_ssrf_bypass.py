"""SSRF 绕过回归：这些写法都曾能绕过"字符串黑名单"式的 host 校验。"""

from __future__ import annotations

import http.server
import threading

import pytest

from agent_guard.sandbox import SandboxError, api_client
from agent_guard.security.netguard import (
    NetworkPolicy,
    NetworkPolicyError,
    build_guarded_client,
    check_url,
    parse_ip_literal,
)

from .conftest import fake_resolver

POLICY = NetworkPolicy(deny_hosts=frozenset({"127.0.0.1", "localhost", "169.254.169.254"}))

_NET = {"host_denied", "private_network_denied"}


def _code_ok(expected: str, got: str) -> bool:
    """归一化后命中显式 deny_hosts（host_denied）与命中非公网判断（private_network_denied）都是正确拦截。"""
    if expected in _NET:
        return got in _NET
    return expected == got


BLOCKED = [
    # inet_aton 兼容写法
    ("http://127.1/", "private_network_denied"),
    ("http://2130706433/", "private_network_denied"),
    ("http://0x7f000001/", "private_network_denied"),
    ("http://0177.0.0.1/", "private_network_denied"),
    ("http://0/", "private_network_denied"),
    ("http://0x7f.1/", "private_network_denied"),
    # 回环 / 元数据 / 链路本地
    ("http://127.0.0.1/", "host_denied"),
    ("http://localhost/", "host_denied"),
    ("http://LOCALHOST/", "host_denied"),
    ("http://localhost./", "host_denied"),
    ("http://169.254.169.254/latest/meta-data/", "host_denied"),
    ("http://metadata.google.internal/", "host_denied"),
    # IPv6 变形
    ("http://[::1]/", "private_network_denied"),
    ("http://[::ffff:127.0.0.1]/", "private_network_denied"),
    ("http://[::ffff:7f00:1]/", "private_network_denied"),
    ("http://[64:ff9b::7f00:1]/", "private_network_denied"),
    ("http://[fe80::1]/", "private_network_denied"),
    ("http://[fc00::1]/", "private_network_denied"),
    # 非公网但不是 RFC1918 的段
    ("http://100.64.0.1/", "private_network_denied"),
    ("http://192.0.0.1/", "private_network_denied"),
    ("http://10.0.0.8/", "private_network_denied"),
    ("http://172.16.5.4/", "private_network_denied"),
    ("http://192.168.0.1/", "private_network_denied"),
    # DNS：公网域名解析到内网
    ("http://127.0.0.1.nip.io/", "private_network_denied"),
    ("http://localtest.me/", "private_network_denied"),
    ("http://rebind.attacker.test/", "private_network_denied"),
    ("http://metadata.attacker.test/", "private_network_denied"),
    ("http://dual.attacker.test/", "private_network_denied"),  # 任一结果为内网即拒绝
    ("http://v6.attacker.test/", "private_network_denied"),
    ("http://nonexistent.attacker.test/", "dns_unresolvable"),
    # URL 解析歧义
    ("http://user@127.0.0.1/", "url_credentials_denied"),
    ("http://example.com@127.0.0.1/", "url_credentials_denied"),
    ("http://127.0.0.1\\@example.com/", "url_invalid"),
    ("http://exa mple.com/", "url_invalid"),
    ("http://example.com/\r\nHost: evil", "url_invalid"),
    # scheme
    ("file:///etc/passwd", "scheme_denied"),
    ("gopher://example.com/", "scheme_denied"),
    ("ftp://example.com/", "scheme_denied"),
    ("http://", "url_invalid"),
]

ALLOWED = [
    "http://example.com/",
    "https://example.com:8443/path?q=1",
]


@pytest.mark.parametrize("url,code", BLOCKED)
def test_blocked(url, code):
    with pytest.raises(NetworkPolicyError) as exc:
        check_url(url, POLICY, resolver=fake_resolver)
    assert _code_ok(code, exc.value.code), f"{url} -> {exc.value.code}"


@pytest.mark.parametrize("url", ALLOWED)
def test_public_urls_allowed(url):
    check_url(url, POLICY, resolver=fake_resolver)


@pytest.mark.parametrize("url,code", BLOCKED)
def test_guard_blocks_before_execution(make_guard, url, code):
    guard = make_guard("operator")
    decision = guard.preflight("http_get", {"url": url})
    assert not decision.allowed
    assert _code_ok(code, decision.reason_code)


def test_legacy_ip_parser():
    assert str(parse_ip_literal("127.1")) == "127.0.0.1"
    assert str(parse_ip_literal("0x7f000001")) == "127.0.0.1"
    assert str(parse_ip_literal("2130706433")) == "127.0.0.1"
    assert str(parse_ip_literal("0177.0.0.1")) == "127.0.0.1"
    assert parse_ip_literal("example.com") is None
    assert parse_ip_literal("1.2.3.4.5") is None
    assert parse_ip_literal("256.1.1.1") is None


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"internal-secret")

    def log_message(self, *args):
        pass


@pytest.fixture
def local_server():
    server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()


def test_sandbox_layer_rejects_even_if_gate_is_bypassed(local_server):
    """直接调用沙箱函数（绕过 Gate）也不能访问内网服务。"""
    for host in ("127.0.0.1", "127.1", "2130706433", "[::1]"):
        with pytest.raises(SandboxError) as exc:
            api_client.http_get(f"http://{host}:{local_server}/")
        assert "private_network_denied" in str(exc.value) or "host_denied" in str(exc.value)


def test_connect_time_pinning_blocks_dns_rebinding(local_server):
    """校验时返回公网 IP、连接时返回回环 IP（DNS rebinding）：连接层必须再次拦截。"""
    answers = iter([["93.184.216.34"], ["127.0.0.1"]])

    def rebinding_resolver(host, port):
        return next(answers)

    policy = NetworkPolicy()
    url = f"http://rebind.example:{local_server}/"
    check_url(url, policy, resolver=rebinding_resolver)  # 第一次解析：公网，通过
    with pytest.raises(Exception) as exc:
        with build_guarded_client(policy, resolver=rebinding_resolver) as client:
            client.get(url)  # 第二次解析：回环
    assert "private_network_denied" in str(exc.value) or isinstance(exc.value, NetworkPolicyError)


def test_guarded_client_can_reach_allowed_target(local_server):
    """放开私网限制后，固定 IP 的客户端本身应当可用（排除"全部拒绝"的假阳性）。"""
    policy = NetworkPolicy(deny_private_networks=False, deny_host_suffixes=())
    with build_guarded_client(policy, resolver=lambda h, p: ["127.0.0.1"]) as client:
        response = client.get(f"http://anything.test:{local_server}/")
    assert response.status_code == 200
    assert response.content == b"internal-secret"

