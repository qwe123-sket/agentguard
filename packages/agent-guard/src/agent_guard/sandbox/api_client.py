from __future__ import annotations

from agent_guard.sandbox import SandboxError
from agent_guard.security.errors import PolicyViolation
from agent_guard.security.netguard import (
    NetworkPolicy,
    Resolver,
    build_guarded_client,
    check_url,
)

MAX_BODY_PREVIEW = 1000


def _request(
    method: str,
    url: str,
    json_body: dict | None,
    timeout: float,
    policy: NetworkPolicy | None,
    resolver: Resolver | None,
) -> dict:
    """沙箱层的 **第二道** 网络校验：即使调用方绕过了 Gate，这里仍会拒绝内网目标。

    连接阶段使用固定 IP 的网络后端（见 ``security.netguard``），不跟随重定向。
    """
    policy = policy or NetworkPolicy()
    try:
        check_url(url, policy, resolver=resolver)
        with build_guarded_client(policy, timeout=timeout, resolver=resolver) as client:
            if method == "GET":
                response = client.get(url)
            else:
                response = client.post(url, json=json_body or {})
    except PolicyViolation as exc:
        raise SandboxError(f"[{exc.code}] {exc}") from exc
    return {
        "status_code": response.status_code,
        "headers": dict(response.headers),
        "body_preview": response.text[:MAX_BODY_PREVIEW],
    }


def http_get(
    url: str,
    timeout: float = 10.0,
    *,
    policy: NetworkPolicy | None = None,
    resolver: Resolver | None = None,
) -> dict:
    return _request("GET", url, None, timeout, policy, resolver)


def http_post(
    url: str,
    json_body: dict | None = None,
    timeout: float = 10.0,
    *,
    policy: NetworkPolicy | None = None,
    resolver: Resolver | None = None,
) -> dict:
    return _request("POST", url, json_body, timeout, policy, resolver)
