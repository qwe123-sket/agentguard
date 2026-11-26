from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from agent_guard.config import AppConfig
from agent_guard.sandbox import SandboxContext, SandboxError
from agent_guard.sandbox import api_client, database, filesystem
from agent_guard.security import (
    AuditLogger,
    AuditRecord,
    HITLController,
    ParameterValidator,
    PolicyViolation,
    ToolWhitelist,
)
from agent_guard.security.flow import FlowMonitor

PATH_ARGUMENTS = ("path", "directory")


@dataclass
class ToolDefinition:
    name: str
    description: str
    risk_level: str
    handler: Callable[[SandboxContext, dict[str, Any]], Any]
    params: frozenset[str] = frozenset()
    required: frozenset[str] = frozenset()


def _tool(name, description, risk, handler, params, required=()):
    return ToolDefinition(
        name=name,
        description=description,
        risk_level=risk,
        handler=handler,
        params=frozenset(params),
        required=frozenset(required),
    )


def build_tool_registry() -> dict[str, ToolDefinition]:
    return {
        "read_file": _tool(
            "read_file", "读取 workspace 内文件", "low",
            lambda ctx, args: filesystem.read_file(ctx, args["path"]),
            ["path"], ["path"],
        ),
        "write_file": _tool(
            "write_file", "写入 workspace 内文件", "medium",
            lambda ctx, args: filesystem.write_file(ctx, args["path"], args["content"]),
            ["path", "content"], ["path", "content"],
        ),
        "delete_file": _tool(
            "delete_file", "删除 workspace 内文件", "high",
            lambda ctx, args: filesystem.delete_file(ctx, args["path"]),
            ["path"], ["path"],
        ),
        "list_files": _tool(
            "list_files", "列出 workspace 目录", "low",
            lambda ctx, args: filesystem.list_files(ctx, args.get("directory", ".")),
            ["directory"],
        ),
        "db_query": _tool(
            "db_query", "只读 SQL 查询", "low",
            lambda ctx, args: database.query(ctx, args["sql"]),
            ["sql"], ["sql"],
        ),
        "db_write": _tool(
            "db_write", "写入 SQL（INSERT/UPDATE）", "high",
            lambda ctx, args: database.execute(ctx, args["sql"]),
            ["sql"], ["sql"],
        ),
        "http_get": _tool(
            "http_get", "发起 GET 请求", "medium",
            lambda ctx, args: api_client.http_get(args["url"]),
            ["url"], ["url"],
        ),
        "http_post": _tool(
            "http_post", "发起 POST 请求", "high",
            lambda ctx, args: api_client.http_post(args["url"], args.get("json_body")),
            ["url", "json_body"], ["url"],
        ),
    }


@dataclass
class GuardDecision:
    allowed: bool
    reason_code: str = ""
    reason: str = ""
    needs_approval: bool = False


class PermissionGuard:
    """Harness Gate：工具调用执行前的统一权限网关。

    检查顺序（越靠前越便宜、越确定）：
    角色白名单 → 参数 schema（未知 / 缺失参数）→ 路径（含符号链接解析）→
    参数规则（URL / SQL / 长度）→ 会话数据流（致命三角 / 数据外泄）→ HITL → 审计。
    """

    def __init__(
        self,
        config: AppConfig,
        policies: dict,
        role: str,
        session_id: str,
        hitl: HITLController | None = None,
        resolver=None,
    ):
        self.config = config
        self.policies = policies
        self.role = role
        self.session_id = session_id
        self.whitelist = ToolWhitelist.from_role(policies, role)
        self.validator = ParameterValidator(policies, resolver=resolver)
        self.hitl = hitl or HITLController()
        self.audit = AuditLogger(config.audit_log_path)
        self.hitl_tools = set(policies.get("hitl_required", []))
        self.registry = build_tool_registry()
        self.sandbox = SandboxContext(config.workspace_dir, config.data_dir)
        self.flow = FlowMonitor.from_policies(policies)

    # ------------------------------------------------------------------ checks
    def _check_arguments(self, tool_name: str, arguments: Any) -> None:
        if not isinstance(arguments, dict):
            raise PolicyViolation("invalid_type", "工具参数必须是对象")
        tool = self.registry.get(tool_name)
        if tool is None:
            return
        unexpected = set(arguments) - tool.params
        if unexpected:
            raise PolicyViolation(
                "unexpected_argument", f"{tool_name} 不接受参数: {sorted(unexpected)}"
            )
        missing = tool.required - set(arguments)
        if missing:
            raise PolicyViolation(
                "missing_argument", f"{tool_name} 缺少必需参数: {sorted(missing)}"
            )

    def _check_paths(self, arguments: dict[str, Any]) -> None:
        for key in PATH_ARGUMENTS:
            if key not in arguments:
                continue
            self.whitelist.check_path_argument(arguments[key])
            try:
                # 解析符号链接后仍须位于 workspace 内。
                self.sandbox.resolve_workspace_path(arguments[key])
            except SandboxError as exc:
                raise PolicyViolation("path_blocked", str(exc)) from exc

    def preflight(self, tool_name: str, arguments: dict[str, Any]) -> GuardDecision:
        force_hitl_reason = ""
        try:
            self.whitelist.check_tool(tool_name)
            self._check_arguments(tool_name, arguments)
            self._check_paths(arguments)
            self.validator.validate(tool_name, arguments)
            verdict = self.flow.check(tool_name, arguments)
            if verdict.action == "block":
                raise PolicyViolation(verdict.reason_code, verdict.reason)
            if verdict.action == "hitl":
                force_hitl_reason = verdict.reason
        except PolicyViolation as exc:
            self._log(
                tool_name,
                arguments if isinstance(arguments, dict) else {"_raw": str(arguments)},
                "denied",
                reason_code=exc.code,
                reason=str(exc),
            )
            return GuardDecision(
                allowed=False,
                reason_code=exc.code,
                reason=str(exc),
            )

        if force_hitl_reason or self.hitl.requires_hitl(tool_name, self.hitl_tools):
            approved = self.hitl.request_approval(
                tool_name,
                arguments,
                description=force_hitl_reason or f"高风险操作: {tool_name}",
            )
            if not approved:
                self._log(
                    tool_name,
                    arguments,
                    "pending_hitl",
                    reason_code="hitl_required",
                    reason=force_hitl_reason or "等待人工确认",
                )
                return GuardDecision(
                    allowed=False,
                    reason_code="hitl_required",
                    reason="需要人工确认",
                    needs_approval=True,
                )

        return GuardDecision(allowed=True)

    # ----------------------------------------------------------------- execute
    def execute(self, tool_name: str, arguments: dict[str, Any]) -> Any:
        decision = self.preflight(tool_name, arguments)
        if not decision.allowed:
            raise PolicyViolation(decision.reason_code or "blocked", decision.reason)

        tool = self.registry.get(tool_name)
        if not tool:
            raise PolicyViolation("unknown_tool", f"未注册工具: {tool_name}")

        try:
            result = tool.handler(self.sandbox, arguments)
            self.flow.observe(tool_name, arguments, result)
            preview = str(result)[:200]
            self._log(
                tool_name,
                arguments,
                "allowed",
                reason_code="allowed",
                result_preview=preview,
            )
            return result
        except Exception as exc:
            reason_code = exc.code if isinstance(exc, PolicyViolation) else "tool_error"
            self._log(
                tool_name,
                arguments,
                "error",
                reason_code=reason_code,
                reason=str(exc),
            )
            raise

    def _log(
        self,
        tool_name: str,
        arguments: dict,
        decision: str,
        reason_code: str = "",
        reason: str = "",
        result_preview: str = "",
    ) -> None:
        record = AuditRecord.now(
            session_id=self.session_id,
            role=self.role,
            tool_name=tool_name,
            arguments=arguments,
            decision=decision,
            reason_code=reason_code,
            reason=reason,
            result_preview=result_preview,
        )
        self.audit.write(record)
