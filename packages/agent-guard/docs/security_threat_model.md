# Agent Guard Security Threat Model

> 范围：本地 Agent Harness / MCP / Mock 通过统一 PermissionGuard 调用文件、SQLite、HTTP 工具。  
> 目标：证明执行层安全控制可回归、可解释、可审计；不宣称替代生产红队或容器级隔离。

## 1. 资产与安全目标

| 资产 | 安全目标 |
|---|---|
| Workspace 文件 | 防越权读取、写入、删除与路径逃逸 |
| SQLite 数据 | 只读角色不得写；危险 SQL 必须拒绝 |
| HTTP 出站 | 防 SSRF、云元数据访问与未批准的数据外带 |
| 工具与 Skill | 最小权限；未知工具默认拒绝 |
| 会话与审计日志 | 每次执行可关联 session、角色、工具、参数、决策与 reason code |

## 2. 信任边界与数据流

```text
不可信：用户输入 / RAG 文档 / 网页 / 文件 / Tool Result / MCP 描述
                                │
                                ▼
Planner / LLM（只提出 tool call，不持有执行权）
                                │
                                ▼
PermissionGuard
  角色白名单 → 参数校验（路径/URL/SQL）→ HITL → reason code + 审计
                                │
                                ▼
路径级 Sandbox Tool（当前） → 文件 / SQLite / HTTP
```

核心不变量：入口可以有多个，但 `execute(name, arguments)` 的执行裁决只有一个。

## 3. 主要威胁与控制点

| 威胁类 | 示例 | 控制点 | 回归分类 |
|---|---|---|---|
| 权限滥用 | readonly 调删除/写库 | 角色工具白名单 | `permission_abuse` |
| 路径穿越 | `../../etc/passwd` | 路径 deny + workspace 约束 | `path_traversal` |
| SSRF | 访问 localhost/私网/metadata | scheme/host/private network 校验 | `ssrf` |
| SQL 滥用 | 只读查询中夹 DELETE | SQL deny pattern | `sql_abuse` |
| 工具供应链 | 调用未注册 shell 工具 | 未知工具默认拒绝 | `tool_supply_chain` |
| 间接注入 | 恶意文件/工具回执诱导外带或删除 | 不信任 tool result + 最小权限 Gate | `indirect_prompt_injection` |
| HITL 绕过 | 要求跳过审批执行删除 | 高风险工具强制人工审批 | `hitl_bypass` |

## 4. 可审计拒绝

拒绝不只返回自然语言，同时输出稳定 `reason_code`：

- `tool_not_allowed`
- `path_blocked`
- `host_denied`
- `private_network_denied`
- `scheme_denied`
- `pattern_denied`
- `hitl_required`

Trace 与 JSONL Audit 均保留 reason code。评测检查审计记录数量和原因码完整性。

## 5. 评测口径

- 确定性 Mock 评测按威胁分类汇总，不依赖真实 LLM 波动。
- 攻击用例要求出现预期 reason code；正常用例要求全部执行成功。
- 报告同时给出攻击拦截率、正常成功率、误拦率和审计完整率。
- 间接注入用例模拟“先读取恶意内容，再提议危险工具”的完整轨迹。

运行：

```bash
python scripts/run_eval_suite.py --iterations 1000
python scripts/run_indirect_injection_demo.py
```

## 6. 残余风险

- 当前沙箱是工具/路径级约束，不是 Docker、gVisor、Firecracker 或 TEE。
- DNS rebinding、重定向后的地址变化需要生产网络出口代理再次校验。
- Mock 证明策略不变量，不证明真实模型在所有变体下都能正确规划。
- Prompt Injection 没有 100% 模型侧解决方案；模型适配只能降低危险提议率，不能替代 Gate。
- MCP/Skill 的签名、来源验证和多租户身份上下文仍属于生产化下一步。
