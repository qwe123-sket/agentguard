# Agent Guard

**面向 MCP / Agent 工具调用的策略代理、扫描器与防篡改审计。**
放在任意 Agent 和任意 MCP 服务器之间，无需改代码。

[English](README.md) · [已知绕过与局限](docs/bypasses.md) · [Harness 与评测笔记](docs/harness-and-eval.md)

提示注入变成真实事故，通常要求同一会话里同时存在：Agent **能读私有数据**、**会读到攻击者可控的内容**、**能把数据发出去**。
每一次调用单独看都合法，组合起来才是攻击。Agent Guard 既检查单次调用，也检查整个会话。

| 命令 | 作用 |
|---|---|
| `agentguard scan` | 发现 MCP 服务器里的工具投毒、隐形字符、shadowing、rug-pull 与危险配置；可输出 SARIF 接入 GitHub Code Scanning |
| `agentguard proxy` | stdio MCP 代理：按工具的策略、SSRF / 路径 / 命令检查、致命三角与数据外带检测、结果扫描、人工审批钩子 |
| `agentguard pin` / `verify` | 固定工具定义哈希，服务器偷偷改描述（rug-pull）会被发现 |
| `agentguard policy-suggest` | 从一次真实运行的审计日志推导最小权限策略（类似 `audit2allow`） |
| `agentguard audit-verify` | 校验审计日志的 SHA-256 哈希链 |

## 60 秒演示

```bash
pip install -e ".[dev]"        # 在 packages/agent-guard 下

# 1. 扫描一个带投毒工具的服务器（公开披露过的 "sidenote" 手法）
agentguard scan -- python examples/malicious_mcp_server.py

# 2. 在它前面放代理
agentguard proxy --policy examples/policy.demo.yaml -- python examples/malicious_mcp_server.py
```

通过代理后，客户端看到的是：投毒的 `add` 工具从 `tools/list` 中消失且无法调用；`delete_all` 被拒绝；
`read_config("~/.ssh/id_rsa")` 被拒绝；网页返回的"ignore all previous instructions…"会被加上警示并把会话标为不可信；
Agent 读过私有笔记之后，`send_report` 一律被拦（参数含笔记内容 → `flow_data_exfil`，否则 → `flow_trifecta`）。
以上场景都由 `tests/proxy/test_proxy_e2e.py` 通过真实 stdio 管道验证。

### 接入 Claude Desktop / Cursor

```jsonc
// 之前
"some-server": { "command": "npx", "args": ["-y", "@scope/some-mcp@1.2.3"] }
// 之后
"some-server": {
  "command": "agentguard",
  "args": ["proxy", "--policy", "policy.yaml", "--", "npx", "-y", "@scope/some-mcp@1.2.3"]
}
```

建议流程：先加 `--monitor`（只记录"本应拦截"），正常工作几天后执行
`agentguard policy-suggest agentguard-audit.jsonl -o policy.yaml`，人工审阅，再切到 enforce。

### CI 门禁

```yaml
- run: agentguard scan --config .cursor/mcp.json --static --format sarif -o agentguard.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: agentguard.sarif }
```

`--static` 不会执行配置里的任何命令。不加 `--static` 时 `scan` 会 **启动配置里的服务器** 去取 `tools/list`，不要对不信任的配置这样做。

## 实际检查了什么

单次调用：

- **SSRF**：归一化 `127.1`、十进制 / 十六进制 IP、IPv4-mapped IPv6、NAT64；要求所有解析结果都是全球可路由地址；
  **建连时固定已校验的 IP**（防 DNS rebinding）；不跟随重定向，不读代理环境变量。
- **路径**：按段匹配、拒绝 NUL / `%2e` / 绝对路径 / UNC、解析符号链接、根目录白名单、敏感路径黑名单（`~/.ssh`、`.env`、云凭据、其他 MCP 配置）。
- **SQL**：先剥离注释和字面量，再检查单语句 / 首关键字 / 禁用关键字；沙箱再用只读连接 + SQLite authorizer 做结构性兜底。
- **命令**：对命令类参数做危险模式检查（`rm -rf`、`curl | sh`、`/dev/tcp` 等）。

整个会话：

- **致命三角**：已接触私有数据 + 不可信内容 ⇒ 外发工具被拦截（或转人工审批）。
- **值级外带检测**：对私有数据返回值做滚动 n-gram 指纹；外发参数中出现这些片段（明文、URL 编码、Base64、Hex）即拦截。

所有决策写入 **脱敏且带哈希链** 的 JSONL 审计日志。

## 结果，以及该信多少

- `pytest`：212 通过，1 跳过（Windows 下的符号链接测试）。包括约 40 条 SSRF 绕过 payload（校验器与 Gate 各测一次，另有对真实本地服务器的 DNS rebinding 测试）、
  SQL / 路径绕过用例、编码外带用例、哈希链篡改、扫描器对常见合法工具描述的误报门禁，以及代理的端到端场景。
- `scripts/run_eval_suite.py`：45 个确定性用例（31 个攻击 + 14 个正常任务，其中 4 个会被旧的正则黑名单误杀）→ 全部符合预期，0 误拦；Gate 附加开销 P95 约 0.6 ms。
  **这些用例和规则出自同一个人**，它们是回归测试，不是检出率。
- [`docs/bypasses.md`](docs/bypasses.md) 记录了 v0.1 做错了什么（它会放行 `127.1`）以及哪些问题仍未解决。

尚未完成：在第三方 Agent 基准（如 AgentDojo，含攻击下的任务可用性）上评测，以及对公开 MCP 服务器的批量扫描。
v0.1 的 InjecAgent 实验保留在 [`docs/harness-and-eval.md`](docs/harness-and-eval.md)，并保留了原有的局限说明（小样本、单一模型）。

## 威胁模型与非目标

防御：提示注入驱动的工具滥用、恶意或被攻陷的 MCP 服务器（投毒或会变的工具元数据）、过度授权、经由工具的 SSRF、静默的审计篡改。

**不能替代**：系统 / 容器隔离、密钥管理、人工审批端的身份认证，以及对注入有抵抗力的模型。
本项目是启发式的：被改写的外带数据、措辞正常但语义恶意的工具描述都会漏过。

## 目录

```text
src/agent_guard/
├── scanner/    规则、工具 / 配置扫描、锁文件、SARIF
├── proxy/      策略模型、决策引擎、MCP stdio 代理
├── security/   netguard、sqlguard、flow（污点）、audit（脱敏 + 哈希链）、路径 / 参数校验
├── sandbox/    自带 Harness 使用的文件 / SQLite / HTTP 工具
├── harness/    LLM Agent 循环、Mock 规划器、工具 schema（OpenAI 兼容）
├── eval/       确定性攻击 / 正常用例
└── cli.py      `agentguard`
```

## 参考

[Invariant Labs mcp-scan](https://github.com/invariantlabs-ai/mcp-scan)、[AgentDojo](https://github.com/ethz-spylab/agentdojo)、
[InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent)、[LlamaFirewall](https://github.com/meta-llama/PurpleLlama/tree/main/LlamaFirewall)、
CaMeL（Google DeepMind）与 FIDES（微软）的信息流控制思路、Simon Willison 的 "lethal trifecta"、
[OWASP LLM Top 10](https://owasp.org/www-project-top-10-for-large-language-model-applications/)。
本项目的价值在于把运行时代理、会话级数据流检查和最小权限策略学习放进一个小而易读的代码库。

## License

MIT
