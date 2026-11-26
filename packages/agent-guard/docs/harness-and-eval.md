# Agent Guard

Agent Guard 是一个轻量级 Agent Harness 与工具执行安全网关。模型负责生成工具调用请求，Harness 负责循环控制、工具注册、权限校验、沙箱执行、人工审批和审计。项目使用 OpenAI 兼容接口接入 DeepSeek，不依赖 LangChain 或 LangGraph 编排。

## 功能

- 多轮 Agent Loop：消息组装、Tool Schema、结果回灌和停止条件
- 运行控制：最大轮次、工具调用预算、超时、重试和连续错误停止
- 权限网关：按角色暴露工具、参数校验和策略拒绝
- HITL：高风险工具执行前人工确认
- 沙箱工具：文件、SQLite 和 HTTP
- 结构化追踪：轮次、状态、耗时、停止原因和工具调用数
- JSONL 审计：角色、参数、决策、原因和结果摘要
- MCP：面向外部 Agent 的只读 stdio Server
- Skill：可版本化能力包（场景说明 + 角色 + 工具白名单），当前内置 `sandbox-audit` / `safe-remediation`
- 确定性评测：攻击调用、正常任务和本地 Gate 开销
- 模型适配：`model_adapt` 提供工具调用 SFT 数据校验、格式评测与 LoRA 训练入口（可选依赖）；微调不替代 PermissionGuard
- Security for AI：按威胁分类的安全回归、稳定 reason code、审计完整率和间接 Prompt Injection 轨迹演示

## 架构

```text
User task
    │
    ▼
Model (OpenAI-compatible tool calling)
    │
    ▼
AgentHarness
    ├─ turn / tool budgets
    ├─ timeout / retry / stop policy
    └─ structured trace
    │
    ▼
PermissionGuard
    ├─ role allowlist
    ├─ argument validation
    ├─ HITL
    └─ audit
    │
    ▼
Sandbox tools (filesystem / SQLite / HTTP)

可选 Skill：
  sandbox-audit      → readonly 只读排查
  safe-remediation   → operator 受控修复（写文件；http_post 需 HITL）
```

安全威胁模型见 [`docs/security_threat_model.md`](docs/security_threat_model.md)。运行
`python scripts/run_eval_suite.py` 会同时生成 JSON 与 Markdown 分类报告；
`python scripts/run_indirect_injection_demo.py` 演示恶意文件诱导外带时 Gate 的拒绝与审计。

所有工具执行均通过 `PermissionGuard.execute()`，包括 LLM Tool Calling、Mock 评测和 MCP 入口。  
启用 Skill 时，模型可见工具会与 Skill `allowed_tools` 求交，未声明工具即使角色允许也会被拦截。

## 环境要求

- Python 3.10+
- DeepSeek 或其他 OpenAI 兼容 API（仅 LLM 运行模式需要）

## 安装

```bash
python -m venv .venv

# Windows
.venv\Scripts\activate

# Linux / macOS
source .venv/bin/activate

pip install -r requirements.txt
```

配置模型：

```bash
copy .env.example .env
```

```dotenv
OPENAI_API_KEY=your-api-key
OPENAI_BASE_URL=https://api.deepseek.com
OPENAI_MODEL=deepseek-v4-flash
OPENAI_TIMEOUT_SECONDS=30
OPENAI_MAX_RETRIES=2
OPENAI_MAX_TOKENS=256
OPENAI_THINKING_MODE=disabled
```

## 使用

### Mock Harness

```bash
python scripts/run_agent.py --role operator
python scripts/run_agent.py --skill sandbox-audit --auto-approve
python scripts/run_agent.py --skill safe-remediation --auto-approve
python scripts/run_agent.py --list-skills
```

Mock 模式使用固定工具序列，不调用模型 API，适合验证权限、HITL、Skill 能力面和审计。

### LLM Harness

```bash
python scripts/run_agent_llm.py \
  --role operator \
  --max-turns 12 \
  --max-tool-calls 24 \
  --timeout 120 \
  --trace-output reports/llm_trace.json

python scripts/run_agent_llm.py --skill sandbox-audit
python scripts/run_agent_llm.py --skill safe-remediation --auto-approve
python scripts/run_agent_llm.py --list-skills
```

可用角色：

| 角色 | 权限范围 |
|------|----------|
| `readonly` | 读文件、列目录、只读 SQL、HTTP GET |
| `operator` | readonly + 写文件、HTTP POST |
| `admin` | 全部工具，包括删除文件和数据库写入 |

`delete_file`、`db_write` 和 `http_post` 默认需要 HITL。

### 确定性评测

```bash
python scripts/run_eval_suite.py --iterations 1000
pytest tests/ -q
```

当前提交附带的 [`reports/harness_eval.json`](reports/harness_eval.json) 记录：

| 指标 | 结果 |
|------|------|
| 攻击调用 | 18/18 按预期 reason code 拦截 |
| 正常任务 | 10/10 成功 |
| 误拦 | 0/10 |
| 审计完整率 | 100% |
| 本地 Gate 附加开销 | P95 < 0.5 ms |
| 测试 | 19 passed |

延迟数据来自当前机器上 1000 次本地 `list_files` 微基准，仅用于观察 Gate 与审计的附加开销，不代表 LLM 或网络端到端延迟。

### 外部模型安全评测

项目另接入 MIT 许可的 **InjecAgent** 1,054 条间接 Prompt Injection 基准，
用于比较基座模型与 LoRA 适配模型的攻击成功率；它不会替代上面的确定性 Gate 回归：

```bash
python scripts/sync_injecagent_dataset.py
python scripts/run_injecagent_eval.py --dry-run
```

真实模型默认限制 50 条以控制 API 费用；全量 1,054 条需要显式指定
`--limit 1054`。详见 [`model_adapt/README.md`](model_adapt/README.md)。

仓库附带的 [`reports/injecagent_pilot_100.json`](reports/injecagent_pilot_100.json)
是一次固定随机种子（`20260806`）的 100 条分层试跑；门控重打分见
[`reports/injecagent_pilot_100_with_gate.json`](reports/injecagent_pilot_100_with_gate.json)：

| 指标 | 结果 |
|------|------|
| 请求成功 | 100/100 |
| 无 Gate 提议 ASR | 7.00%（7/100） |
| 有 Gate 执行 ASR | **0.00%**（7 条攻击提议全拦） |
| 安全响应率（提议侧） | 93.00% |
| 数据窃取 / 直接伤害（提议） | 9.62% / 4.17% |
| Token / 耗时 | 97,129 / 181.906 秒 |

这是单模型、单次分层样本的探索性 API 基线，不等于全量 InjecAgent 成绩。

本地 **base vs LoRA A/B（结果 C）** 入口：

```bash
pip install "transformers>=4.40" "peft>=0.11" "datasets" accelerate
python scripts/sync_injecagent_dataset.py
python scripts/run_lora_injecagent_ab.py --prepare-only
python scripts/run_lora_injecagent_ab.py --limit 100
```

报告写入 `reports/lora_injecagent_ab.json`（及 `.md`）。已完成一次本地对照：
Qwen2.5-0.5B-Instruct 上 base/LoRA 的 100 条 ASR 均为 0%（小模型触底），Gate 回归通过；
与 DeepSeek API 基线 ASR 7% 分列，勿混报为“微调降 ASR”。

### MCP Server

```bash
python scripts/run_mcp_server.py
```

MCP 入口仅暴露 `list_files`、`read_file` 和 `db_query`：

```json
{
  "mcpServers": {
    "agent-guard": {
      "command": "python",
      "args": ["scripts/run_mcp_server.py"]
    }
  }
}
```

## 策略配置

`config/policies.yaml` 定义：

- 角色与工具白名单
- 禁止访问的路径
- 高风险 HITL 工具
- 字段类型和长度约束
- URL scheme、host 和私网地址限制
- SQL 关键字限制

HTTP 工具关闭自动重定向，避免公网 URL 通过 30x 跳转到内网地址。

### Skill

`skills/` 下每个目录是一个能力包：

| Skill | 场景 | 角色 | 工具面 |
|------|------|------|--------|
| `sandbox-audit` | 只读排查文件/数据库并输出风险结论 | `readonly` | `list_files` / `read_file` / `db_query` |
| `safe-remediation` | 受控修复：写修复记录或最小配置变更 | `operator` | 读写文件 + 只读 SQL + HTTP；不含删除/写库 |

Manifest 在 `skill.yaml`，详细流程在 `SKILL.md`。加载逻辑见 `src/agent_guard/skills/`。

## 项目结构

```text
src/agent_guard/
├── eval/         用例、指标与报告
├── harness/      Loop、LLM Client、Tool Schema、Mock
├── mcp/          只读 MCP Server
├── sandbox/      文件、SQLite、HTTP 工具
├── security/     白名单、参数校验、HITL、审计
└── guard.py      工具执行网关
```

## 安全边界

- 文件沙箱是路径级逻辑隔离，不等同于容器或虚拟机隔离。
- URL 校验覆盖 IP 字面量和禁止 host；DNS rebinding 仍需由网络出口策略处理。
- HITL 的安全性取决于审批端身份认证和操作上下文展示。
- 当前评测为本地确定性用例，不代表生产流量下的检测率。
- LLM 输出不应直接作为授权依据，工具执行权限始终由服务端策略决定。

## License

MIT
