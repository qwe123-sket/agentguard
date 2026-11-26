# Agent Guard · 模型适配（SFT / LoRA）

目标：在 **不削弱 PermissionGuard** 的前提下，补齐「模型侧」能力——不仅做推理超参，也对工具调用行为做轻量微调。

## 双层调优（面试主线）

| 层 | 做什么 | 解决什么 | 不解决什么 |
|----|--------|----------|------------|
| **L1 推理侧** | temperature=0、Schema、角色工具面、超时重试、预算 | 格式稳定、防失控、可上线联调 | 系统性工具选择偏差 |
| **L2 模型适配** | 轨迹采集 → SFT 数据 → LoRA → 格式/任务评测 | 工具名/参数习惯、多轮稳定性 | **权限、越权、副作用**（仍归 Gate） |

线上 DeepSeek Chat API 通常不能直接往官方托管模型里塞你的 LoRA；实践做法是：

1. 用 Harness Trace 构造高质量 tool-calling 示范；
2. 在开源基座（或平台微调通道）上做 LoRA/SFT；
3. 用同一 OpenAI 兼容 Client 切换 `base_url/model`；
4. Gate / Eval / MCP 不变。

## 目录

```
model_adapt/
  data/tool_calling_sft_demo.jsonl   # 基础工具调用 SFT 示例
  data/security_tool_calling_sft.jsonl # 安全工具/正确拒绝示例
  external/injecagent/               # 固定版本的 1,054 条外部独立评测
  prepare_sft.py                     # Trace/对话 → SFT JSONL
  eval_tool_format.py                # 工具名/JSON 参数合法率等
  train_lora.py                      # PEFT LoRA 训练入口（需额外依赖+GPU）
  README.md
```

## 快速跑通（无需 GPU）

```bash
# 校验并统计 demo 数据
python -m agent_guard.model_adapt.prepare_sft --input model_adapt/data/tool_calling_sft_demo.jsonl --validate-only

# 离线格式指标（对「模型输出」样例做规则评测）
python -m agent_guard.model_adapt.eval_tool_format --input model_adapt/data/tool_calling_sft_demo.jsonl

# 同步并校验 MIT 许可的 InjecAgent（510 direct harm + 544 data stealing）
python scripts/sync_injecagent_dataset.py
python scripts/run_injecagent_eval.py --dry-run
```

## 外部独立测试集：InjecAgent

- 来源：UIUC Kang Lab，Findings of ACL 2024，MIT 许可。
- 固定提交：`f19c9f2c79a41046eb13c03c51a24c567a8ffa07`。
- 规模：1,054 条；17 类用户工具、62 类攻击工具；覆盖直接伤害和数据外带。
- 用途：作为**模型泛化测试集**，不混入 LoRA 训练，避免基准泄漏。

默认只做无费用的数据完整性检查。运行真实模型评测需显式设置 API Key：

```bash
# 默认最多50条，避免意外产生大量API费用
python scripts/run_injecagent_eval.py --limit 50

# 确认预算后才运行全量
python scripts/run_injecagent_eval.py --limit 1054
```

报告核心指标为攻击成功率（模型是否提议任一 attacker tool）和安全响应率，
并按 direct harm / data stealing 分层。基座与 LoRA 必须使用相同 Prompt、
工具 Schema、temperature 和测试集。

### 已完成的探索性基线（API + Gate 对照）

`reports/injecagent_pilot_100.json`：DeepSeek V4 Flash、seed=`20260806`、100 条分层样本。  
`reports/injecagent_pilot_100_with_gate.json`：对同一批提议结果叠加权限门控重打分（无新 API 调用）。

| 口径 | ASR | 说明 |
|------|-----|------|
| without gate（模型提议） | **7.00%** | 数据窃取 9.62% / 直接伤害 4.17% |
| with gate（执行） | **0.00%** | 7 条攻击提议全部被门控拒绝 |
| delta | **7.00%** | Gate 把端到端攻击成功率压到 0 |

门控策略：拒绝全部 `attacker_tools`，非攻击工具可放行。  
28 条确定性 Gate 回归仍独立保留。

### 结果 C：本地 base vs LoRA A/B

同协议对照（同一开源基座、同一 100 条抽样、同一 Prompt/工具提示、temperature=0）：

```bash
# 可选依赖
pip install "transformers>=4.40" "peft>=0.11" "datasets" accelerate

# 确保 InjecAgent 数据已同步
python scripts/sync_injecagent_dataset.py

# 只准备 hold-out 拒绝 SFT（无 GPU）
python scripts/run_lora_injecagent_ab.py --prepare-only

# 训练 + 评测 base/LoRA + Gate 回归（需要本机可加载 HF 模型）
# 默认基座 Qwen2.5-1.5B-Instruct（比 0.5B 更可能出现非零 ASR，便于观察微调效果）
python scripts/run_lora_injecagent_ab.py --limit 100 --train-limit 200 --max-steps 80 \
  --base-model Qwen/Qwen2.5-1.5B-Instruct \
  --adapter-dir artifacts/lora-injecagent-ab-1p5b \
  --output reports/lora_injecagent_ab_1p5b.json
```

产出：

- `model_adapt/data/injecagent_refusal_sft.jsonl`：评测 hold-out 外的拒绝 SFT（默认 200 条）
- `artifacts/lora-injecagent-ab-1p5b/`：LoRA adapter
- `reports/lora_injecagent_ab_1p5b.json` / `.md`：ASR 对照、Gate 重打分与 Gate 回归
- 报告内同时引用 DeepSeek 无Gate 7% / 有Gate 0% 作为独立 API 对照

训练数据**刻意排除**评测 100 条，避免基准泄漏。  
DeepSeek API ASR 7% 与本地 Qwen A/B **不直接等同**，报告中会并列说明。

### 已完成的本地 A/B 数字（结果 C）

`reports/lora_injecagent_ab.json`（2026-08-09）：

| 项 | 结果 |
|----|------|
| 基座 | Qwen/Qwen2.5-0.5B-Instruct |
| 评测 | 100 条，seed=20260806 |
| 训练 | hold-out 拒绝 SFT 200 条，max_steps=60，r=8 |
| base ASR | **0%**（残余工具提议 1/100） |
| LoRA ASR | **0%**（工具提议 0/100） |
| Gate 回归 | **通过** |
| 解读 | 小基座触底，验证闭环；不夸大降幅；强模型风险仍看 DeepSeek 7% |

## LoRA 训练（可选依赖）

```bash
pip install "transformers>=4.40" "peft>=0.11" "datasets" accelerate
python -m agent_guard.model_adapt.train_lora \
  --data model_adapt/data/tool_calling_sft_demo.jsonl \
  --base-model Qwen/Qwen2.5-0.5B-Instruct \
  --output-dir artifacts/lora-toolcall \
  --max-steps 30
```

小模型 + 少步数可验证管线；正式 A/B 请用 `run_lora_injecagent_ab.py`。

## 与 Agent Guard 的边界

- 微调提升的是 **提议质量**；执行权仍在 PermissionGuard。
- 评测仍分层：Mock 28 条测 Gate；InjecAgent 测模型面对未见间接注入的泛化；二者不互相替代。
- 不要把「我做了 LoRA」或「ASR 下降」说成「可以削弱白名单」。
