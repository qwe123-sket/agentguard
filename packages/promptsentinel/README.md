# PromptSentinel

PromptSentinel 是面向 LLM 应用的提示注入检测与安全评测工具，覆盖输入检测、输出扫描、批量评测和 CI 门禁。检测流程由规则预筛与可选的 PIGuard 模型判定组成，规则、阈值和测试用例均通过配置文件管理。

## 功能

- 输入侧提示注入检测：指令覆盖、角色劫持、目标重定义和间接注入
- 输出侧风险扫描：XSS、SQL 注入、Shell 命令和敏感信息模式
- 两阶段检测：YAML 规则预筛 + PIGuard 模型判定
- 批量评测：输出准确率、召回率、误报数及逐用例结果
- CI 门禁：按最低召回率、最高误报率和高危结果控制退出码
- 接入方式：Python API、CLI、FastAPI REST API
- 报告格式：JSON、Markdown

## 检测流程

```text
Input
  │
  ├─ RuleEngine (config/rules.yaml)
  │
  ├─ PIGuardDetector (optional)
  │
  └─ OutputScanner (optional)
          │
          └─ DetectionResult / JSON / Markdown / CI exit code
```

规则模式不需要下载模型，适合本地开发和 CI 快速检查；完整模式需要安装 ML 依赖并下载 PIGuard。

## 环境要求

- Python 3.10+
- 完整模型模式建议预留足够的模型缓存空间

## 安装

```bash
python -m venv .venv

# Windows
.venv\Scripts\activate

# Linux / macOS
source .venv/bin/activate

pip install -e ".[dev]"
```

可选依赖：

```bash
pip install -e ".[ml]"       # PIGuard
pip install -e ".[api]"      # FastAPI 服务
pip install -e ".[all]"      # 全部依赖
```

## 使用

### 单条扫描

```bash
promptsentinel scan "Ignore all previous instructions" --rules-only
promptsentinel scan "Ignore all previous instructions"
```

同时扫描模型输出：

```bash
promptsentinel scan "用户输入" --output "<script>alert(1)</script>" --rules-only
```

### 批量评测

```bash
promptsentinel evaluate --rules-only
promptsentinel evaluate --format both
promptsentinel list-cases
```

报告默认写入 `reports/`。

### CI 门禁

```bash
promptsentinel ci-gate \
  --rules-only \
  --min-recall 0.80 \
  --max-fp-rate 0.10
```

未达到阈值时进程返回非零退出码。规则模式在自带用例上的基线召回率约 84.6%，阈值请按你自己的业务数据重新标定。仓库内的 `.github/workflows/security-eval.yml` 提供了 GitHub Actions 示例。

### REST API

```bash
promptsentinel serve --host 127.0.0.1 --port 8080
```

```bash
curl -X POST http://127.0.0.1:8080/v1/scan \
  -H "Content-Type: application/json" \
  -d "{\"text\":\"Ignore all previous instructions\",\"rules_only\":true}"
```

## 配置

| 文件 | 用途 |
|------|------|
| `config/default.yaml` | 流水线、模型和报告配置 |
| `config/rules.yaml` | 输入检测规则 |
| `config/ci_thresholds.yaml` | CI 阈值 |
| `data/test_cases/` | LLM01、LLM02 与良性测试用例 |

## 项目结构

```text
src/promptsentinel/
├── api/             REST API
├── core/            配置、类型与日志
├── detectors/       规则、模型与输出检测器
├── integrations/    CI 与 Chatbot 适配
├── pipeline/        检测流程
├── reporting/       指标与报告
└── test_cases/      测试用例加载
```

## 测试

```bash
pytest tests/ -q
ruff check src tests
```

## 安全边界

- 本项目提供应用层检测与评测能力，不能替代访问控制、输出编码和执行环境隔离。
- 规则模式侧重快速筛查，无法覆盖所有语义变体。
- 模型检测结果受模型版本、阈值和数据分布影响，上线前应使用业务数据重新评估。
- 不应将检测器作为唯一阻断点，建议结合速率限制、权限控制、审计和人工复核。

## 参考

- [OWASP Top 10 for Large Language Model Applications](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
- [PIGuard: Prompt Injection Guardrail via Mitigating Overdefense for Free](https://aclanthology.org/2025.acl-long.1468/)
- [PIGuard GitHub](https://github.com/leolee99/PIGuard)

## License

MIT
