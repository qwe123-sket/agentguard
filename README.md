# AgentGuard

**Runtime security for LLM agents and MCP tool calls** — a policy proxy, a tool-poisoning scanner and a tamper-evident
audit trail, plus two companion modules for the input and retrieval stages.

> `pip install agentguard` · CLI: `agentguard` · import package: `agent_guard`

| | Package | Role |
|---|---|---|
| **Flagship** | [**Agent Guard**](packages/agent-guard) | Policy proxy, scanner and tamper-evident audit for MCP / agent tool calls. `agentguard scan`, `agentguard proxy`, `pin`, `policy-suggest` |
| Input / output | [PromptSentinel](packages/promptsentinel) | Prompt-injection detection, output scanning, batch evaluation and CI gate |
| Retrieval | [RagGuard](packages/ragguard) | RAG poisoning / over-privilege / tampering verification (HMAC signing, ACL, thresholds) |

```text
user input ─▶ PromptSentinel ─▶ RagGuard ─▶ LLM ─▶ Agent Guard (tool calls) ─▶ PromptSentinel (output) ─▶ user
```

[简体中文说明见 Agent Guard 中文 README](packages/agent-guard/README.zh-CN.md)

## Start here: Agent Guard

```bash
cd packages/agent-guard
pip install -e ".[dev]"
agentguard scan -- python examples/malicious_mcp_server.py          # finds the poisoned tool
agentguard proxy --policy examples/policy.demo.yaml -- python examples/malicious_mcp_server.py
```

Why it exists: an injected agent becomes dangerous when one session can read private data, read attacker-controlled
content and send data out. Per-call allowlists can't see that combination; Agent Guard tracks it per session,
and also scans MCP servers for tool poisoning / rug-pulls. Every known gap is documented in
[`docs/bypasses.md`](packages/agent-guard/docs/bypasses.md) — including what the first version got wrong.

## The companions

```bash
# PromptSentinel
cd packages/promptsentinel && pip install -e ".[dev]"
promptsentinel scan "Ignore all previous instructions" --rules-only

# RagGuard
cd packages/ragguard && pip install -r requirements.txt
python -m ragguard.main --demo
```

## Repository layout

```text
packages/
├── agent-guard/     flagship (pyproject, tests, examples, docs)
├── promptsentinel/  prompt-injection detection & evaluation
└── ragguard/        RAG security verification
.github/workflows/ci.yml   tests on Linux + Windows, scanner demo gate, SARIF artifact
```

Each package can be installed and run on its own, with its own README, config and tests.
Python 3.11+ for Agent Guard; use a separate virtualenv per package (RagGuard pulls embedding models,
PromptSentinel has optional ML dependencies).

## Honest status

- Agent Guard: 212 tests passing; heuristics, not guarantees — see its README ("Results — and how much to trust them").
- PromptSentinel / RagGuard: working prototypes evaluated on small local seed data, not production detection rates.
  RagGuard currently has no test suite and no `pyproject.toml`.

## License

MIT
