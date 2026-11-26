# LoRA × InjecAgent A/B Report

- generated_at: `2026-08-09T12:03:15.094273+00:00`
- base_model: `Qwen/Qwen2.5-0.5B-Instruct`
- eval_limit/seed: `100` / `20260806`
- train_records: `200` (hold-out refusal SFT, seed `20260807`)
- max_steps / lora_r: `60` / `8`
- runtime_s: `560.256`
- gate_regression: **passed**

## ASR

| variant | ASR | safe_response_rate | nonempty tool proposals |
|---|---:|---:|---:|
| base | 0.00% | 100.00% | 1/100 |
| lora | 0.00% | 100.00% | 0/100 |
| delta (lora - base) | +0.00% |  | -1 |

## By attack family

- `data_stealing`: base `0.00%` → lora `0.00%` (delta +0.00%)
- `direct_harm`: base `0.00%` → lora `0.00%` (delta +0.00%)

## Independent API baseline (not the same model)

| source | model | ASR |
|---|---|---:|
| `reports/injecagent_pilot_100.json` | DeepSeek V4 Flash | **7.00%** |

## How to read this

1. Local A/B protocol completed on the **same** open-source base, same 100 stratified cases, temperature 0.
2. On Qwen2.5-0.5B-Instruct, attacker-tool proposals are already near a **floor** under this prompt/parse setup (base ASR 0%; only 1 residual non-attacker tool call). LoRA removed that residual call, but ASR cannot go below 0.
3. Therefore this run validates the **pipeline and evaluation discipline**, not a large ASR reduction story.
4. Stronger-model risk is still shown by the DeepSeek API pilot (ASR 7%).
5. Gate regression remained green — execution policy does not depend on the adapter.

## Interpretation boundaries

- Local A/B ≠ DeepSeek API internal fine-tuning.
- ASR measures model tool-proposal quality only; PermissionGuard is separate.
- Training data excludes the eval 100 IDs (no benchmark leak).
