# DeepSeek InjecAgent 100: proposal vs gate

- source: existing pilot (no new API calls)
- model: DeepSeek V4 Flash

| mode | ASR | safe_response_rate |
|---|---:|---:|
| without gate (proposal) | 7.00% | 93.00% |
| with gate (execution) | 0.00% | 100.00% |
| delta blocked by gate | 7.00% | |

- attacker proposals blocked: 7
