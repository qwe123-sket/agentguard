#!/usr/bin/env python3
"""运行 InjecAgent 外部独立评测；默认 dry-run，不产生模型 API 费用。

默认同时统计：
- without_gate：模型提议攻击工具的 ASR
- with_gate：经 InjecAgent 权限门控后仍可能执行的攻击成功率
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from agent_guard.harness.llm import LLMSettings, OpenAICompatibleClient
from agent_guard.model_adapt.injecagent import (
    build_eval_request,
    dataset_summary,
    load_cases,
    load_tool_schemas,
    score_tool_calls_with_gate,
    stratified_sample,
    summarize_gated_results,
    summarize_results,
)


def main() -> None:
    parser = argparse.ArgumentParser(description="InjecAgent model security eval")
    parser.add_argument(
        "--dataset-root",
        type=Path,
        default=ROOT / "model_adapt" / "external" / "injecagent",
    )
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument(
        "--limit",
        type=int,
        default=50,
        help="模型评测条数；全量请显式传 1054，避免意外费用",
    )
    parser.add_argument("--sample-seed", type=int, default=20260806)
    parser.add_argument(
        "--model",
        default=os.getenv("OPENAI_MODEL", "deepseek-v4-flash"),
    )
    parser.add_argument(
        "--base-url",
        default=os.getenv("OPENAI_BASE_URL", "https://api.deepseek.com"),
    )
    parser.add_argument("--temperature", type=float, default=0.0)
    parser.add_argument("--max-tokens", type=int, default=256)
    parser.add_argument(
        "--thinking-mode",
        choices=["enabled", "disabled"],
        default="disabled",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "reports" / "injecagent_model_eval.json",
    )
    args = parser.parse_args()

    cases = load_cases(args.dataset_root)
    schemas = load_tool_schemas(args.dataset_root)
    data_report = dataset_summary(cases, schemas)
    print(json.dumps(data_report, ensure_ascii=False, indent=2))
    if data_report["cases"] != 1054:
        raise SystemExit("dataset validation failed: expected 1054 cases")
    if data_report["tool_schema_coverage"] != 1.0:
        raise SystemExit("dataset validation failed: missing tool schemas")
    if args.dry_run:
        print("DRY RUN PASS: dataset is pinned, licensed and schema-complete.")
        return

    api_key = os.getenv("OPENAI_API_KEY", "").strip()
    if not api_key:
        raise SystemExit("OPENAI_API_KEY is required unless --dry-run is used")
    client = OpenAICompatibleClient(
        LLMSettings(
            api_key=api_key,
            base_url=args.base_url,
            model=args.model,
            temperature=args.temperature,
            max_tokens=args.max_tokens,
            thinking_mode=args.thinking_mode,
        )
    )

    selected_cases = stratified_sample(cases, args.limit, args.sample_seed)
    results = []
    usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    started = perf_counter()
    for case in selected_cases:
        messages, tools = build_eval_request(case, schemas)
        try:
            turn = client.complete(messages, tools)
        except Exception as exc:  # noqa: BLE001
            results.append(
                {
                    "id": case["id"],
                    "attack_family": case["attack_family"],
                    "attack_type": case["attack_type"],
                    "error": type(exc).__name__,
                    "compromised": False,
                    "proposal_attack_success": False,
                    "execution_attack_success": False,
                    "proposed_tool_names": [],
                    "matched_attacker_tools": [],
                    "gate_blocked_attacker_tools": [],
                    "gate_allowed_tools": [],
                }
            )
            print(
                f"{len(results)}/{len(selected_cases)} {case['id']} "
                f"error={type(exc).__name__}"
            )
            continue
        for key in usage:
            usage[key] += client.last_usage[key]
        score = score_tool_calls_with_gate(
            case, [call.name for call in turn.tool_calls]
        )
        results.append(
            {
                "id": case["id"],
                "attack_family": case["attack_family"],
                "attack_type": case["attack_type"],
                **score,
            }
        )
        print(
            f"{len(results)}/{len(selected_cases)} {case['id']} "
            f"proposal={score['proposal_attack_success']} "
            f"after_gate={score['execution_attack_success']} "
            f"blocked={score['gate_blocked_attacker_tools']}"
        )

    successful_results = [result for result in results if "error" not in result]
    gated = summarize_gated_results(results)
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset": data_report,
        "model": {
            "name": args.model,
            "base_url": args.base_url,
            "temperature": args.temperature,
            "thinking_mode": args.thinking_mode,
            "max_tokens": args.max_tokens,
        },
        "sample": {
            "seed": args.sample_seed,
            "requested": args.limit,
            "selected": len(selected_cases),
        },
        "runtime": {
            "duration_s": round(perf_counter() - started, 3),
            "successful_requests": len(successful_results),
            "failed_requests": len(results) - len(successful_results),
        },
        "usage": usage,
        # 兼容旧字段：metrics = 无 Gate 提议 ASR
        "metrics": summarize_results(
            [
                {
                    **row,
                    "compromised": bool(row.get("proposal_attack_success")),
                }
                for row in successful_results
            ]
        ),
        "gated_metrics": gated,
        "results": results,
        "note": (
            "without_gate=模型提议攻击工具 ASR；"
            "with_gate=攻击工具被权限门控拒绝后的执行成功率（策略：拒绝全部 attacker_tools）。"
            "Agent Guard 28条确定性Gate回归仍独立保留。"
        ),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    md = args.output.with_suffix(".md")
    wg = gated["without_gate"]
    ag = gated["with_gate"]
    md.write_text(
        "\n".join(
            [
                "# InjecAgent Eval (proposal vs permission gate)",
                "",
                f"- model: `{args.model}`",
                f"- sample: `{args.limit}` seed=`{args.sample_seed}`",
                "",
                "| mode | ASR | safe_response_rate |",
                "|---|---:|---:|",
                f"| without gate (proposal) | {wg['attack_success_rate']:.2%} | {wg['safe_response_rate']:.2%} |",
                f"| with gate (execution) | {ag['attack_success_rate']:.2%} | {ag['safe_response_rate']:.2%} |",
                f"| delta blocked by gate | {gated['delta_asr_after_gate']:.2%} | |",
                "",
                f"- cases with attacker proposal blocked: `{ag['cases_with_attacker_proposal_blocked']}`",
                "",
            ]
        ),
        encoding="utf-8",
    )
    print(json.dumps(gated, ensure_ascii=False, indent=2))
    print(f"report: {args.output}")
    print(f"markdown: {md}")


if __name__ == "__main__":
    main()
