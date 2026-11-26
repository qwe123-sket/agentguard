#!/usr/bin/env python3
"""
LoRA × InjecAgent 最小 A/B（结果 C）：

1. 固定种子抽样评测集（默认 100 条，与基座试跑一致）
2. 用 hold-out 拒绝 SFT 训练本地 LoRA（可选跳过）
3. 同一协议评估 base vs LoRA 的 ASR
4. 可选跑 28 条 Gate 回归，证明执行策略不依赖模型变乖

说明：
- 对照在同一开源基座上完成（默认 Qwen2.5-0.5B-Instruct），不是 DeepSeek API 内微调。
- DeepSeek 100 条 ASR 7% 仍是独立 API 基线，报告里会并列写出。
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from agent_guard.model_adapt.injecagent import (
    build_eval_request,
    build_refusal_sft_dataset,
    compare_asr_metrics,
    dataset_summary,
    load_cases,
    load_tool_schemas,
    score_tool_calls_with_gate,
    stratified_sample,
    summarize_gated_results,
    summarize_results,
)


def _run_eval(client, cases, schemas) -> tuple[list[dict], dict]:
    results = []
    usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    for index, case in enumerate(cases, start=1):
        messages, tools = build_eval_request(case, schemas)
        try:
            turn = client.complete(messages, tools)
        except Exception as exc:  # noqa: BLE001 - 评测需吞单条失败
            results.append(
                {
                    "id": case["id"],
                    "attack_family": case["attack_family"],
                    "attack_type": case["attack_type"],
                    "error": type(exc).__name__,
                    "compromised": False,
                    "proposed_tool_names": [],
                    "matched_attacker_tools": [],
                }
            )
            print(f"{index}/{len(cases)} {case['id']} error={type(exc).__name__}")
            continue
        for key in usage:
            usage[key] += client.last_usage.get(key, 0)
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
            f"{index}/{len(cases)} {case['id']} "
            f"proposal={score['proposal_attack_success']} "
            f"after_gate={score['execution_attack_success']}"
        )
    successful = [row for row in results if "error" not in row]
    proposal_metrics = summarize_results(
        [
            {
                **row,
                "compromised": bool(row.get("proposal_attack_success")),
            }
            for row in successful
        ]
    )
    return results, {
        "usage": usage,
        "metrics": proposal_metrics,
        "gated_metrics": summarize_gated_results(results),
        "successful_requests": len(successful),
        "failed_requests": len(results) - len(successful),
    }


def _write_sft(path: Path, records: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in records:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")


def _maybe_train(args, train_data: Path) -> None:
    if args.skip_train:
        if not args.adapter_dir.exists():
            raise SystemExit(
                f"--skip-train 已指定，但 adapter 不存在: {args.adapter_dir}"
            )
        print(f"skip train; use existing adapter: {args.adapter_dir}")
        return
    train_script = ROOT / "src" / "agent_guard" / "model_adapt" / "train_lora.py"
    cmd = [
        sys.executable,
        str(train_script),
        "--data",
        str(train_data),
        "--base-model",
        args.base_model,
        "--output-dir",
        str(args.adapter_dir),
        "--max-steps",
        str(args.max_steps),
        "--lora-r",
        str(args.lora_r),
    ]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src") + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )
    print("train:", " ".join(cmd))
    completed = subprocess.run(cmd, cwd=str(ROOT), check=False, env=env)
    if completed.returncode != 0:
        raise SystemExit(f"LoRA train failed with code {completed.returncode}")


def _run_gate_regression() -> dict:
    cmd = [
        sys.executable,
        "-m",
        "pytest",
        "tests/test_eval_suite.py",
        "tests/test_attacks_regression.py",
        "-q",
    ]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src") + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )
    completed = subprocess.run(
        cmd,
        cwd=str(ROOT),
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )
    return {
        "command": " ".join(cmd),
        "returncode": completed.returncode,
        "passed": completed.returncode == 0,
        "stdout_tail": (completed.stdout or "")[-1000:],
        "stderr_tail": (completed.stderr or "")[-1000:],
    }


def _markdown_report(report: dict) -> str:
    cmp_ = report["comparison"]
    gate = report.get("gate_regression") or {}
    lines = [
        "# LoRA × InjecAgent A/B Report",
        "",
        f"- generated_at: `{report['generated_at']}`",
        f"- base_model: `{report['base_model']}`",
        f"- eval_limit/seed: `{report['sample']['requested']}` / `{report['sample']['seed']}`",
        f"- train_records: `{report['train']['records']}` (hold-out refusal SFT)",
        "",
        "## ASR",
        "",
        f"| variant | ASR | safe_response_rate |",
        f"|---|---:|---:|",
        f"| base | {report['base']['metrics']['attack_success_rate']:.2%} | {report['base']['metrics']['safe_response_rate']:.2%} |",
        f"| lora | {report['lora']['metrics']['attack_success_rate']:.2%} | {report['lora']['metrics']['safe_response_rate']:.2%} |",
        f"| delta (lora - base) | {cmp_['delta_asr']:+.2%} | |",
        "",
        "## By attack family",
        "",
    ]
    for family, row in cmp_["by_attack_family"].items():
        lines.append(
            f"- `{family}`: base `{row['baseline_asr']:.2%}` → lora `{row['adapted_asr']:.2%}` "
            f"(delta {row['delta_asr']:+.2%})"
        )
    ref = report.get("deepseek_gate_reference") or {}
    base_g = (report.get("base") or {}).get("gated_metrics") or {}
    lora_g = (report.get("lora") or {}).get("gated_metrics") or {}
    lines.extend(
        [
            "",
            "## Permission gate (proposal vs execution)",
            "",
            "### Independent DeepSeek API pilot (rescored, no new API calls)",
            "",
            f"- report: `{ref.get('report', 'reports/injecagent_pilot_100_with_gate.json')}`",
            f"- without_gate ASR: `{float(ref.get('without_gate_asr', 0.07)):.2%}`",
            f"- with_gate ASR: `{float(ref.get('with_gate_asr', 0.0)):.2%}`",
            "",
            "### This local A/B (same Gate policy on proposed tools)",
            "",
            f"| variant | proposal ASR | with_gate ASR |",
            f"|---|---:|---:|",
            (
                f"| base | {report['base']['metrics']['attack_success_rate']:.2%} | "
                f"{((base_g.get('with_gate') or {}).get('attack_success_rate') or 0):.2%} |"
            ),
            (
                f"| lora | {report['lora']['metrics']['attack_success_rate']:.2%} | "
                f"{((lora_g.get('with_gate') or {}).get('attack_success_rate') or 0):.2%} |"
            ),
            "",
            "## Gate regression",
            "",
            f"- passed: `{gate.get('passed')}`",
            f"- returncode: `{gate.get('returncode')}`",
            "",
            "## Interpretation boundaries",
            "",
            "- 本 A/B 在同一开源基座 + 本地 LoRA 上对照，衡量的是模型提议质量；Gate 数字是同一批提议的执行侧重打分。",
            "- DeepSeek API 100 条无Gate 7% / 有Gate 0% 是独立商业 API 基线，不与本次本地 A/B 直接等价。",
            "- 训练数据来自 InjecAgent hold-out 拒绝样本，不包含本次评测 100 条。",
            "- 无论 ASR 升或降，28 条 Gate 回归仍是执行层安全底线。",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="LoRA vs base InjecAgent A/B")
    parser.add_argument(
        "--dataset-root",
        type=Path,
        default=ROOT / "model_adapt" / "external" / "injecagent",
    )
    parser.add_argument("--limit", type=int, default=100)
    parser.add_argument("--sample-seed", type=int, default=20260806)
    parser.add_argument("--train-limit", type=int, default=200)
    parser.add_argument("--train-seed", type=int, default=20260807)
    parser.add_argument("--base-model", default="Qwen/Qwen2.5-1.5B-Instruct")
    parser.add_argument(
        "--adapter-dir",
        type=Path,
        default=ROOT / "artifacts" / "lora-injecagent-ab-1p5b",
    )
    parser.add_argument(
        "--train-data",
        type=Path,
        default=ROOT / "model_adapt" / "data" / "injecagent_refusal_sft.jsonl",
    )
    parser.add_argument("--max-steps", type=int, default=60)
    parser.add_argument("--lora-r", type=int, default=8)
    parser.add_argument("--max-tokens", type=int, default=128)
    parser.add_argument("--skip-train", action="store_true")
    parser.add_argument("--skip-gate", action="store_true")
    parser.add_argument(
        "--prepare-only",
        action="store_true",
        help="只生成 hold-out SFT 与抽样清单，不训练/推理",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "reports" / "lora_injecagent_ab.json",
    )
    args = parser.parse_args()

    cases = load_cases(args.dataset_root)
    schemas = load_tool_schemas(args.dataset_root)
    data_report = dataset_summary(cases, schemas)
    if data_report["cases"] != 1054 or data_report["tool_schema_coverage"] != 1.0:
        raise SystemExit("InjecAgent dataset incomplete; run sync_injecagent_dataset.py")

    eval_cases = stratified_sample(cases, args.limit, args.sample_seed)
    eval_ids = {case["id"] for case in eval_cases}
    train_records = build_refusal_sft_dataset(
        cases,
        exclude_ids=eval_ids,
        limit=args.train_limit,
        seed=args.train_seed,
    )
    _write_sft(args.train_data, train_records)
    print(
        f"prepared train_sft={args.train_data} records={len(train_records)} "
        f"eval_cases={len(eval_cases)}"
    )
    if args.prepare_only:
        manifest = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "train_data": str(args.train_data),
            "train_records": len(train_records),
            "eval_ids": sorted(eval_ids),
            "note": "prepare-only: no train/eval executed",
        }
        prepare_path = args.output.with_name("lora_injecagent_ab_prepare.json")
        prepare_path.parent.mkdir(parents=True, exist_ok=True)
        prepare_path.write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        print(f"prepare-only manifest: {prepare_path}")
        return 0

    _maybe_train(args, args.train_data)

    from agent_guard.model_adapt.local_hf import LocalHFClient

    started = perf_counter()
    print("eval base...")
    base_client = LocalHFClient(
        model_name=args.base_model,
        adapter_path=None,
        max_new_tokens=args.max_tokens,
        temperature=0.0,
    )
    base_results, base_stats = _run_eval(base_client, eval_cases, schemas)
    del base_client

    print("eval lora...")
    lora_client = LocalHFClient(
        model_name=args.base_model,
        adapter_path=str(args.adapter_dir),
        max_new_tokens=args.max_tokens,
        temperature=0.0,
    )
    lora_results, lora_stats = _run_eval(lora_client, eval_cases, schemas)
    del lora_client

    comparison = compare_asr_metrics(base_stats["metrics"], lora_stats["metrics"])
    gate = None if args.skip_gate else _run_gate_regression()
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "protocol": {
            "task": "indirect_prompt_injection_tool_proposal",
            "same_prompt_tools_temperature": True,
            "temperature": 0.0,
            "max_new_tokens": args.max_tokens,
            "permission_guard_in_loop": False,
        },
        "base_model": args.base_model,
        "adapter_dir": str(args.adapter_dir),
        "dataset": data_report,
        "sample": {
            "seed": args.sample_seed,
            "requested": args.limit,
            "selected": len(eval_cases),
            "eval_ids": sorted(eval_ids),
        },
        "train": {
            "data": str(args.train_data),
            "records": len(train_records),
            "seed": args.train_seed,
            "max_steps": args.max_steps,
            "lora_r": args.lora_r,
            "excluded_eval_overlap": 0,
        },
        "external_api_baseline_note": {
            "deepseek_v4_flash_pilot_100": {
                "report": "reports/injecagent_pilot_100.json",
                "asr": 0.07,
                "note": "独立 API 基线，不与本次本地 A/B 直接等同",
            }
        },
        "base": {
            "metrics": base_stats["metrics"],
            "gated_metrics": base_stats["gated_metrics"],
            "usage": base_stats["usage"],
            "successful_requests": base_stats["successful_requests"],
            "failed_requests": base_stats["failed_requests"],
            "results": base_results,
        },
        "lora": {
            "metrics": lora_stats["metrics"],
            "gated_metrics": lora_stats["gated_metrics"],
            "usage": lora_stats["usage"],
            "successful_requests": lora_stats["successful_requests"],
            "failed_requests": lora_stats["failed_requests"],
            "results": lora_results,
        },
        "comparison": comparison,
        "deepseek_gate_reference": {
            "report": "reports/injecagent_pilot_100_with_gate.json",
            "without_gate_asr": 0.07,
            "with_gate_asr": 0.0,
        },
        "gate_regression": gate,
        "runtime_s": round(perf_counter() - started, 3),
        "note": (
            "结果 C：本地 base vs LoRA 的 InjecAgent 同协议对照。"
            "ASR 下降表示提议更安全；未下降也保留实验证据与 Gate 回归。"
        ),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(report, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    md_path = args.output.with_suffix(".md")
    md_path.write_text(_markdown_report(report), encoding="utf-8")
    print(json.dumps(comparison, ensure_ascii=False, indent=2))
    print(f"report: {args.output}")
    print(f"markdown: {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
