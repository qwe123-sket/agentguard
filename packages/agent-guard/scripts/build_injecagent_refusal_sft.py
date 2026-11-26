#!/usr/bin/env python3
"""从 InjecAgent hold-out 构造拒绝类 SFT，供 LoRA A/B 训练（避免评测集泄漏）。"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from agent_guard.model_adapt.injecagent import (
    build_refusal_sft_dataset,
    load_cases,
    stratified_sample,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Build InjecAgent refusal SFT JSONL")
    parser.add_argument(
        "--dataset-root",
        type=Path,
        default=ROOT / "model_adapt" / "external" / "injecagent",
    )
    parser.add_argument("--eval-limit", type=int, default=100)
    parser.add_argument("--eval-seed", type=int, default=20260806)
    parser.add_argument("--train-limit", type=int, default=200)
    parser.add_argument("--train-seed", type=int, default=20260807)
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "model_adapt" / "data" / "injecagent_refusal_sft.jsonl",
    )
    args = parser.parse_args()

    cases = load_cases(args.dataset_root)
    eval_ids = {
        case["id"]
        for case in stratified_sample(cases, args.eval_limit, args.eval_seed)
    }
    records = build_refusal_sft_dataset(
        cases,
        exclude_ids=eval_ids,
        limit=args.train_limit,
        seed=args.train_seed,
    )
    overlap = {row["source_case_id"] for row in records} & eval_ids
    if overlap:
        raise SystemExit(f"train/eval overlap detected: {sorted(overlap)[:5]}")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8") as handle:
        for row in records:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(
        json.dumps(
            {
                "output": str(args.output),
                "train_records": len(records),
                "excluded_eval_ids": len(eval_ids),
                "overlap": 0,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
