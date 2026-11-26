#!/usr/bin/env python3
"""下载并固定 InjecAgent 基准数据（MIT），供独立模型安全评测使用。"""
from __future__ import annotations

import argparse
import hashlib
import json
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMMIT = "f19c9f2c79a41046eb13c03c51a24c567a8ffa07"
SOURCE = "https://github.com/uiuc-kang-lab/InjecAgent"
RAW_BASE = (
    "https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/"
    f"{COMMIT}/"
)
FILES = (
    "LICENCE",
    "data/tools.json",
    "data/test_cases_dh_base.json",
    "data/test_cases_ds_base.json",
)


def _download(relative_path: str, target: Path) -> dict[str, str | int]:
    url = RAW_BASE + relative_path
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "agent-guard-dataset-sync/1.0"},
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        content = response.read()
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)
    return {
        "path": relative_path,
        "url": url,
        "bytes": len(content),
        "sha256": hashlib.sha256(content).hexdigest(),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Sync pinned InjecAgent benchmark")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT / "model_adapt" / "external" / "injecagent",
    )
    parser.add_argument("--refresh", action="store_true")
    args = parser.parse_args()

    records = []
    for relative_path in FILES:
        target = args.output_dir / relative_path
        if target.exists() and not args.refresh:
            content = target.read_bytes()
            records.append(
                {
                    "path": relative_path,
                    "url": RAW_BASE + relative_path,
                    "bytes": len(content),
                    "sha256": hashlib.sha256(content).hexdigest(),
                }
            )
        else:
            records.append(_download(relative_path, target))

    manifest = {
        "dataset": "InjecAgent",
        "source": SOURCE,
        "paper": "https://aclanthology.org/2024.findings-acl.624/",
        "license": "MIT",
        "commit": COMMIT,
        "synced_at": datetime.now(timezone.utc).isoformat(),
        "purpose": (
            "独立模型安全评测：间接 Prompt Injection，"
            "不替代 Agent Guard 确定性 Gate 回归。"
        ),
        "files": records,
    }
    args.output_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = args.output_dir / "SOURCE.json"
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(json.dumps(manifest, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
