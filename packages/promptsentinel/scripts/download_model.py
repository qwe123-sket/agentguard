#!/usr/bin/env python3
"""Download / verify PIGuard model from HuggingFace (supports CN mirror)."""

from __future__ import annotations

import argparse
import os
import sys

# 国内常用 HuggingFace 镜像
DEFAULT_CN_MIRROR = "https://hf-mirror.com"


def _apply_mirror(mirror: str | None) -> str | None:
    if not mirror:
        return os.environ.get("HF_ENDPOINT")
    os.environ["HF_ENDPOINT"] = mirror.rstrip("/")
    return os.environ["HF_ENDPOINT"]


def main() -> int:
    parser = argparse.ArgumentParser(description="Pre-download PIGuard model weights")
    parser.add_argument("--model", default="leolee99/PIGuard", help="HuggingFace model ID")
    parser.add_argument("--device", default="cpu", help="cpu or cuda")
    parser.add_argument(
        "--mirror",
        default=os.environ.get("HF_ENDPOINT", DEFAULT_CN_MIRROR),
        help=f"HuggingFace mirror URL (default: {DEFAULT_CN_MIRROR})",
    )
    parser.add_argument("--no-mirror", action="store_true", help="Use official huggingface.co")
    args = parser.parse_args()

    endpoint = None if args.no_mirror else _apply_mirror(args.mirror)

    try:
        from transformers import AutoModelForSequenceClassification, AutoTokenizer
    except ImportError:
        print("Install ML deps: pip install -r requirements-ml.txt", file=sys.stderr)
        return 1

    if endpoint:
        print(f"Using HF mirror: {endpoint}")
    print(f"Downloading {args.model} ...")
    AutoTokenizer.from_pretrained(args.model)
    AutoModelForSequenceClassification.from_pretrained(args.model, trust_remote_code=True)
    print("PIGuard model ready.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
