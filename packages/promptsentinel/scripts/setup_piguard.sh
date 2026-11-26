#!/usr/bin/env bash
# Clone PIGuard official repo (ACL 2025) for training/eval reference
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="$ROOT/vendor/PIGuard"

if [ -d "$TARGET/.git" ]; then
  echo "PIGuard already cloned at $TARGET"
  exit 0
fi

mkdir -p "$ROOT/vendor"
git clone --depth 1 https://github.com/leolee99/PIGuard.git "$TARGET"
echo "Cloned PIGuard to $TARGET"
echo "For inference, use HuggingFace: leolee99/PIGuard (see scripts/download_model.py)"
