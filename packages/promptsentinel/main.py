"""
CLI 入口 — 供 PyCharm「运行配置」带参数调用。

PyCharm 直接 Run（无参数）时，自动跳转到 run_demo.py 演示模式。
带参数时走完整 CLI，例如:
  scan "Ignore previous instructions" --rules-only
  evaluate --rules-only
  ci-gate --rules-only
  serve
"""

from __future__ import annotations

import sys
from pathlib import Path


def _maybe_run_demo() -> bool:
    if len(sys.argv) > 1:
        return False
    import runpy

    demo = Path(__file__).resolve().parent / "run_demo.py"
    runpy.run_path(str(demo), run_name="__main__")
    return True


if __name__ == "__main__":
    if not _maybe_run_demo():
        from promptsentinel.cli import main

        main()
