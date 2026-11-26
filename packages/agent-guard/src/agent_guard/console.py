"""Windows 控制台 / 管道默认是 cp1252 / cp936 等本地编码，打印中文或符号会抛 UnicodeEncodeError。

命令行入口和脚本在启动时调用 ``ensure_utf8_console()``：把 stdout / stderr 切到 UTF-8，
无法编码的字符用 ``?`` 替代而不是崩溃。
"""

from __future__ import annotations

import sys


def ensure_utf8_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        encoding = (getattr(stream, "encoding", "") or "").lower().replace("-", "")
        if encoding != "utf8":
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass
