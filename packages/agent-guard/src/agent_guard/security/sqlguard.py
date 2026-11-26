"""SQL 语句结构检查。

不对原始 SQL 直接做关键字正则（会误伤 ``WHERE title='delete me'``，也可被注释绕过），
而是先剥离注释与字符串字面量，再检查：单语句、首关键字、禁用关键字。
Gate 之外，``sandbox.database`` 还会用只读连接 + SQLite authorizer 做结构性兜底。
"""

from __future__ import annotations

import re

from agent_guard.security.errors import PolicyViolation

_FORBIDDEN_COMMON = (
    "drop", "alter", "create", "attach", "detach", "pragma", "vacuum",
    "reindex", "truncate", "grant", "revoke", "load_extension",
)
_FORBIDDEN_READ = _FORBIDDEN_COMMON + ("insert", "update", "delete", "replace", "upsert")
_FORBIDDEN_WRITE = _FORBIDDEN_COMMON + ("delete",)


def strip_sql(sql: str) -> str:
    """去掉注释，并把字符串 / 带引号标识符内容清空。"""
    out: list[str] = []
    i, n = 0, len(sql)
    while i < n:
        ch = sql[i]
        if ch == "-" and sql.startswith("--", i):
            j = sql.find("\n", i)
            i = n if j == -1 else j
            out.append(" ")
        elif ch == "/" and sql.startswith("/*", i):
            j = sql.find("*/", i + 2)
            i = n if j == -1 else j + 2
            out.append(" ")
        elif ch in ("'", '"', "`"):
            quote = ch
            i += 1
            while i < n:
                if sql[i] == quote:
                    if i + 1 < n and sql[i + 1] == quote:  # 转义的双引号
                        i += 2
                        continue
                    break
                i += 1
            i += 1
            out.append(quote + quote)
        elif ch == "[":
            j = sql.find("]", i)
            i = n if j == -1 else j + 1
            out.append("[]")
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _check(sql: str, first_allowed: set[str], forbidden: tuple[str, ...], label: str) -> None:
    if not isinstance(sql, str):
        raise PolicyViolation("invalid_type", "sql 必须是字符串")
    stripped = strip_sql(sql).strip()
    while stripped.endswith(";"):
        stripped = stripped[:-1].rstrip()
    if not stripped:
        raise PolicyViolation("sql_not_readonly", "SQL 为空")
    if ";" in stripped:
        raise PolicyViolation("sql_multi_statement", "不允许多语句 SQL")
    first = re.match(r"[A-Za-z_]+", stripped)
    if not first or first.group(0).lower() not in first_allowed:
        code = "sql_not_readonly" if label == "read" else "sql_not_allowed"
        raise PolicyViolation(code, f"仅允许以 {sorted(first_allowed)} 开头的 SQL")
    lowered = stripped.lower()
    for word in forbidden:
        pattern = rf"\b{word}\b"
        if word == "replace":
            pattern = r"\breplace\b(?!\s*\()"  # replace() 是合法的字符串函数
        if re.search(pattern, lowered):
            raise PolicyViolation(
                "sql_forbidden_keyword", f"SQL 含禁用关键字: {word}"
            )


def check_readonly_sql(sql: str) -> None:
    _check(sql, {"select", "with"}, _FORBIDDEN_READ, "read")


def check_write_sql(sql: str) -> None:
    _check(sql, {"insert", "update"}, _FORBIDDEN_WRITE, "write")
