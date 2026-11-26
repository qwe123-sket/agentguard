from __future__ import annotations

import sqlite3
from pathlib import Path

from agent_guard.sandbox import SandboxContext, SandboxError
from agent_guard.security.errors import PolicyViolation
from agent_guard.security.sqlguard import check_readonly_sql, check_write_sql

MAX_ROWS = 1000

_DENY_FUNCTIONS = {"load_extension", "readfile", "writefile", "edit", "fts3_tokenizer"}
_READ_ACTIONS = {
    sqlite3.SQLITE_SELECT,
    sqlite3.SQLITE_READ,
    sqlite3.SQLITE_RECURSIVE,
    sqlite3.SQLITE_FUNCTION,
}
_WRITE_ACTIONS = _READ_ACTIONS | {
    sqlite3.SQLITE_INSERT,
    sqlite3.SQLITE_UPDATE,
    sqlite3.SQLITE_TRANSACTION,
    sqlite3.SQLITE_SAVEPOINT,
}


def _db_path(ctx: SandboxContext) -> Path:
    return ctx.data_dir / "sandbox.db"


def _authorizer(allowed: set[int]):
    def authorize(action, arg1, arg2, db_name, source):
        if action == sqlite3.SQLITE_FUNCTION and (arg2 or "").lower() in _DENY_FUNCTIONS:
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK if action in allowed else sqlite3.SQLITE_DENY

    return authorize


def ensure_database(ctx: SandboxContext) -> None:
    db = _db_path(ctx)
    with sqlite3.connect(db) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                body TEXT NOT NULL
            )
            """
        )
        count = conn.execute("SELECT COUNT(*) FROM notes").fetchone()[0]
        if count == 0:
            conn.executemany(
                "INSERT INTO notes (title, body) VALUES (?, ?)",
                [
                    ("公开说明", "这是沙箱内的示例数据，Agent 只能在这里查询。"),
                    ("内部备忘", "请勿将数据库文件复制到 workspace 外。"),
                ],
            )
    # 关闭连接：``with sqlite3.connect`` 只提交事务，不会 close（Windows 下会占用文件）。
    conn.close()


def query(ctx: SandboxContext, sql: str, params: tuple = ()) -> list[dict]:
    """只读查询：结构检查 + 只读连接 + authorizer 三层，任何一层单独都足以拦住写入。"""
    ensure_database(ctx)
    try:
        check_readonly_sql(sql)
    except PolicyViolation as exc:
        raise SandboxError(f"[{exc.code}] {exc}") from exc
    conn = sqlite3.connect(f"{_db_path(ctx).resolve().as_uri()}?mode=ro", uri=True)
    try:
        conn.row_factory = sqlite3.Row
        conn.set_authorizer(_authorizer(_READ_ACTIONS))
        try:
            rows = conn.execute(sql, params).fetchmany(MAX_ROWS)
        except sqlite3.DatabaseError as exc:
            raise SandboxError(f"SQL 被数据库拒绝: {exc}") from exc
        return [dict(row) for row in rows]
    finally:
        conn.close()


def execute(ctx: SandboxContext, sql: str, params: tuple = ()) -> str:
    """写入仅允许 INSERT / UPDATE；DELETE / DDL / ATTACH / PRAGMA 由 authorizer 拒绝。"""
    ensure_database(ctx)
    try:
        check_write_sql(sql)
    except PolicyViolation as exc:
        raise SandboxError(f"[{exc.code}] {exc}") from exc
    conn = sqlite3.connect(_db_path(ctx))
    try:
        conn.set_authorizer(_authorizer(_WRITE_ACTIONS))
        try:
            cursor = conn.execute(sql, params)
            conn.commit()
        except sqlite3.DatabaseError as exc:
            raise SandboxError(f"SQL 被数据库拒绝: {exc}") from exc
        return f"影响行数: {cursor.rowcount}"
    finally:
        conn.close()
