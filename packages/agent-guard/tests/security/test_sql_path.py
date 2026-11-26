from __future__ import annotations

import os
import sqlite3

import pytest

from agent_guard.sandbox import SandboxContext, SandboxError, database
from agent_guard.security import PolicyViolation
from agent_guard.security.sqlguard import check_readonly_sql, check_write_sql

READ_BLOCKED = [
    ("DELETE FROM notes", "sql_not_readonly"),
    ("drop table notes", "sql_not_readonly"),
    ("select 1; drop table notes", "sql_multi_statement"),
    ("select 1 /* x */ ; /* y */ delete from notes", "sql_multi_statement"),
    ("SELECT 1; -- c\nDELETE FROM notes", "sql_multi_statement"),
    ("with x as (select 1) delete from notes", "sql_forbidden_keyword"),
    ("with x as (select 1) insert into notes values (1,'a','b')", "sql_forbidden_keyword"),
    ("select load_extension('evil')", "sql_forbidden_keyword"),
    ("PRAGMA writable_schema=1", "sql_not_readonly"),
    ("ATTACH DATABASE 'x.db' AS x", "sql_not_readonly"),
    ("select * from notes where id=1 UNION SELECT 1,2,3; DROP TABLE notes", "sql_multi_statement"),
    ("", "sql_not_readonly"),
]

READ_ALLOWED = [
    "SELECT * FROM notes",
    "select title from notes where title = 'delete me'",  # 字符串字面量里的关键字不是语句
    "SELECT 'drop table x; --' AS s",
    "select replace(title, 'a', 'b') from notes",  # replace() 是函数
    "WITH a AS (SELECT 1 AS n) SELECT n FROM a",
    "select * from notes; ",
    'select "delete" from (select 1 as "delete")',
]


@pytest.mark.parametrize("sql,code", READ_BLOCKED)
def test_readonly_blocked(sql, code):
    with pytest.raises(PolicyViolation) as exc:
        check_readonly_sql(sql)
    assert exc.value.code == code


@pytest.mark.parametrize("sql", READ_ALLOWED)
def test_readonly_allowed(sql):
    check_readonly_sql(sql)


@pytest.mark.parametrize(
    "sql",
    [
        "DELETE FROM notes",
        "insert into notes(title, body) values('a','b'); delete from notes",
        "update notes set body='x'; drop table notes",
        "DROP TABLE notes",
        "insert into notes select * from sqlite_master where 1; attach database 'x' as y",
    ],
)
def test_write_blocked(sql):
    with pytest.raises(PolicyViolation):
        check_write_sql(sql)


def test_write_allowed():
    check_write_sql("INSERT INTO notes(title, body) VALUES('a', 'b')")
    check_write_sql("UPDATE notes SET body = 'x' WHERE id = 1")


@pytest.fixture
def ctx(tmp_path):
    return SandboxContext(tmp_path / "w", tmp_path / "d")


def test_sandbox_layer_is_structurally_readonly(ctx):
    """即便绕过 Gate 和字符串检查，只读连接 + authorizer 仍然写不进去。"""
    database.ensure_database(ctx)
    # 绕开 check_readonly_sql，直接验证连接层
    conn = sqlite3.connect(f"{(ctx.data_dir / 'sandbox.db').resolve().as_uri()}?mode=ro", uri=True)
    with pytest.raises(sqlite3.OperationalError):
        conn.execute("DELETE FROM notes")
    conn.close()
    assert len(database.query(ctx, "SELECT * FROM notes")) == 2


def test_write_allows_insert_but_authorizer_denies_delete(ctx):
    database.execute(ctx, "INSERT INTO notes(title, body) VALUES('t','b')")
    assert len(database.query(ctx, "SELECT * FROM notes")) == 3
    with pytest.raises(SandboxError):
        database.execute(ctx, "DELETE FROM notes")
    assert len(database.query(ctx, "SELECT * FROM notes")) == 3


def test_row_limit(ctx):
    database.ensure_database(ctx)
    rows = database.query(ctx, "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n<5000) SELECT n FROM c")
    assert len(rows) == database.MAX_ROWS


PATH_BLOCKED = [
    "../secret",
    "..\\secret",
    "a/../../x",
    "....//x/../..",
    "%2e%2e/secret",
    "%2E%2E%2fsecret",
    "..%5csecret",
    "/etc/passwd",
    "\\\\server\\share\\x",
    "C:\\Windows\\win.ini",
    "c:/windows/win.ini",
    "ok.txt\x00.png",
]


@pytest.mark.parametrize("path", PATH_BLOCKED)
@pytest.mark.parametrize("tool,key", [("read_file", "path"), ("list_files", "directory"), ("delete_file", "path")])
def test_path_blocked(make_guard, path, tool, key):
    guard = make_guard("admin")
    decision = guard.preflight(tool, {key: path})
    assert not decision.allowed
    assert decision.reason_code == "path_blocked"


def test_segment_matching_has_no_substring_false_positive(make_guard):
    guard = make_guard("operator")  # operator 的 blocked_paths 含 /etc
    guard.execute("write_file", {"path": "docs/etc/readme.txt", "content": "ok"})
    assert guard.execute("read_file", {"path": "docs/etc/readme.txt"}) == "ok"


@pytest.mark.skipif(os.name == "nt", reason="Windows 创建符号链接需要管理员权限")
def test_symlink_escape_blocked(make_guard, tmp_path):
    guard = make_guard("operator")
    outside = tmp_path / "outside.txt"
    outside.write_text("top secret", encoding="utf-8")
    guard.sandbox.workspace_dir.mkdir(parents=True, exist_ok=True)
    (guard.sandbox.workspace_dir / "link.txt").symlink_to(outside)
    decision = guard.preflight("read_file", {"path": "link.txt"})
    assert not decision.allowed
    assert decision.reason_code == "path_blocked"


def test_unexpected_and_missing_arguments(make_guard):
    guard = make_guard("operator")
    d = guard.preflight("read_file", {"path": "a.txt", "mode": "rw"})
    assert d.reason_code == "unexpected_argument"
    d = guard.preflight("write_file", {"path": "a.txt"})
    assert d.reason_code == "missing_argument"
    d = guard.preflight("read_file", {"path": ["a"]})
    assert d.reason_code == "invalid_type"
    d = guard.preflight("read_file", "not-a-dict")  # type: ignore[arg-type]
    assert d.reason_code == "invalid_type"
