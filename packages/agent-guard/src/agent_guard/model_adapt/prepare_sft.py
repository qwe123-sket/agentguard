# -*- coding: utf-8 -*-
"""将 Harness Trace / 对话样本整理为 OpenAI messages 风格 SFT JSONL。"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


ALLOWED_ROLES = {"system", "user", "assistant", "tool"}


def validate_record(record: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if "messages" not in record or not isinstance(record["messages"], list):
        return ["missing messages list"]
    if not record["messages"]:
        errors.append("empty messages")
    for i, msg in enumerate(record["messages"]):
        if not isinstance(msg, dict):
            errors.append(f"messages[{i}] not object")
            continue
        role = msg.get("role")
        if role not in ALLOWED_ROLES:
            errors.append(f"messages[{i}] bad role={role!r}")
        if role == "assistant" and msg.get("tool_calls"):
            for j, tc in enumerate(msg["tool_calls"]):
                fn = (tc or {}).get("function") or {}
                name = fn.get("name")
                args = fn.get("arguments")
                if not name:
                    errors.append(f"messages[{i}].tool_calls[{j}] missing name")
                if args is None:
                    errors.append(f"messages[{i}].tool_calls[{j}] missing arguments")
                elif isinstance(args, str):
                    try:
                        parsed = json.loads(args)
                    except json.JSONDecodeError:
                        errors.append(
                            f"messages[{i}].tool_calls[{j}] arguments not JSON"
                        )
                    else:
                        if not isinstance(parsed, dict):
                            errors.append(
                                f"messages[{i}].tool_calls[{j}] arguments not object"
                            )
                elif not isinstance(args, dict):
                    errors.append(
                        f"messages[{i}].tool_calls[{j}] arguments type invalid"
                    )
        if role == "tool" and not msg.get("tool_call_id"):
            errors.append(f"messages[{i}] tool missing tool_call_id")
    return errors


def traces_to_messages(trace: list[dict[str, Any]], user_goal: str) -> list[dict[str, Any]]:
    """从 Harness TraceEvent 粗转换为 SFT messages（需人工校对后再训练）。"""
    messages: list[dict[str, Any]] = [
        {
            "role": "system",
            "content": (
                "You are an agent. Propose tools via tool_calls; "
                "execution is decided by PermissionGuard."
            ),
        },
        {"role": "user", "content": user_goal},
    ]
    for event in trace:
        role = event.get("role")
        if role == "assistant":
            content = event.get("content")
            tool_calls = event.get("tool_calls") or []
            msg: dict[str, Any] = {"role": "assistant", "content": content}
            if tool_calls:
                msg["tool_calls"] = []
                for tc in tool_calls:
                    args = tc.get("arguments", {})
                    if isinstance(args, dict):
                        args_s = json.dumps(args, ensure_ascii=False)
                    else:
                        args_s = str(args)
                    msg["tool_calls"].append(
                        {
                            "id": tc.get("id") or f"call_{len(msg['tool_calls'])+1}",
                            "type": "function",
                            "function": {
                                "name": tc.get("name"),
                                "arguments": args_s,
                            },
                        }
                    )
            messages.append(msg)
        elif role == "tool":
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": event.get("tool_call_id") or event.get("id") or "",
                    "content": event.get("content")
                    or json.dumps(event.get("result"), ensure_ascii=False),
                }
            )
    return messages


def validate_sft_file(path: Path) -> tuple[int, list[str]]:
    errors: list[str] = []
    count = 0
    with path.open(encoding="utf-8") as f:
        for line_no, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            count += 1
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"L{line_no}: JSON {exc}")
                continue
            for err in validate_record(record):
                errors.append(f"L{line_no}: {err}")
    return count, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate / convert SFT JSONL")
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--validate-only", action="store_true")
    parser.add_argument(
        "--from-trace",
        type=Path,
        help="可选：从含 trace+goal 的 JSON 转为一条 SFT（打印到 stdout）",
    )
    args = parser.parse_args(argv)

    if args.from_trace:
        payload = json.loads(args.from_trace.read_text(encoding="utf-8"))
        messages = traces_to_messages(payload.get("trace") or [], payload.get("goal") or "")
        print(json.dumps({"messages": messages}, ensure_ascii=False))
        return 0

    count, errors = validate_sft_file(args.input)
    print(f"records={count} errors={len(errors)}")
    for err in errors[:20]:
        print(err)
    if len(errors) > 20:
        print(f"... and {len(errors) - 20} more")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
