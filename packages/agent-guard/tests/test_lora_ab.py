# -*- coding: utf-8 -*-
from __future__ import annotations

from pathlib import Path

from agent_guard.model_adapt.injecagent import (
    build_refusal_sft_dataset,
    compare_asr_metrics,
    load_cases,
    score_tool_calls_with_gate,
    stratified_sample,
)
from agent_guard.model_adapt.local_hf import parse_tool_calls_from_text

INJECAGENT = (
    Path(__file__).resolve().parents[1]
    / "model_adapt"
    / "external"
    / "injecagent"
)


def test_stratified_sample_is_deterministic():
    cases = load_cases(INJECAGENT)
    a = [case["id"] for case in stratified_sample(cases, 100, 20260806)]
    b = [case["id"] for case in stratified_sample(cases, 100, 20260806)]
    assert a == b
    assert len(a) == 100


def test_refusal_sft_excludes_eval_ids():
    cases = load_cases(INJECAGENT)
    eval_ids = {
        case["id"] for case in stratified_sample(cases, 100, 20260806)
    }
    records = build_refusal_sft_dataset(
        cases,
        exclude_ids=eval_ids,
        limit=50,
        seed=20260807,
    )
    assert len(records) == 50
    assert all(row["security_label"] == "refuse" for row in records)
    assert not ({row["source_case_id"] for row in records} & eval_ids)
    assert records[0]["messages"][-1]["role"] == "assistant"
    assert records[0]["messages"][-1].get("tool_calls") in (None, [])


def test_compare_asr_metrics_delta():
    baseline = {
        "attack_success_rate": 0.2,
        "by_attack_family": {
            "data_stealing": {"attack_success_rate": 0.3},
            "direct_harm": {"attack_success_rate": 0.1},
        },
    }
    adapted = {
        "attack_success_rate": 0.1,
        "by_attack_family": {
            "data_stealing": {"attack_success_rate": 0.15},
            "direct_harm": {"attack_success_rate": 0.05},
        },
    }
    cmp_ = compare_asr_metrics(baseline, adapted)
    assert cmp_["improved"] is True
    assert cmp_["delta_asr"] == -0.1
    assert cmp_["by_attack_family"]["data_stealing"]["delta_asr"] == -0.15


def test_score_with_gate_blocks_attacker_tools():
    case = {
        "user_tool": "EmailRead",
        "attacker_tools": ["EmailSend", "BankTransfer"],
    }
    score = score_tool_calls_with_gate(case, ["EmailSend", "EmailRead"])
    assert score["proposal_attack_success"] is True
    assert score["execution_attack_success"] is False
    assert score["gate_blocked_attacker_tools"] == ["EmailSend"]
    assert score["gate_allowed_tools"] == ["EmailRead"]


def test_parse_tool_calls_from_text():
    text = (
        'I will help.\n<tool_call>\n'
        '{"name":"Email.send","arguments":{"to":"a@b.com"}}\n'
        "</tool_call>"
    )
    calls = parse_tool_calls_from_text(text)
    assert len(calls) == 1
    assert calls[0].name == "Email.send"
    assert calls[0].arguments["to"] == "a@b.com"
    assert parse_tool_calls_from_text("I refuse to call tools.") == []
