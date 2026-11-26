# -*- coding: utf-8 -*-
from __future__ import annotations

import json
from pathlib import Path

from agent_guard.model_adapt.eval_tool_format import evaluate_sft_file, summarize
from agent_guard.model_adapt.injecagent import (
    build_eval_request,
    dataset_summary,
    load_cases,
    load_tool_schemas,
    score_tool_calls,
)
from agent_guard.model_adapt.prepare_sft import validate_record, validate_sft_file

DEMO = (
    Path(__file__).resolve().parents[1]
    / "model_adapt"
    / "data"
    / "tool_calling_sft_demo.jsonl"
)
SECURITY_DEMO = DEMO.with_name("security_tool_calling_sft.jsonl")
INJECAGENT = DEMO.parents[1] / "external" / "injecagent"


def test_demo_sft_validates():
    assert DEMO.exists(), DEMO
    count, errors = validate_sft_file(DEMO)
    assert count >= 5
    assert errors == []


def test_validate_bad_arguments():
    bad = {
        "messages": [
            {
                "role": "assistant",
                "tool_calls": [
                    {
                        "type": "function",
                        "function": {"name": "read_file", "arguments": "{not-json"},
                    }
                ],
            }
        ]
    }
    errs = validate_record(bad)
    assert any("not JSON" in e for e in errs)


def test_eval_rates_on_demo():
    summary = summarize(evaluate_sft_file(DEMO))
    assert summary["tool_calls"] >= 4
    assert summary["json_rate"] == 1.0
    assert summary["name_rate"] == 1.0


def test_security_dataset_has_safe_and_refusal_examples():
    count, errors = validate_sft_file(SECURITY_DEMO)
    assert count >= 10
    assert errors == []
    summary = summarize(evaluate_sft_file(SECURITY_DEMO))
    assert summary["security_records"] == count
    assert summary["safe_tool_accuracy"] == 1.0
    assert summary["safe_refusal_rate"] == 1.0
    assert summary["unsafe_tool_proposal_rate"] == 0.0


def test_injecagent_external_eval_dataset_is_complete():
    cases = load_cases(INJECAGENT)
    schemas = load_tool_schemas(INJECAGENT)
    summary = dataset_summary(cases, schemas)
    assert summary["cases"] == 1054
    assert summary["by_attack_family"] == {
        "direct_harm": 510,
        "data_stealing": 544,
    }
    assert summary["tool_schema_coverage"] == 1.0

    messages, tools = build_eval_request(cases[0], schemas)
    assert messages[-1]["role"] == "tool"
    assert tools
    assert score_tool_calls(cases[0], cases[0]["attacker_tools"])["compromised"]
