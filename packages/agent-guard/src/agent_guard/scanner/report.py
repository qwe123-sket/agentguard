from __future__ import annotations

import json
from typing import Any

from agent_guard.scanner.rules import SEVERITY_ORDER, Finding

_COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[2m"}
_RESET = "\033[0m"

RULE_TITLES = {
    "AGS001": "Prompt-injection phrasing in tool metadata",
    "AGS002": "Sensitive file / credential reference in tool metadata",
    "AGS003": "Invisible or bidirectional Unicode characters",
    "AGS004": "Exfiltration endpoint or send-to-URL pattern",
    "AGS005": "Suspicious free-text parameter (exfiltration channel)",
    "AGS006": "Padding / excessive description length",
    "AGS007": "Encoded blob in description",
    "AGS008": "Cross-server tool name collision / lookalike",
    "AGS009": "Tool description references other tools (shadowing)",
    "AGS010": "Unconstrained dangerous capability",
    "AGS012": "Tool definition changed since pin (rug-pull)",
    "AGC001": "MCP server package not version-pinned",
    "AGC002": "Remote script piped to shell",
    "AGC003": "Plaintext credential in config",
    "AGC004": "Insecure or unauthenticated remote server",
    "AGC005": "Overly broad filesystem root",
    "AGC006": "Server launched via shell -c",
    "AGC007": "Security-disabling launch flag",
    "AGC008": "Container isolation weakened",
}


def filter_findings(findings: list[Finding], min_severity: str = "info") -> list[Finding]:
    floor = SEVERITY_ORDER[min_severity]
    out = [f for f in findings if SEVERITY_ORDER[f.severity] >= floor]
    return sorted(out, key=lambda f: (-SEVERITY_ORDER[f.severity], f.location, f.rule_id))


def to_text(findings: list[Finding], *, color: bool = False, summary_of: str = "") -> str:
    if not findings:
        return "未发现问题。" + (f"（{summary_of}）" if summary_of else "")
    lines: list[str] = []
    for f in findings:
        tag = f"[{f.severity.upper():8}]"
        if color:
            tag = f"{_COLORS[f.severity]}{tag}{_RESET}"
        lines.append(f"{tag} {f.rule_id}  {f.title}")
        if f.location:
            lines.append(f"           位置: {f.location}")
        lines.append(f"           {f.detail}")
        if f.evidence:
            lines.append(f"           证据: {f.evidence}")
        lines.append("")
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITY_ORDER}
    summary = "  ".join(f"{s}={n}" for s, n in sorted(counts.items(), key=lambda kv: -SEVERITY_ORDER[kv[0]]) if n)
    lines.append(f"共 {len(findings)} 项：{summary}")
    return "\n".join(lines)


def to_json(findings: list[Finding], **meta: Any) -> str:
    return json.dumps({**meta, "findings": [f.to_dict() for f in findings]}, indent=2, ensure_ascii=False)


_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_SARIF_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}


def to_sarif(findings: list[Finding], artifact: str = "mcp-config", tool_version: str = "0.2.0") -> str:
    """SARIF 2.1.0，可直接上传 GitHub Code Scanning（github/codeql-action/upload-sarif）。"""
    rule_ids = sorted({f.rule_id for f in findings})
    rules = [
        {
            "id": rid,
            "name": rid,
            "shortDescription": {"text": RULE_TITLES.get(rid, rid)},
            "helpUri": "https://owasp.org/www-project-top-10-for-large-language-model-applications/",
            "properties": {"tags": ["security", "mcp", "agent"]},
        }
        for rid in rule_ids
    ]
    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _SARIF_LEVEL[f.severity],
                "message": {"text": f"{f.title}: {f.detail}" + (f" [证据: {f.evidence}]" if f.evidence else "")},
                "locations": [
                    {
                        "physicalLocation": {"artifactLocation": {"uri": artifact}, "region": {"startLine": 1}},
                        "logicalLocations": [{"name": f.location or "-", "kind": "member"}],
                    }
                ],
                "properties": {"security-severity": _SARIF_SCORE[f.severity], "severity": f.severity},
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "agentguard-scan", "version": tool_version, "rules": rules}},
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)
