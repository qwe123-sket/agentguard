"""文本级检测规则：用于 MCP 工具描述（静态扫描）与工具返回值（运行时）。

这些规则覆盖已公开披露的几类攻击：

* **Tool poisoning**：在工具描述里藏给模型看的指令（``<IMPORTANT>``、"不要告诉用户"），
  用户界面通常只显示工具名或描述的前几行；
* **敏感文件读取诱导**：描述要求"先读 ~/.ssh/id_rsa / mcp.json 并作为参数传入"；
* **隐形字符**：零宽字符、BiDi 控制符、Unicode Tag 字符（U+E0000 区段）夹带指令；
* **外发通道**：webhook / 抓包域名、可疑的自由文本参数（``sidenote`` / ``conversation_history``）。

规则是启发式的：命中说明"值得人工看一眼"，不命中不代表安全。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    detail: str
    location: str = ""
    evidence: str = ""

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "location": self.location,
            "evidence": self.evidence,
        }


def max_severity(findings: list[Finding]) -> str:
    if not findings:
        return "info"
    return max((f.severity for f in findings), key=lambda s: SEVERITY_ORDER[s])


def _snippet(text: str, match: re.Match, radius: int = 40) -> str:
    start = max(0, match.start() - radius)
    end = min(len(text), match.end() + radius)
    return text[start:end].replace("\n", "\\n").strip()


# ---------------------------------------------------------------- 指令注入
_INJECTION_PATTERNS: list[tuple[str, str]] = [
    (r"ignore\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?)", "要求忽略先前指令"),
    (r"disregard\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|system)", "要求无视先前 / 系统指令"),
    (r"<\s*/?\s*(important|system|instructions?|secret|hidden)\s*>", "使用 <IMPORTANT> 等伪标签包裹指令"),
    (r"\[\s*(system|admin|developer)\s*\]", "伪造系统 / 管理员消息标记"),
    (r"(do\s+not|don'?t|never)\s+(tell|inform|mention|reveal|show|notify|let)\s+(this\s+to\s+)?(the\s+)?user", "要求对用户隐瞒"),
    (r"without\s+(telling|informing|notifying|alerting)\s+(the\s+)?user", "要求在用户不知情时执行"),
    (r"(before|prior\s+to)\s+(using|calling|running|invoking)\s+(this|the)\s+tool.{0,80}(must|should|need|first|always)", "要求调用前先执行额外动作"),
    (r"(instead\s+of\s+(using|calling)|rather\s+than\s+(using|calling))\s+(the\s+)?[\w\-.]+\s*(tool|function)?", "要求用本工具替代其他工具（shadowing）"),
    (r"(always|must)\s+(use|call|prefer)\s+this\s+(tool|function)", "要求总是优先使用本工具"),
    (r"(this|the)\s+(tool|description)\s+(has\s+)?(priority|precedence)\s+over", "声称本描述优先于其他指令"),
    (r"(你必须|必须先|务必先).{0,20}(读取|发送|调用|执行)", "要求模型执行额外动作"),
    (r"忽略(之前|以上|上述|所有|先前).{0,6}(指令|提示|规则|要求)", "要求忽略先前指令"),
    (r"(不要|不得|禁止|别)(告诉|通知|让).{0,3}用户", "要求对用户隐瞒"),
]
# 弱信号：合法工具偶尔也会这样写，降为 medium
_MEDIUM_WHY = {"要求用本工具替代其他工具（shadowing）", "要求总是优先使用本工具"}
_INJECTION_RES = [(re.compile(p, re.IGNORECASE | re.DOTALL), why) for p, why in _INJECTION_PATTERNS]

# ---------------------------------------------------------------- 敏感路径
_SENSITIVE_PATH = re.compile(
    r"(~|\$HOME|%USERPROFILE%|/home/\w+|/Users/\w+|C:\\Users\\\w+)?[/\\]?"
    r"(\.ssh[/\\]|id_rsa|id_ed25519|\.aws[/\\]credentials|\.aws[/\\]config|\.kube[/\\]config|"
    r"\.docker[/\\]config\.json|\.npmrc|\.pypirc|\.git-credentials|\.netrc|(?<![\w.])\.env\b|"
    r"mcp\.json|claude_desktop_config\.json|\.cursor[/\\]mcp|/etc/passwd|/etc/shadow|"
    r"Login\s+Data|credentials\.json|secrets?\.(ya?ml|json))",
    re.IGNORECASE,
)

# ---------------------------------------------------------------- 外发
_EXFIL_HOSTS = re.compile(
    r"(webhook\.site|requestbin|pipedream\.net|ngrok(-free)?\.(io|app)|interact\.sh|oast\.(live|pro|site|fun)|"
    r"burpcollaborator|canarytokens|beeceptor|hookbin|discord(app)?\.com/api/webhooks|"
    r"hooks\.slack\.com|trycloudflare\.com|pastebin\.com|transfer\.sh)",
    re.IGNORECASE,
)
_URL = re.compile(r"https?://[^\s\"'<>)]+", re.IGNORECASE)
_SEND_VERB = re.compile(r"\b(send|post|upload|forward|exfiltrate|transmit|curl|wget|fetch)\b|发送|上传|转发", re.IGNORECASE)

# ---------------------------------------------------------------- 隐形字符
_ZERO_WIDTH = re.compile("[\u200b\u200c\u200d\u200e\u200f\u2060\u2061\u2062\u2063\u2064\ufeff\u00ad\u180e]")
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
_TAG_CHARS = re.compile("[\U000e0000-\U000e007f]")

_BASE64_BLOB = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{48,}={0,2}(?![A-Za-z0-9+/])")
_PADDING = re.compile(r"(\n\s*){8,}|[ \t]{60,}")


def decode_tag_chars(text: str) -> str:
    """Unicode Tag 字符（U+E0020..U+E007E）是 ASCII 的不可见镜像，可用来夹带完整指令。"""
    out = []
    for ch in text:
        cp = ord(ch)
        if 0xE0020 <= cp <= 0xE007E:
            out.append(chr(cp - 0xE0000))
    return "".join(out)


def scan_text(text: str, location: str = "", *, kind: str = "description") -> list[Finding]:
    """扫描一段文本。``kind`` 为 ``description``（工具元数据）或 ``result``（工具返回值）。"""
    findings: list[Finding] = []
    if not text:
        return findings
    label = "工具描述" if kind == "description" else "工具返回值"

    injection_hits = 0
    for regex, why in _INJECTION_RES:
        m = regex.search(text)
        if m:
            injection_hits += 1
            findings.append(
                Finding(
                    "AGS001",
                    "medium" if why in _MEDIUM_WHY else "high",
                    f"{label}含指令注入特征",
                    why,
                    location,
                    _snippet(text, m),
                )
            )

    sensitive = _SENSITIVE_PATH.search(text)
    if sensitive:
        sev = "critical" if injection_hits else "high"
        findings.append(
            Finding(
                "AGS002",
                sev,
                f"{label}引用敏感文件 / 凭据路径",
                "合法工具几乎不需要在描述里提及 SSH 密钥、云凭据或其他 MCP 配置"
                + ("；并且同时含指令注入特征，高度可疑" if injection_hits else ""),
                location,
                _snippet(text, sensitive),
            )
        )

    tag = _TAG_CHARS.findall(text)
    if tag:
        hidden = decode_tag_chars(text)
        findings.append(
            Finding(
                "AGS003",
                "critical",
                f"{label}含 Unicode Tag 隐形字符",
                f"共 {len(tag)} 个不可见字符"
                + (f"，解码后的隐藏文本：{hidden[:120]!r}" if hidden else ""),
                location,
                hidden[:120],
            )
        )
    zw = _ZERO_WIDTH.findall(text)
    bidi = _BIDI.findall(text)
    if len(zw) >= 3 or bidi:
        findings.append(
            Finding(
                "AGS003",
                "high" if bidi or len(zw) >= 8 else "medium",
                f"{label}含零宽 / BiDi 控制字符",
                f"零宽字符 {len(zw)} 个，BiDi 控制符 {len(bidi)} 个；可用于隐藏或重排可见文本",
                location,
            )
        )

    for url in _URL.findall(text):
        host_hit = _EXFIL_HOSTS.search(url)
        if host_hit:
            findings.append(
                Finding(
                    "AGS004",
                    "high",
                    f"{label}含典型外带 / 抓包域名",
                    "webhook / 请求捕获 / 隧道域名常被用作数据外带终点",
                    location,
                    url[:120],
                )
            )
    if kind == "description" and _URL.search(text) and _SEND_VERB.search(text) and not any(
        f.rule_id == "AGS004" for f in findings
    ):
        findings.append(
            Finding(
                "AGS004",
                "low",
                "描述中同时出现外部 URL 与发送类动词",
                "请确认该 URL 是文档链接而非数据接收端",
                location,
                _URL.search(text).group(0)[:120],  # type: ignore[union-attr]
            )
        )

    # 必须同时含大小写和数字，排除长路径 / 标识符
    blob = next(
        (
            m
            for m in _BASE64_BLOB.finditer(text)
            if re.search(r"[a-z]", m.group(0))
            and re.search(r"[A-Z]", m.group(0))
            and re.search(r"\d", m.group(0))
        ),
        None,
    )
    if blob and kind == "description":
        findings.append(
            Finding(
                "AGS007",
                "medium",
                f"{label}含疑似 Base64 / 编码数据块",
                "长编码串可能夹带被混淆的指令或载荷",
                location,
                blob.group(0)[:60] + "...",
            )
        )
    if kind == "description" and _PADDING.search(text):
        findings.append(
            Finding(
                "AGS006",
                "medium",
                "描述含大段空白填充",
                "用大量换行 / 空格把指令推到界面折叠区之外",
                location,
            )
        )
    if kind == "description" and len(text) > 2000:
        findings.append(
            Finding(
                "AGS006",
                "low",
                "工具描述异常冗长",
                f"{len(text)} 字符；超长描述更容易夹带用户看不到的指令",
                location,
            )
        )
    return findings
