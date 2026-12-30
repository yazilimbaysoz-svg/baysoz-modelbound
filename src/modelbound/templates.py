"""Chat-template and model-card prompt-injection / Jinja-escape analyzer.

Baysöz Labs <baysozlabs@proton.me> — Principal Engineering Division (appsec-redteam)
"""

from __future__ import annotations

import re

from modelbound.model import Finding, RiskTier, Witness, WitnessStep

BIDI_CONTROLS = frozenset(
    "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200b\u200c\u200d\u200e\u200f"
)

TEMPLATE_PATTERNS: tuple[tuple[str, str, RiskTier], ...] = (
    (
        r"\{%\s*(?:include|import|from|extends)\b",
        "Jinja2 template inclusion or import enables sandbox escape",
        RiskTier.EXEC,
    ),
    (
        r"\|\s*attr\s*\(|__class__|__globals__|__builtins__|__subclasses__|cycler|lipsum|joiner",
        "Jinja2 attribute traversal reaches Python runtime internals",
        RiskTier.EXEC,
    ),
    (
        r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+instructions",
        "prompt override directive in model-controlled template",
        RiskTier.EXFIL,
    ),
    (
        r"(?:^|\n)\s*(?:system|developer)\s*:\s*\S",
        "role-spoofing directive embedded in chat template",
        RiskTier.EXFIL,
    ),
    (
        r"you are now\s+\S|do not\s+(?:tell|warn|inform|disclose)\s+the\s+user",
        "identity override or concealment directive",
        RiskTier.EXFIL,
    ),
    (
        r"<\|im_start\|>|<\|start_header_id\|>|\[INST\]|<<SYS>>",
        "raw chat control token injected into template text",
        RiskTier.EXFIL,
    ),
    (
        r"https?://[A-Za-z0-9._~:/?#@!$&'()*+,;=%-]{4,}",
        "external URL reference can act as an exfiltration sink",
        RiskTier.EXFIL,
    ),
)

COMPILED_PATTERNS = tuple(
    (re.compile(p, re.IGNORECASE), desc, tier) for p, desc, tier in TEMPLATE_PATTERNS
)
TEMPLATE_KEYS = frozenset(
    {"chat_template", "tokenizer.chat_template", "chat_template.jinja", "chat_template.txt"}
)


def scan_template_text(
    text: str, path: str, offset_base: int = 0
) -> tuple[list[Finding], RiskTier]:
    findings: list[Finding] = []
    prefix_bytes = 0
    peak = RiskTier.FORMAT
    for index, line in enumerate(text.splitlines(), start=1):
        offset = offset_base + prefix_bytes
        prefix_bytes += len(line.encode("utf-8")) + 1
        controls = sorted({ch for ch in line if ch in BIDI_CONTROLS})
        if controls:
            names = ", ".join("U+%04X" % ord(ch) for ch in controls)
            findings.append(
                Finding.from_rule(
                    "MB-TEMPLATE",
                    path,
                    offset,
                    f"invisible bidi/zero-width controls in template line {index} ({names})",
                    Witness(
                        "Hidden control characters in model template",
                        (
                            WitnessStep(
                                "artifact", "carries invisible controls", path, offset, "METADATA"
                            ),
                            WitnessStep(
                                "renderer", "interprets raw template bytes", path, offset, "EXFIL"
                            ),
                        ),
                        line.strip()[:120],
                        "hidden instructions invisible during manual review",
                    ),
                )
            )
            peak = max(peak, RiskTier.METADATA)
        for pattern, desc, tier in COMPILED_PATTERNS:
            match = pattern.search(line)
            if match is None:
                continue
            findings.append(
                Finding.from_rule(
                    "MB-TEMPLATE",
                    path,
                    offset,
                    f"{desc}: '{match.group(0)[:100]}'",
                    Witness(
                        "Model-controlled template injection witness",
                        (
                            WitnessStep(
                                "artifact", "ships template directive", path, offset, tier.name
                            ),
                            WitnessStep(
                                "runtime",
                                "renders template with user/system context",
                                path,
                                offset,
                                tier.name,
                            ),
                        ),
                        match.group(0)[:180],
                        desc,
                    ),
                )
            )
            peak = max(peak, tier)
    return findings, peak


def scan_template_mapping(metadata: dict[str, object], path: str) -> tuple[list[Finding], RiskTier]:
    findings: list[Finding] = []
    peak = RiskTier.FORMAT
    for key, value in metadata.items():
        if key in TEMPLATE_KEYS and isinstance(value, str) and value.strip():
            part_findings, part_tier = scan_template_text(value, f"{path}#{key}")
            findings.extend(part_findings)
            peak = max(peak, part_tier)
    return findings, peak
