"""Shared parser result and trailing-payload witness helpers.

Baysöz Labs <baysozlabs@proton.me> — Principal Engineering Division (appsec-redteam)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from modelbound.model import Finding, RiskTier, Witness, WitnessStep, sha256_bytes


@dataclass
class ParseResult:
    fmt: str
    size: int
    sha256: str
    metadata: dict[str, Any] = field(default_factory=dict)
    tensors: int = 0
    risk_tier: RiskTier = RiskTier.FORMAT
    findings: list[Finding] = field(default_factory=list)
    declared_end: int | None = None


def trailing_payload_finding(path: str, declared_end: int, size: int, trailing: bytes) -> Finding:
    extra = size - declared_end
    digest = sha256_bytes(trailing)
    return Finding.from_rule(
        "MB-TRAILING-PAYLOAD",
        path,
        declared_end,
        f"{extra} undeclared bytes appended after last tensor (sha256={digest[:16]}, "
        f"prefix={trailing[:16].hex()})",
        Witness(
            "Appended payload behind tensor payload boundary",
            (
                WitnessStep("header", "declares final tensor end", path, declared_end, "TENSOR"),
                WitnessStep(
                    "artifact", f"contains {extra} hidden bytes", path, declared_end, "RCE"
                ),
                WitnessStep(
                    "loader", "may map or execute appended region", path, declared_end, "RCE"
                ),
            ),
            f"trailing blob sha256={digest[:24]} prefix={trailing[:16].hex()}",
            "hidden executable payload, steganographic data or poisoned sidecar content",
        ),
    )


def check_trailing(
    path: str, declared_end: int, size: int, data: bytes, result: ParseResult
) -> None:
    if size > declared_end:
        result.findings.append(
            trailing_payload_finding(path, declared_end, size, data[declared_end:])
        )
        result.risk_tier = max(result.risk_tier, RiskTier.RCE)
