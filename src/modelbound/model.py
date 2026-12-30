"""Core data model, risk lattice, rule catalog and canonical hashing.

Baysöz Labs <baysozlabs@proton.me> — Principal Engineering Division (appsec-redteam)
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any

ATTRIBUTION = "Baysöz Labs <baysozlabs@proton.me>"
ENGINE_NAME = "baysoz-modelbound"
ENGINE_VERSION = "1.0.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_URI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html"
LOCKFILE = ".modelbound-lock.json"
MAX_ARTIFACT_BYTES = 512 * 1024 * 1024
CHUNK_BYTES = 65536


class RiskTier(IntEnum):
    FORMAT = 1
    TENSOR = 2
    METADATA = 3
    EXEC = 4
    EXFIL = 5
    RCE = 6
    SUPPLY_CHAIN = 7


SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    title: str
    severity: str
    cwe: str
    owasp: str
    tier: RiskTier
    remediation: str
    description: str


RULES: dict[str, RuleSpec] = {
    "MB-GGUF-HEADER": RuleSpec(
        "MB-GGUF-HEADER",
        "Malformed or unsupported GGUF header",
        "HIGH",
        "CWE-20",
        "LLM05",
        RiskTier.FORMAT,
        "Reject truncated, misaligned or unknown-version GGUF files before loading.",
        "GGUF magic, version, counts, string lengths or alignment violate the specification.",
    ),
    "MB-GGUF-TENSOR": RuleSpec(
        "MB-GGUF-TENSOR",
        "GGUF tensor table overlap, bounds violation or hidden gap",
        "HIGH",
        "CWE-120",
        "LLM05",
        RiskTier.TENSOR,
        "Rebuild the GGUF tensor table from a trusted exporter and verify every offset.",
        "Tensor descriptors are duplicated, overlapping, out of bounds or leave unmapped gaps.",
    ),
    "MB-TRAILING-PAYLOAD": RuleSpec(
        "MB-TRAILING-PAYLOAD",
        "Undeclared bytes appended after the last tensor or data region",
        "CRITICAL",
        "CWE-506",
        "LLM05",
        RiskTier.RCE,
        "Strip trailing bytes, re-export from a pinned source and reject non-canonical artifacts.",
        "Unexpected trailing data after the final declared tensor can hide executable payloads.",
    ),
    "MB-SAFETENSORS": RuleSpec(
        "MB-SAFETENSORS",
        "Safetensors header or tensor-offset violation",
        "HIGH",
        "CWE-20",
        "LLM05",
        RiskTier.TENSOR,
        "Re-export safetensors with a trusted writer and enforce strict header validation.",
        "Header length, JSON structure, dtype, shape or data offsets are invalid.",
    ),
    "MB-PICKLE-RCE": RuleSpec(
        "MB-PICKLE-RCE",
        "Dangerous pickle opcode permits arbitrary code execution",
        "CRITICAL",
        "CWE-502",
        "LLM05",
        RiskTier.RCE,
        "Replace pickle with safetensors or GGUF; never unpickle untrusted model files.",
        "Static pickle disassembly found a callable import or REDUCE gadget reachable on load.",
    ),
    "MB-ZIP-TRAVERSAL": RuleSpec(
        "MB-ZIP-TRAVERSAL",
        "Archive member escapes extraction root or exhibits zip-bomb ratio",
        "CRITICAL",
        "CWE-22",
        "LLM05",
        RiskTier.EXEC,
        "Reject absolute, parent-traversal, symlink or high-ratio archive entries.",
        "Model archive contains path traversal, symlink entries or extreme compression ratios.",
    ),
    "MB-TORCH-CODE": RuleSpec(
        "MB-TORCH-CODE",
        "torch.package archive carries executable Python modules",
        "CRITICAL",
        "CWE-94",
        "LLM05",
        RiskTier.RCE,
        "Reject archives containing code/ modules or convert weights to safetensors.",
        "Embedded Python modules execute when the package is loaded by torch.package.",
    ),
    "MB-ONNX-WIRE": RuleSpec(
        "MB-ONNX-WIRE",
        "Malformed ONNX protobuf wire encoding",
        "HIGH",
        "CWE-20",
        "LLM05",
        RiskTier.FORMAT,
        "Validate protobuf wire structure and reject truncation or trailing bytes.",
        "Varints, length-delimited fields or nested messages are truncated or invalid.",
    ),
    "MB-ONNX-OP": RuleSpec(
        "MB-ONNX-OP",
        "Dangerous ONNX operator or external tensor data reference",
        "CRITICAL",
        "CWE-94",
        "LLM05",
        RiskTier.RCE,
        "Remove custom Python operators and external_data references; embed weights inline.",
        "Python/PyOp nodes or external_data file locations enable code execution or file read.",
    ),
    "MB-TEMPLATE": RuleSpec(
        "MB-TEMPLATE",
        "Chat template or model card carries prompt injection or sandbox escape",
        "HIGH",
        "CWE-74",
        "LLM01",
        RiskTier.EXFIL,
        "Pin and review chat templates; disable dangerous Jinja2 filters and hidden controls.",
        "Template contains hidden directives, role spoofing, exfiltration URLs or Jinja2 escapes.",
    ),
    "MB-PROVENANCE": RuleSpec(
        "MB-PROVENANCE",
        "Artifact digest drift or missing composed-identity pin",
        "CRITICAL",
        "CWE-345",
        "LLM05",
        RiskTier.SUPPLY_CHAIN,
        "Re-verify upstream digest and bind all companion files in a signed lock entry.",
        "Canonical artifact digest differs from the pinned digest or a source is unpinned.",
    ),
    "MB-POLICY": RuleSpec(
        "MB-POLICY",
        "Artifact violates configured organization security policy",
        "HIGH",
        "CWE-250",
        "LLM05",
        RiskTier.EXEC,
        "Replace the artifact or relax the policy only after documented risk acceptance.",
        "Detected format, risk tier or provenance state violates the active policy.",
    ),
    "MB-SIZE": RuleSpec(
        "MB-SIZE",
        "Artifact exceeds static-analysis safety bounds",
        "MEDIUM",
        "CWE-400",
        "LLM05",
        RiskTier.FORMAT,
        "Split or bound the artifact to stay inside the configured analysis limits.",
        "Analysis skipped oversized content to prevent resource exhaustion.",
    ),
}


@dataclass(frozen=True)
class WitnessStep:
    actor: str
    action: str
    location: str
    offset: int
    capability: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Witness:
    title: str
    steps: tuple[WitnessStep, ...]
    adversarial_payload: str
    impact: str
    verdict: str = "PROVEN"

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "steps": [s.to_dict() for s in self.steps],
            "adversarial_payload": self.adversarial_payload,
            "impact": self.impact,
            "verdict": self.verdict,
        }


@dataclass(frozen=True)
class Finding:
    rule_id: str
    path: str
    offset: int
    message: str
    severity: str
    cwe: str
    owasp: str
    tier: str
    remediation: str
    witness: Witness | None = None
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if not self.fingerprint:
            payload = canonical_json(
                {
                    "rule_id": self.rule_id,
                    "path": self.path,
                    "offset": self.offset,
                    "message": self.message,
                    "witness": self.witness.to_dict() if self.witness else None,
                }
            )
            digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
            object.__setattr__(self, "fingerprint", digest)

    @classmethod
    def from_rule(
        cls,
        rule_id: str,
        path: str,
        offset: int,
        message: str,
        witness: Witness | None = None,
        severity: str | None = None,
    ) -> Finding:
        spec = RULES[rule_id]
        return cls(
            rule_id=rule_id,
            path=path,
            offset=offset,
            message=message,
            severity=severity or spec.severity,
            cwe=spec.cwe,
            owasp=spec.owasp,
            tier=spec.tier.name,
            remediation=spec.remediation,
            witness=witness,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "path": self.path,
            "offset": self.offset,
            "message": self.message,
            "cwe": self.cwe,
            "owasp_llm": self.owasp,
            "risk_tier": self.tier,
            "remediation": self.remediation,
            "fingerprint": self.fingerprint,
            "witness": self.witness.to_dict() if self.witness else None,
        }


@dataclass
class ArtifactInfo:
    path: str
    fmt: str
    size: int
    sha256: str
    risk_tier: RiskTier = RiskTier.FORMAT
    metadata: dict[str, Any] = field(default_factory=dict)
    tensors: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "format": self.fmt,
            "size": self.size,
            "sha256": self.sha256,
            "risk_tier": self.risk_tier.name,
            "tensors": self.tensors,
            "metadata": self.metadata,
        }


@dataclass
class ArtifactReport:
    targets: list[str]
    digest: str
    artifacts: list[ArtifactInfo]
    findings: list[Finding]
    policy: dict[str, Any]
    baseline_diff: dict[str, list[str]] = field(default_factory=dict)

    @property
    def counts(self) -> dict[str, int]:
        out = {level: 0 for level in SEVERITY_ORDER}
        for finding in self.findings:
            out[finding.severity] = out.get(finding.severity, 0) + 1
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "attribution": ATTRIBUTION,
            "engine": ENGINE_NAME,
            "version": ENGINE_VERSION,
            "targets": self.targets,
            "bundle_digest": self.digest,
            "artifacts": [a.to_dict() for a in self.artifacts],
            "policy": self.policy,
            "counts": self.counts,
            "baseline_diff": self.baseline_diff,
            "findings": [f.to_dict() for f in self.findings],
        }


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sorted_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (f.rule_id, f.path, f.offset, f.fingerprint))


def max_severity(findings: list[Finding]) -> str:
    best = "INFO"
    for finding in findings:
        if SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[best]:
            best = finding.severity
    return best


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
