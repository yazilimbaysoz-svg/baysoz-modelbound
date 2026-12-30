"""Text, JSON and SARIF 2.1.0 report emitters.

Baysöz Labs <baysozlabs@proton.me> — Principal Engineering Division (appsec-redteam)
"""

from __future__ import annotations

import json
from typing import Any

from modelbound.model import (
    ATTRIBUTION,
    ENGINE_NAME,
    ENGINE_VERSION,
    RULES,
    SARIF_SCHEMA,
    SARIF_URI,
    ArtifactReport,
)


def render_text(report: ArtifactReport) -> str:
    lines = [
        f"{ENGINE_NAME} {ENGINE_VERSION} | {ATTRIBUTION}",
        f"bundle_digest: {report.digest}",
        f"artifacts: {len(report.artifacts)} | findings: {len(report.findings)}",
        "counts: " + " ".join(f"{k}={v}" for k, v in report.counts.items()),
    ]
    for artifact in report.artifacts:
        lines.append(
            f"  ARTIFACT {artifact.fmt:12s} tier={artifact.risk_tier.name:12s} "
            f"size={artifact.size:8d} sha256={artifact.sha256[:16]} {artifact.path}"
        )
    for finding in report.findings:
        lines.append(
            f"  [{finding.severity:8s}] {finding.rule_id:20s} {finding.path}:{finding.offset} "
            f"fp={finding.fingerprint} :: {finding.message}"
        )
        if finding.witness:
            lines.append(
                f"      WITNESS {finding.witness.verdict}: {finding.witness.title} | "
                f"payload={finding.witness.adversarial_payload[:100]}"
            )
            for step in finding.witness.steps:
                lines.append(
                    f"        - {step.actor} ({step.capability}) @{step.offset}: {step.action}"
                )
    if report.baseline_diff:
        lines.append(
            f"baseline_diff: added={len(report.baseline_diff['added'])} "
            f"removed={len(report.baseline_diff['removed'])}"
        )
    return "\n".join(lines) + "\n"


def render_json(report: ArtifactReport) -> str:
    return json.dumps(report.to_dict(), sort_keys=True, indent=2) + "\n"


def render_sarif(report: ArtifactReport) -> str:
    rules: list[dict[str, Any]] = []
    seen_rules: set[str] = set()
    for finding in report.findings:
        if finding.rule_id in seen_rules:
            continue
        seen_rules.add(finding.rule_id)
        spec = RULES.get(finding.rule_id)
        rules.append(
            {
                "id": finding.rule_id,
                "shortDescription": {"text": spec.title if spec else finding.rule_id},
                "fullDescription": {"text": spec.description if spec else finding.message},
                "help": {"text": spec.remediation if spec else finding.remediation},
                "properties": {
                    "cwe": finding.cwe,
                    "owasp_llm": finding.owasp,
                    "risk_tier": finding.tier,
                },
            }
        )
    results: list[dict[str, Any]] = []
    level_map = {
        "INFO": "note",
        "LOW": "note",
        "MEDIUM": "warning",
        "HIGH": "error",
        "CRITICAL": "error",
    }
    for finding in report.findings:
        item: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": level_map.get(finding.severity, "warning"),
            "message": {"text": finding.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.path},
                        "region": {"byteOffset": max(0, finding.offset)},
                    }
                }
            ],
            "fingerprints": {"matchBasedId/v1": finding.fingerprint},
            "properties": {
                "cwe": finding.cwe,
                "owasp_llm": finding.owasp,
                "risk_tier": finding.tier,
                "remediation": finding.remediation,
            },
        }
        if finding.witness:
            item["properties"]["witness"] = finding.witness.to_dict()
        results.append(item)
    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": ENGINE_NAME,
                        "version": ENGINE_VERSION,
                        "organization": ATTRIBUTION,
                        "informationUri": f"https://github.com/yazilimbaysoz-svg/{ENGINE_NAME}",
                        "rules": rules,
                        "properties": {"sarifSpecification": SARIF_URI, "attribution": ATTRIBUTION},
                    }
                },
                "results": results,
                "properties": {
                    "attribution": ATTRIBUTION,
                    "bundle_digest": report.digest,
                    "policy": report.policy,
                },
            }
        ],
    }
    return json.dumps(sarif, sort_keys=True, indent=2) + "\n"


def render(fmt: str, report: ArtifactReport) -> str:
    if fmt == "json":
        return render_json(report)
    if fmt == "sarif":
        return render_sarif(report)
    return render_text(report)
