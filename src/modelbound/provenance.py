"""Canonical artifact pinning, bundle digest and policy enforcement.

Baysöz Labs <baysozlabs@proton.me> — Principal Engineering Division (appsec-redteam)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from modelbound.model import (
    ATTRIBUTION,
    ENGINE_NAME,
    ENGINE_VERSION,
    ArtifactInfo,
    Finding,
    RiskTier,
    Witness,
    WitnessStep,
    canonical_json,
    sha256_bytes,
)


def bundle_digest(artifacts: list[ArtifactInfo]) -> str:
    payload = canonical_json(
        [{"path": a.path, "sha256": a.sha256, "size": a.size, "format": a.fmt} for a in artifacts]
    )
    return sha256_bytes(payload.encode("utf-8"))


def load_lock(lock_path: Path) -> dict[str, dict[str, Any]]:
    if not lock_path.is_file():
        return {}
    document = json.loads(lock_path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or not isinstance(document.get("pins"), dict):
        raise ValueError(f"invalid lockfile schema: {lock_path}")
    return document["pins"]


def verify_pins(
    artifacts: list[ArtifactInfo],
    pins: dict[str, dict[str, Any]],
    require_pins: bool,
) -> list[Finding]:
    findings: list[Finding] = []
    if not pins and not require_pins:
        return findings
    for artifact in artifacts:
        candidates = [artifact.path, Path(artifact.path).name]
        entry = None
        for name in candidates:
            if name in pins:
                entry = pins[name]
                break
        if entry is None:
            findings.append(
                Finding.from_rule(
                    "MB-PROVENANCE",
                    artifact.path,
                    0,
                    "artifact has no digest pin in .modelbound-lock.json",
                    Witness(
                        "Unpinned composed model artifact",
                        (
                            WitnessStep(
                                "artifact",
                                "enters trust boundary",
                                artifact.path,
                                0,
                                "SUPPLY_CHAIN",
                            ),
                            WitnessStep(
                                "policy",
                                "requires upstream digest pin",
                                artifact.path,
                                0,
                                "SUPPLY_CHAIN",
                            ),
                        ),
                        artifact.sha256,
                        "unverified upstream replacement or trojanized model",
                    ),
                )
            )
            continue
        expected = entry.get("sha256") if isinstance(entry, dict) else None
        if expected != artifact.sha256:
            findings.append(
                Finding.from_rule(
                    "MB-PROVENANCE",
                    artifact.path,
                    0,
                    f"digest drift: pinned {str(expected)[:16]} vs observed {artifact.sha256[:16]}",
                    Witness(
                        "Model artifact digest drift",
                        (
                            WitnessStep(
                                "lock", f"pins sha256={expected}", artifact.path, 0, "SUPPLY_CHAIN"
                            ),
                            WitnessStep(
                                "artifact",
                                f"presents sha256={artifact.sha256}",
                                artifact.path,
                                0,
                                "SUPPLY_CHAIN",
                            ),
                        ),
                        f"expected {expected}, got {artifact.sha256}",
                        "silent model substitution or poisoned weights",
                    ),
                )
            )
    return findings


def enforce_policy(
    artifacts: list[ArtifactInfo],
    findings: list[Finding],
    max_tier: str,
    deny_formats: tuple[str, ...],
    max_size: int,
) -> tuple[list[Finding], dict[str, Any]]:
    policy = {
        "attribution": ATTRIBUTION,
        "engine": ENGINE_NAME,
        "version": ENGINE_VERSION,
        "max_tier": max_tier,
        "deny_formats": list(deny_formats),
        "max_size": max_size,
    }
    extra: list[Finding] = []
    allowed_tier = RiskTier[max_tier.upper()]
    for artifact in artifacts:
        if artifact.risk_tier > allowed_tier:
            extra.append(
                Finding.from_rule(
                    "MB-POLICY",
                    artifact.path,
                    0,
                    f"artifact risk tier {artifact.risk_tier.name} "
                    f"exceeds policy ceiling {allowed_tier.name}",
                )
            )
        for denied in deny_formats:
            if artifact.fmt.startswith(denied):
                extra.append(
                    Finding.from_rule(
                        "MB-POLICY",
                        artifact.path,
                        0,
                        f"artifact format '{artifact.fmt}' is denied by policy '{denied}'",
                    )
                )
        if artifact.size > max_size:
            extra.append(
                Finding.from_rule(
                    "MB-SIZE",
                    artifact.path,
                    0,
                    f"artifact size {artifact.size} exceeds policy limit {max_size}",
                )
            )
    return extra, policy
