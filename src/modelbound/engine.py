"""Scan orchestration, format sniffing, baseline diff and live self-test.

Baysöz Labs <baysozlabs@proton.me> — Principal Engineering Division (appsec-redteam)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from modelbound.formats.common import ParseResult
from modelbound.formats.gguf import parse_gguf
from modelbound.formats.onnx import ProtoError, parse_onnx
from modelbound.formats.pytorch import parse_pytorch
from modelbound.formats.safetensors import parse_safetensors
from modelbound.model import (
    MAX_ARTIFACT_BYTES,
    ArtifactInfo,
    ArtifactReport,
    Finding,
    RiskTier,
    sorted_findings,
)
from modelbound.provenance import bundle_digest, enforce_policy, load_lock, verify_pins
from modelbound.witness import forge_corpus

MAX_FILES = 5000
SKIP_DIRS = frozenset(
    {".git", ".venv", "__pycache__", ".pytest_cache", ".ruff_cache", "node_modules"}
)


def sniff_format(data: bytes, path: str) -> str:
    if data[:4] == b"GGUF":
        return "gguf"
    if len(data) >= 10 and data[:2] == b"PK":
        return "pytorch-zip"
    if len(data) >= 10 and data[8:9] == b"{":
        head_len = int.from_bytes(data[:8], "little")
        if 2 < head_len <= 100_000_000 and 8 + head_len <= len(data):
            return "safetensors"
    if data[:1] == b"\x08" and len(data) > 16:
        onnx_hint = False
        try:
            from modelbound.formats.onnx import read_varint

            ir_version, _ = read_varint(data, 1, len(data))
            onnx_hint = 1 <= ir_version <= 32
        except ProtoError:
            onnx_hint = False
        if onnx_hint:
            return "onnx"
    if data[:1] == b"\x80" or path.lower().endswith((".pt", ".pth", ".pkl", ".pickle")):
        return "pickle"
    return "unknown"


def parse_bytes(path: str, fmt: str, data: bytes) -> ParseResult:
    if fmt == "gguf":
        return parse_gguf(path, data)
    if fmt == "safetensors":
        return parse_safetensors(path, data)
    if fmt in ("pytorch-zip", "pickle"):
        return parse_pytorch(path, data)
    if fmt == "onnx":
        return parse_onnx(path, data)
    result = ParseResult("unknown", len(data), "")
    result.findings.append(
        Finding.from_rule("MB-POLICY", path, 0, "unrecognized model artifact format")
    )
    return result


def iter_target_files(targets: list[str]) -> list[Path]:
    files: list[Path] = []
    seen: set[Path] = set()
    for raw in targets:
        target = Path(raw)
        if target.is_symlink():
            continue
        if target.is_file():
            candidates = [target]
        elif target.is_dir():
            candidates = sorted(
                p
                for p in target.rglob("*")
                if p.is_file()
                and not p.is_symlink()
                and not (set(p.relative_to(target).parts) & SKIP_DIRS)
            )
        else:
            continue
        for candidate in candidates:
            if candidate.name == ".modelbound-lock.json":
                continue
            resolved = candidate.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            files.append(candidate)
            if len(files) >= MAX_FILES:
                return files
    return files


def scan_paths(
    targets: list[str],
    *,
    lock_path: str | None = None,
    require_pins: bool = False,
    max_tier: str = "SUPPLY_CHAIN",
    deny_formats: tuple[str, ...] = (),
    max_size: int = MAX_ARTIFACT_BYTES,
    baseline: str | None = None,
) -> ArtifactReport:
    findings: list[Finding] = []
    artifacts: list[ArtifactInfo] = []
    for file in iter_target_files(targets):
        label = str(file)
        size = file.stat().st_size
        if size > max_size:
            findings.append(
                Finding.from_rule("MB-SIZE", label, 0, f"file size {size} exceeds limit {max_size}")
            )
            artifacts.append(ArtifactInfo(label, "oversized", size, "", risk_tier=RiskTier.FORMAT))
            continue
        data = file.read_bytes()
        fmt = sniff_format(data, label)
        result = parse_bytes(label, fmt, data)
        findings.extend(result.findings)
        artifacts.append(
            ArtifactInfo(
                label,
                result.fmt,
                result.size,
                result.sha256,
                result.risk_tier,
                result.metadata,
                result.tensors,
            )
        )

    pins = load_lock(Path(lock_path)) if lock_path else {}
    findings.extend(verify_pins(artifacts, pins, require_pins))
    extra, policy = enforce_policy(artifacts, findings, max_tier, deny_formats, max_size)
    findings.extend(extra)
    report = ArtifactReport(
        targets=list(targets),
        digest=bundle_digest(artifacts),
        artifacts=artifacts,
        findings=sorted_findings(findings),
        policy=policy,
    )
    if baseline:
        report.baseline_diff = compute_baseline_diff(report, Path(baseline))
    return report


def compute_baseline_diff(report: ArtifactReport, baseline_path: Path) -> dict[str, list[str]]:
    document: dict[str, Any] = json.loads(baseline_path.read_text(encoding="utf-8"))
    old = {
        f"{item['rule_id']}|{item['path']}|{item['offset']}|{item['fingerprint']}"
        for item in document.get("findings", [])
    }
    new = {f"{f.rule_id}|{f.path}|{f.offset}|{f.fingerprint}" for f in report.findings}
    return {"added": sorted(new - old), "removed": sorted(old - new)}


def run_selftest() -> ArtifactReport:
    findings: list[Finding] = []
    artifacts: list[ArtifactInfo] = []
    for name, fmt, data in forge_corpus():
        result = parse_bytes(f"selftest://{name}", fmt, data)
        findings.extend(result.findings)
        artifacts.append(
            ArtifactInfo(
                f"selftest://{name}",
                result.fmt,
                result.size,
                result.sha256,
                result.risk_tier,
                result.metadata,
                result.tensors,
            )
        )
    return ArtifactReport(
        targets=["selftest://forge-corpus"],
        digest=bundle_digest(artifacts),
        artifacts=artifacts,
        findings=sorted_findings(findings),
        policy={"attribution": "Baysöz Labs <baysozlabs@proton.me>", "mode": "selftest"},
    )
