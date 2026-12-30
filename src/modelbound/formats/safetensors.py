"""Safetensors header and tensor-offset forensic parser.

Baysöz Labs <baysozlabs@proton.me> — Principal Engineering Division (appsec-redteam)
"""

from __future__ import annotations

import json
import struct

from modelbound.formats.common import ParseResult, check_trailing
from modelbound.model import Finding, RiskTier, Witness, WitnessStep, sha256_bytes
from modelbound.templates import scan_template_mapping

MAX_HEADER_BYTES = 100_000_000
DTYPE_ITEMSIZE: dict[str, int] = {
    "BOOL": 1,
    "U8": 1,
    "I8": 1,
    "I16": 2,
    "U16": 2,
    "I32": 4,
    "U32": 4,
    "I64": 8,
    "U64": 8,
    "F16": 2,
    "BF16": 2,
    "F32": 4,
    "F64": 8,
    "F8_E4M3": 1,
    "F8_E5M2": 1,
    "F8_E4M3FN": 1,
}
SUSPICIOUS_METADATA = frozenset({"code", "python", "script", "payload", "exec", "command"})


class SafetensorsParseError(Exception):
    def __init__(self, offset: int, message: str) -> None:
        super().__init__(message)
        self.offset = offset


def _no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise SafetensorsParseError(8, f"duplicate JSON key '{key}' in safetensors header")
        result[key] = value
    return result


def parse_safetensors(path: str, data: bytes) -> ParseResult:
    size = len(data)
    sha256 = sha256_bytes(data)
    if size < 8:
        return _error(path, 0, "truncated safetensors header length", size, sha256)
    header_len = struct.unpack_from("<Q", data, 0)[0]
    if header_len == 0 or header_len > MAX_HEADER_BYTES or 8 + header_len > size:
        return _error(path, 0, f"invalid safetensors header length {header_len}", size, sha256)
    try:
        header = json.loads(
            data[8 : 8 + header_len].decode("utf-8"),
            object_pairs_hook=_no_duplicate_keys,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, SafetensorsParseError) as exc:
        return _error(path, 8, f"invalid safetensors header JSON: {exc}", size, sha256)
    if not isinstance(header, dict):
        return _error(path, 8, "safetensors header is not a JSON object", size, sha256)

    findings: list[Finding] = []
    peak = RiskTier.FORMAT
    metadata = header.get("__metadata__", {})
    if not isinstance(metadata, dict):
        findings.append(
            Finding.from_rule("MB-SAFETENSORS", path, 8, "__metadata__ is not an object")
        )
        metadata = {}
    else:
        text_meta = {str(k): str(v) for k, v in metadata.items()}
        for key in text_meta:
            if key.lower() in SUSPICIOUS_METADATA:
                findings.append(
                    Finding.from_rule(
                        "MB-SAFETENSORS",
                        path,
                        8,
                        f"suspicious executable metadata key '{key}'",
                        Witness(
                            "Suspicious safetensors metadata",
                            (
                                WitnessStep("header", f"declares key '{key}'", path, 8, "METADATA"),
                                WitnessStep(
                                    "loader", "may surface metadata to runtime", path, 8, "EXEC"
                                ),
                            ),
                            f"{key}={text_meta[key][:100]}",
                            "code-bearing metadata smuggled in weight container",
                        ),
                    )
                )
                peak = max(peak, RiskTier.EXEC)
        template_findings, template_risk = scan_template_mapping(text_meta, path)
        findings.extend(template_findings)
        peak = max(peak, template_risk)

    declared_data_size = 0
    count = 0
    previous_end = 0
    for name, spec in header.items():
        if name == "__metadata__":
            continue
        count += 1
        base = 8 + header_len
        if not isinstance(spec, dict):
            findings.append(
                Finding.from_rule(
                    "MB-SAFETENSORS", path, base, f"tensor '{name}' spec is not an object"
                )
            )
            peak = max(peak, RiskTier.TENSOR)
            continue
        dtype = spec.get("dtype")
        shape = spec.get("shape")
        offsets = spec.get("data_offsets")
        if not isinstance(dtype, str) or dtype not in DTYPE_ITEMSIZE:
            findings.append(
                Finding.from_rule(
                    "MB-SAFETENSORS", path, base, f"tensor '{name}' has unsupported dtype {dtype!r}"
                )
            )
            peak = max(peak, RiskTier.TENSOR)
            continue
        if not isinstance(shape, list) or not all(isinstance(d, int) and d >= 0 for d in shape):
            findings.append(
                Finding.from_rule(
                    "MB-SAFETENSORS", path, base, f"tensor '{name}' has invalid shape {shape!r}"
                )
            )
            peak = max(peak, RiskTier.TENSOR)
            continue
        if (
            not isinstance(offsets, list)
            or len(offsets) != 2
            or not all(isinstance(v, int) and v >= 0 for v in offsets)
        ):
            findings.append(
                Finding.from_rule(
                    "MB-SAFETENSORS",
                    path,
                    base,
                    f"tensor '{name}' has invalid data_offsets {offsets!r}",
                )
            )
            peak = max(peak, RiskTier.TENSOR)
            continue
        start, end = offsets
        elements = 1
        for dim in shape:
            elements *= dim
        expected = elements * DTYPE_ITEMSIZE[dtype]
        if end < start or end - start != expected:
            findings.append(
                Finding.from_rule(
                    "MB-SAFETENSORS",
                    path,
                    base + start,
                    f"tensor '{name}' span {end - start} != declared dtype/shape size {expected}",
                )
            )
            peak = max(peak, RiskTier.TENSOR)
        if start < previous_end:
            findings.append(
                Finding.from_rule(
                    "MB-SAFETENSORS",
                    path,
                    base + start,
                    f"tensor '{name}' overlaps previous tensor region [{previous_end}, {start})",
                )
            )
            peak = max(peak, RiskTier.TENSOR)
        if start % 8 != 0 or end % 8 != 0:
            findings.append(
                Finding.from_rule(
                    "MB-SAFETENSORS",
                    path,
                    base + start,
                    f"tensor '{name}' offsets are not 8-byte aligned",
                )
            )
            peak = max(peak, RiskTier.TENSOR)
        previous_end = max(previous_end, end)
        declared_data_size = max(declared_data_size, end)

    declared_end = 8 + header_len + declared_data_size
    result = ParseResult(
        "safetensors",
        size,
        sha256,
        metadata={str(k): str(v)[:200] for k, v in metadata.items()},
        tensors=count,
        risk_tier=peak,
        findings=findings,
        declared_end=declared_end,
    )
    if declared_data_size and declared_end <= size:
        check_trailing(path, declared_end, size, data, result)
    return result


def _error(path: str, offset: int, message: str, size: int, sha256: str) -> ParseResult:
    result = ParseResult("safetensors", size, sha256, risk_tier=RiskTier.FORMAT)
    result.findings.append(
        Finding.from_rule(
            "MB-SAFETENSORS",
            path,
            offset,
            message,
            Witness(
                "Safetensors structural failure",
                (
                    WitnessStep("artifact", "declares safetensors container", path, 0, "FORMAT"),
                    WitnessStep("parser", message, path, offset, "FORMAT"),
                ),
                message,
                "loader abort or out-of-bounds tensor mapping",
            ),
        )
    )
    return result
