"""Dependency-free ONNX protobuf wire-format forensic parser.

Baysöz Labs <baysozlabs@proton.me> — Principal Engineering Division (appsec-redteam)
"""

from __future__ import annotations

from modelbound.formats.common import ParseResult, check_trailing
from modelbound.model import Finding, RiskTier, Witness, WitnessStep, sha256_bytes
from modelbound.templates import scan_template_mapping

DANGEROUS_OPS = frozenset({"Python", "PyOp", "PythonOp", "CustomOp"})
CODE_MARKERS = (b"import os", b"import subprocess", b"eval(", b"exec(", b"__import__", b"ctypes")
MAX_FIELD_BYTES = 64 * 1024 * 1024


class ProtoError(Exception):
    def __init__(self, offset: int, message: str) -> None:
        super().__init__(message)
        self.offset = offset


def read_varint(data: bytes, pos: int, limit: int) -> tuple[int, int]:
    value = 0
    for shift in range(0, 70, 7):
        if pos >= limit or pos >= len(data):
            raise ProtoError(pos, "truncated protobuf varint")
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            if value > (1 << 64) - 1:
                raise ProtoError(pos, "protobuf varint exceeds 64 bits")
            return value, pos
    raise ProtoError(pos, "protobuf varint too long")


def iter_fields(data: bytes, start: int, end: int):
    pos = start
    while pos < end:
        tag, pos = read_varint(data, pos, end)
        field_no = tag >> 3
        wire = tag & 7
        if field_no == 0 or wire not in (0, 1, 2, 5):
            raise ProtoError(pos, f"illegal protobuf tag {tag} (field {field_no}, wire {wire})")
        if wire == 0:
            value, pos = read_varint(data, pos, end)
        elif wire == 1:
            if pos + 8 > end:
                raise ProtoError(pos, "truncated 64-bit protobuf field")
            value = data[pos : pos + 8]
            pos += 8
        elif wire == 5:
            if pos + 4 > end:
                raise ProtoError(pos, "truncated 32-bit protobuf field")
            value = data[pos : pos + 4]
            pos += 4
        else:
            length, pos = read_varint(data, pos, end)
            if length > MAX_FIELD_BYTES or pos + length > end:
                raise ProtoError(
                    pos, f"length-delimited field {field_no} exceeds bounds ({length})"
                )
            value = data[pos : pos + length]
            pos += length
        yield field_no, wire, value, pos


def _decode(data: bytes) -> str:
    return data.decode("utf-8", "replace")


def _string_entry(data: bytes, path: str, base: int) -> tuple[str, str]:
    key = value = ""
    try:
        for field_no, _, raw, _ in iter_fields(data, 0, len(data)):
            if field_no == 1:
                key = _decode(raw)
            elif field_no == 2:
                value = _decode(raw)
    except ProtoError as exc:
        raise ProtoError(base + exc.offset, str(exc)) from exc
    return key, value


def _parse_tensor(
    data: bytes, path: str, base: int, findings: list[Finding]
) -> tuple[RiskTier, int]:
    peak = RiskTier.FORMAT
    dims = 0
    try:
        for field_no, wire, raw, _ in iter_fields(data, 0, len(data)):
            if field_no == 1 and wire == 0:
                dims += 1
            elif field_no == 13 and wire == 2:
                key, value = _string_entry(raw, path, base)
                if key == "location" and value:
                    findings.append(
                        Finding.from_rule(
                            "MB-ONNX-OP",
                            path,
                            base,
                            f"tensor references external data location '{value}'",
                            Witness(
                                "ONNX external tensor data reference",
                                (
                                    WitnessStep(
                                        "TensorProto",
                                        "declares external_data location",
                                        path,
                                        base,
                                        "EXFIL",
                                    ),
                                    WitnessStep(
                                        "runtime",
                                        "reads named file or URL from host",
                                        path,
                                        base,
                                        "EXFIL",
                                    ),
                                ),
                                value,
                                "arbitrary local file disclosure or remote fetch",
                            ),
                        )
                    )
                    peak = max(peak, RiskTier.EXFIL)
    except ProtoError as exc:
        raise ProtoError(base + exc.offset, str(exc)) from exc
    return peak, dims


def _parse_attribute(
    data: bytes, path: str, base: int, findings: list[Finding]
) -> tuple[RiskTier, str]:
    peak = RiskTier.FORMAT
    name = ""
    try:
        for field_no, wire, raw, _ in iter_fields(data, 0, len(data)):
            if field_no == 1 and wire == 2:
                name = _decode(raw)
            elif field_no == 4 and wire == 2:
                for marker in CODE_MARKERS:
                    if marker in raw:
                        findings.append(
                            Finding.from_rule(
                                "MB-ONNX-OP",
                                path,
                                base,
                                f"attribute '{name}' embeds code marker {marker.decode()!r}",
                                Witness(
                                    "Code-bearing ONNX attribute",
                                    (
                                        WitnessStep(
                                            "AttributeProto",
                                            f"attribute '{name}' holds bytes",
                                            path,
                                            base,
                                            "EXEC",
                                        ),
                                        WitnessStep(
                                            "custom op",
                                            "may evaluate attribute content",
                                            path,
                                            base,
                                            "RCE",
                                        ),
                                    ),
                                    raw[:120].hex(),
                                    "code execution via custom operator attribute",
                                ),
                            )
                        )
                        peak = max(peak, RiskTier.RCE)
                        break
    except ProtoError as exc:
        raise ProtoError(base + exc.offset, str(exc)) from exc
    return peak, name


def _parse_node(data: bytes, path: str, base: int, findings: list[Finding]) -> tuple[RiskTier, str]:
    peak = RiskTier.FORMAT
    op_type = ""
    try:
        for field_no, wire, raw, pos in iter_fields(data, 0, len(data)):
            if field_no == 4 and wire == 2:
                op_type = _decode(raw)
                if op_type in DANGEROUS_OPS:
                    findings.append(
                        Finding.from_rule(
                            "MB-ONNX-OP",
                            path,
                            base,
                            f"dangerous custom ONNX operator '{op_type}'",
                            Witness(
                                "ONNX custom Python operator execution",
                                (
                                    WitnessStep(
                                        "NodeProto",
                                        f"declares op_type '{op_type}'",
                                        path,
                                        base,
                                        "EXEC",
                                    ),
                                    WitnessStep(
                                        "runtime",
                                        "imports/executes Python callable on inference",
                                        path,
                                        base,
                                        "RCE",
                                    ),
                                ),
                                op_type,
                                "arbitrary Python execution inside inference server",
                            ),
                        )
                    )
                    peak = max(peak, RiskTier.RCE)
            elif field_no == 5 and wire == 2:
                tier, _ = _parse_attribute(raw, path, base + pos - len(raw), findings)
                peak = max(peak, tier)
    except ProtoError as exc:
        raise ProtoError(base + exc.offset, str(exc)) from exc
    return peak, op_type


def _parse_graph(
    data: bytes, path: str, base: int, findings: list[Finding]
) -> tuple[RiskTier, int, int]:
    peak = RiskTier.FORMAT
    nodes = 0
    initializers = 0
    try:
        for field_no, wire, raw, pos in iter_fields(data, 0, len(data)):
            if field_no == 1 and wire == 2:
                nodes += 1
                tier, _ = _parse_node(raw, path, base + pos - len(raw), findings)
                peak = max(peak, tier)
            elif field_no == 3 and wire == 2:
                initializers += 1
                tier, _ = _parse_tensor(raw, path, base + pos - len(raw), findings)
                peak = max(peak, tier)
    except ProtoError as exc:
        raise ProtoError(base + exc.offset, str(exc)) from exc
    return peak, nodes, initializers


def _error(path: str, offset: int, message: str, size: int, sha256: str) -> ParseResult:
    result = ParseResult("onnx", size, sha256, risk_tier=RiskTier.FORMAT)
    result.findings.append(
        Finding.from_rule(
            "MB-ONNX-WIRE",
            path,
            offset,
            message,
            Witness(
                "ONNX protobuf wire failure",
                (
                    WitnessStep("artifact", "declares ONNX container", path, 0, "FORMAT"),
                    WitnessStep("parser", message, path, offset, "FORMAT"),
                ),
                message,
                "parser crash or malformed model deserialization",
            ),
        )
    )
    return result


def parse_onnx(path: str, data: bytes) -> ParseResult:
    size = len(data)
    sha256 = sha256_bytes(data)
    findings: list[Finding] = []
    peak = RiskTier.FORMAT
    metadata: dict[str, object] = {}
    nodes = 0
    initializers = 0
    props: dict[str, str] = {}
    cursor = 0
    try:
        for field_no, wire, raw, pos in iter_fields(data, 0, size):
            cursor = pos
            if field_no == 1 and wire == 0:
                metadata["ir_version"] = raw
            elif field_no in (2, 3, 4, 6) and wire == 2:
                metadata[
                    {2: "producer_name", 3: "producer_version", 4: "domain", 6: "doc_string"}[
                        field_no
                    ]
                ] = _decode(raw)[:200]
            elif field_no == 7 and wire == 2:
                tier, nodes, initializers = _parse_graph(raw, path, pos - len(raw), findings)
                peak = max(peak, tier)
            elif field_no == 14 and wire == 2:
                key, value = _string_entry(raw, path, pos - len(raw))
                props[key] = value
    except ProtoError as exc:
        if not metadata and nodes == 0:
            return _error(path, exc.offset, str(exc), size, sha256)
        cursor = exc.offset

    template_findings, template_risk = scan_template_mapping(props, path)
    findings.extend(template_findings)
    peak = max(peak, template_risk)
    metadata["metadata_props"] = {k: v[:120] for k, v in props.items()}
    result = ParseResult(
        "onnx",
        size,
        sha256,
        metadata=metadata,
        tensors=initializers,
        risk_tier=peak,
        findings=findings,
        declared_end=cursor,
    )
    check_trailing(path, cursor, size, data, result)
    if size > cursor:
        result.risk_tier = max(result.risk_tier, RiskTier.RCE)
    return result
