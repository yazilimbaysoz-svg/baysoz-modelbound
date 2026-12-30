"""GGUF v2/v3 binary forensic parser with exact tensor-layout reconstruction.

Baysöz Labs <baysozlabs@proton.me> — Principal Engineering Division (appsec-redteam)
"""

from __future__ import annotations

import struct

from modelbound.formats.common import ParseResult, check_trailing
from modelbound.model import Finding, RiskTier, Witness, WitnessStep, sha256_bytes
from modelbound.templates import scan_template_mapping

GGUF_MAGIC = b"GGUF"
SUPPORTED_VERSIONS = frozenset({2, 3})
DEFAULT_ALIGNMENT = 32
MAX_ALIGNMENT = 4096
MAX_STRING = 8 * 1024 * 1024
MAX_ARRAY = 4_000_000

VALUE_TYPES = {
    0: ("<B", 1),
    1: ("<b", 1),
    2: ("<H", 2),
    3: ("<h", 2),
    4: ("<I", 4),
    5: ("<i", 4),
    6: ("<f", 4),
    7: ("<?", 1),
    10: ("<Q", 8),
    11: ("<q", 8),
    12: ("<d", 8),
}
STRING_TYPE = 8
ARRAY_TYPE = 9

# GGML type id -> (elements per block, bytes per block)
GGML_TYPES: dict[int, tuple[int, int]] = {
    0: (1, 4),
    1: (1, 2),
    2: (32, 18),
    3: (32, 20),
    4: (256, 84),
    5: (256, 110),
    6: (256, 144),
    7: (256, 176),
    8: (256, 210),
    9: (256, 292),
    10: (1, 1),
    11: (1, 2),
    12: (1, 4),
    13: (1, 8),
    14: (256, 8),
    15: (256, 10),
    16: (256, 12),
    17: (256, 4),
    18: (32, 18),
    19: (256, 12),
    20: (256, 10),
    21: (32, 18),
    22: (1, 8),
    23: (1, 1),
    24: (1, 1),
    25: (1, 2),
    26: (256, 54),
    27: (256, 66),
    28: (256, 18),
    29: (256, 32),
    30: (256, 36),
    31: (256, 24),
    32: (256, 20),
    33: (256, 32),
    34: (256, 24),
    35: (256, 24),
    36: (256, 24),
    37: (256, 24),
    38: (256, 24),
    39: (256, 24),
}


class GGUFParseError(Exception):
    def __init__(self, offset: int, message: str) -> None:
        super().__init__(message)
        self.offset = offset


def align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


class _Reader:
    def __init__(self, data: bytes, version: int, alignment: int) -> None:
        self.data = data
        self.size = len(data)
        self.version = version
        self.alignment = alignment

    def aligned(self, offset: int) -> int:
        return align_up(offset, self.alignment)

    def meta_aligned(self, offset: int) -> int:
        return align_up(offset, self.alignment) if self.version >= 3 else offset

    def read(self, offset: int, fmt: str) -> tuple[object, int]:
        size = struct.calcsize(fmt)
        if offset < 0 or offset + size > self.size:
            raise GGUFParseError(offset, f"truncated read of {size} bytes for {fmt}")
        return struct.unpack_from(fmt, self.data, offset)[0], offset + size

    def read_string(self, offset: int, align: bool = True) -> tuple[str, int]:
        offset = self.meta_aligned(offset) if align else offset
        length, offset = self.read(offset, "<Q")
        if length > MAX_STRING:
            raise GGUFParseError(offset, f"string length {length} exceeds bound")
        if offset + length > self.size:
            raise GGUFParseError(offset, f"truncated string of {length} bytes")
        try:
            text = self.data[offset : offset + length].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise GGUFParseError(offset, f"invalid UTF-8 string: {exc}") from exc
        return text, offset + length

    def read_value(self, offset: int, vtype: int, depth: int = 0) -> tuple[object, int]:
        if depth > 2:
            raise GGUFParseError(offset, "nested array exceeds depth bound")
        if vtype == STRING_TYPE:
            return self.read_string(offset)
        if vtype == ARRAY_TYPE:
            offset = self.meta_aligned(offset)
            elem_type, offset = self.read(offset, "<I")
            count, offset = self.read(offset, "<Q")
            if count > MAX_ARRAY:
                raise GGUFParseError(offset, f"array count {count} exceeds bound")
            items: list[object] = []
            for _ in range(count):
                item, offset = self.read_value(offset, elem_type, depth + 1)
                items.append(item)
            return items, offset
        spec = VALUE_TYPES.get(vtype)
        if spec is None:
            raise GGUFParseError(offset, f"unknown metadata value type {vtype}")
        fmt, _ = spec
        value, offset = self.read(offset, fmt)
        return bool(value) if vtype == 7 else value, offset


def tensor_byte_size(elements: int, dtype: int) -> int | None:
    spec = GGML_TYPES.get(dtype)
    if spec is None or elements < 0:
        return None
    per_block, bytes_per_block = spec
    if elements % per_block != 0 and per_block > 1:
        return None
    return (elements // per_block) * bytes_per_block


def _header_error(path: str, offset: int, message: str, size: int, sha256: str) -> ParseResult:
    result = ParseResult("gguf", size, sha256, risk_tier=RiskTier.FORMAT)
    result.findings.append(
        Finding.from_rule(
            "MB-GGUF-HEADER",
            path,
            offset,
            message,
            Witness(
                "GGUF structural failure",
                (
                    WitnessStep("artifact", "declares GGUF magic", path, 0, "FORMAT"),
                    WitnessStep("parser", message, path, offset, "FORMAT"),
                ),
                message,
                "loader abort or memory corruption during model load",
            ),
        )
    )
    return result


def parse_gguf(path: str, data: bytes) -> ParseResult:
    size = len(data)
    sha256 = sha256_bytes(data)
    if size < 24 or data[:4] != GGUF_MAGIC:
        return _header_error(
            path, 0, "missing GGUF magic or truncated 24-byte header", size, sha256
        )
    version = struct.unpack_from("<I", data, 4)[0]
    cursor = 24
    if version not in SUPPORTED_VERSIONS:
        return _header_error(path, 4, f"unsupported GGUF version {version}", size, sha256)
    tensor_count, kv_count = struct.unpack_from("<QQ", data, 8)
    if tensor_count > size // 24 or kv_count > size // 9:
        return _header_error(path, 8, "implausible tensor or metadata count", size, sha256)

    reader = _Reader(data, version, DEFAULT_ALIGNMENT)
    metadata: dict[str, object] = {}
    findings: list[Finding] = []
    peak = RiskTier.FORMAT
    try:
        for _ in range(kv_count):
            key, cursor = reader.read_string(cursor)
            vtype, cursor = reader.read(cursor, "<I")
            value, cursor = reader.read_value(cursor, vtype)
            metadata[key] = value
            if key == "general.alignment":
                if (
                    isinstance(value, int)
                    and 1 <= value <= MAX_ALIGNMENT
                    and value & (value - 1) == 0
                ):
                    reader.alignment = value
                else:
                    findings.append(
                        Finding.from_rule(
                            "MB-GGUF-HEADER",
                            path,
                            cursor,
                            f"invalid general.alignment {value!r}; "
                            f"expected power of two <= {MAX_ALIGNMENT}",
                        )
                    )
                    peak = max(peak, RiskTier.FORMAT)
    except GGUFParseError as exc:
        return _header_error(path, exc.offset, str(exc), size, sha256)

    tensor_findings, tensor_risk, tensor_meta, declared_end = _parse_tensors(
        path, data, reader, cursor, tensor_count
    )
    findings.extend(tensor_findings)
    peak = max(peak, tensor_risk)

    template_findings, template_risk = scan_template_mapping(metadata, path)
    findings.extend(template_findings)
    peak = max(peak, template_risk)

    result = ParseResult(
        "gguf",
        size,
        sha256,
        metadata=_public_metadata(metadata),
        tensors=tensor_meta["count"],
        risk_tier=peak,
        findings=findings,
        declared_end=declared_end,
    )
    if declared_end is not None:
        check_trailing(path, declared_end, size, data, result)
        if size > declared_end:
            result.risk_tier = max(result.risk_tier, RiskTier.RCE)
    return result


def _public_metadata(metadata: dict[str, object]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in metadata.items():
        if isinstance(value, (str, int, float, bool)) and key != "chat_template":
            out[key] = value
        elif (
            isinstance(value, list)
            and len(value) <= 32
            and all(isinstance(item, (str, int, float, bool)) for item in value)
        ):
            out[key] = value
        elif key in ("chat_template", "tokenizer.chat_template"):
            out[key] = f"<{len(str(value))} chars>"
    return out


def _parse_tensors(
    path: str, data: bytes, reader: _Reader, cursor: int, tensor_count: int
) -> tuple[list[Finding], RiskTier, dict[str, object], int | None]:
    findings: list[Finding] = []
    peak = RiskTier.FORMAT
    names: set[str] = set()
    rows: list[tuple[int, str, int, int | None]] = []
    for _ in range(tensor_count):
        desc_start = reader.meta_aligned(cursor)
        try:
            name, cursor = reader.read_string(cursor, align=reader.version >= 3)
            dims_count, cursor = reader.read(cursor, "<I")
            if dims_count > 16:
                raise GGUFParseError(cursor, f"tensor has {dims_count} dimensions")
            dims: list[int] = []
            for _ in range(dims_count):
                dim, cursor = reader.read(cursor, "<Q")
                dims.append(dim)
            dtype, cursor = reader.read(cursor, "<I")
            offset, cursor = reader.read(cursor, "<Q")
        except GGUFParseError as exc:
            findings.append(
                Finding.from_rule(
                    "MB-GGUF-TENSOR", path, exc.offset, f"truncated tensor descriptor: {exc}"
                )
            )
            return findings, RiskTier.TENSOR, {"count": len(rows)}, None
        name_at = desc_start
        elements = 1
        for dim in dims:
            elements *= dim
        byte_size = tensor_byte_size(elements, dtype)
        if name in names:
            findings.append(
                Finding.from_rule(
                    "MB-GGUF-TENSOR", path, name_at, f"duplicate tensor name '{name}'"
                )
            )
            peak = max(peak, RiskTier.TENSOR)
        names.add(name)
        if byte_size is None:
            findings.append(
                Finding.from_rule(
                    "MB-GGUF-TENSOR",
                    path,
                    name_at,
                    f"tensor '{name}' has unsupported dtype {dtype} or non-integral block size",
                )
            )
            peak = max(peak, RiskTier.TENSOR)
        rows.append((name_at, name, offset, byte_size))

    expected_offset = reader.aligned(cursor)
    declared_end = expected_offset
    for name_at, name, offset, byte_size in rows:
        if byte_size is None:
            continue
        if offset != expected_offset:
            findings.append(
                Finding.from_rule(
                    "MB-GGUF-TENSOR",
                    path,
                    name_at,
                    f"tensor '{name}' declares offset {offset}, expected {expected_offset} "
                    f"({offset - expected_offset:+d} byte gap/overlap)",
                    Witness(
                        "GGUF tensor offset divergence",
                        (
                            WitnessStep(
                                "header",
                                "expects contiguous tensor data",
                                path,
                                expected_offset,
                                "TENSOR",
                            ),
                            WitnessStep(
                                "tensor", f"declares offset {offset}", path, name_at, "TENSOR"
                            ),
                            WitnessStep(
                                "loader",
                                "may map unmapped gap or overlap slices",
                                path,
                                offset,
                                "RCE",
                            ),
                        ),
                        f"offset {offset} vs expected {expected_offset}",
                        "hidden payload in unmapped gap or aliased tensor memory",
                    ),
                )
            )
            peak = max(peak, RiskTier.TENSOR)
        expected_offset += align_up(byte_size, reader.alignment)
        declared_end = max(declared_end, expected_offset)
    return findings, peak, {"count": len(rows)}, declared_end
