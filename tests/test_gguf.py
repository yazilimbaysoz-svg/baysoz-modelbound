"""GGUF parser tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import struct

from modelbound.formats.gguf import align_up, parse_gguf, tensor_byte_size
from modelbound.witness import build_gguf, forge_corpus

CORPUS = {name: data for name, _, data in forge_corpus()}


def test_clean_gguf_v3_layout():
    result = parse_gguf("clean.gguf", CORPUS["appended-payload.gguf"][:-43])
    assert result.fmt == "gguf"
    assert result.tensors == 1
    assert result.metadata["general.architecture"] == "llama"
    assert result.findings == []


def test_clean_gguf_v2_layout():
    payload = b"\x00" * 32
    data = build_gguf(
        {"general.architecture": "llama"},
        [("w", [2, 2], 0, 0)],
        payload,
        version=2,
    )
    result = parse_gguf("v2.gguf", data)
    assert result.findings == []
    assert result.declared_end == len(data)


def test_appended_payload_witness():
    result = parse_gguf("appended-payload.gguf", CORPUS["appended-payload.gguf"])
    hits = [f for f in result.findings if f.rule_id == "MB-TRAILING-PAYLOAD"]
    assert len(hits) == 1
    assert hits[0].severity == "CRITICAL"
    assert hits[0].witness is not None
    assert hits[0].witness.verdict == "PROVEN"
    assert hits[0].cwe == "CWE-506"


def test_offset_gap_detected():
    result = parse_gguf("offset-gap.gguf", CORPUS["offset-gap.gguf"])
    hits = [f for f in result.findings if f.rule_id == "MB-GGUF-TENSOR"]
    assert len(hits) == 1
    assert "+32 byte gap/overlap" in hits[0].message


def test_truncated_header_rejected():
    result = parse_gguf("truncated.gguf", CORPUS["truncated.gguf"])
    assert any(f.rule_id == "MB-GGUF-HEADER" for f in result.findings)


def test_chat_template_injection_in_gguf():
    result = parse_gguf("template-injection.gguf", CORPUS["template-injection.gguf"])
    rules = {f.rule_id for f in result.findings}
    assert "MB-TEMPLATE" in rules
    assert any("U+202E" in f.message for f in result.findings)


def test_gguf_tensor_byte_size_quantized():
    assert tensor_byte_size(32, 2) == 18
    assert tensor_byte_size(4, 0) == 16
    assert tensor_byte_size(31, 2) is None
    assert tensor_byte_size(4, 999) is None
    assert align_up(33, 32) == 64


def test_invalid_alignment_flagged():
    key = b"general.alignment"
    data = (
        b"GGUF"
        + struct.pack("<IQQ", 3, 0, 1)
        + b"\x00" * 8
        + struct.pack("<Q", len(key))
        + key
        + struct.pack("<I", 10)
        + struct.pack("<Q", 7)
    )
    result = parse_gguf("bad-align.gguf", data)
    assert any("invalid general.alignment" in f.message for f in result.findings)
