"""ONNX protobuf wire parser tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from modelbound.formats.onnx import parse_onnx
from modelbound.witness import build_onnx, forge_corpus

CORPUS = {name: data for name, _, data in forge_corpus()}


def test_clean_onnx():
    data = build_onnx("MatMul")[:-9]
    result = parse_onnx("clean.onnx", data)
    assert result.findings == []
    assert result.metadata["ir_version"] == 10


def test_python_op_and_code_attribute():
    result = parse_onnx("python-op.onnx", CORPUS["python-op.onnx"])
    messages = [f.message for f in result.findings if f.rule_id == "MB-ONNX-OP"]
    assert any("'Python'" in m for m in messages)
    assert any("code marker 'import os'" in m for m in messages)


def test_external_tensor_data():
    result = parse_onnx("external-data.onnx", CORPUS["external-data.onnx"])
    assert any("/etc/shadow" in f.message for f in result.findings)


def test_trailing_payload_onnx():
    result = parse_onnx("python-op.onnx", CORPUS["python-op.onnx"])
    assert any(f.rule_id == "MB-TRAILING-PAYLOAD" for f in result.findings)


def test_malformed_varint():
    result = parse_onnx("bad.onnx", b"\x08\x80\x80\x80\x80\x80\x80\x80\x80\x80\x80")
    assert any(f.rule_id == "MB-ONNX-WIRE" for f in result.findings)
