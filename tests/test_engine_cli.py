"""Engine, provenance, policy and CLI tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from modelbound.cli import VERSION_STRING, build_parser, main
from modelbound.engine import run_selftest, scan_paths, sniff_format
from modelbound.model import ATTRIBUTION, ENGINE_NAME, ENGINE_VERSION, LOCKFILE
from modelbound.report import render_sarif
from modelbound.witness import build_gguf, forge_corpus

CORPUS = {name: data for name, _, data in forge_corpus()}


def test_version_and_help_attribute_baysöz_labs(capsys):
    assert ATTRIBUTION in VERSION_STRING
    assert ENGINE_NAME in VERSION_STRING
    assert ENGINE_VERSION in VERSION_STRING
    with pytest.raises(SystemExit) as exc:
        build_parser().parse_args(["--version"])
    assert exc.value.code == 0
    assert ATTRIBUTION in capsys.readouterr().out
    with pytest.raises(SystemExit) as exc:
        build_parser().parse_args(["--help"])
    assert exc.value.code == 0
    assert ATTRIBUTION in capsys.readouterr().out


def test_selftest_coverage_and_sarif():
    report = run_selftest()
    rules = {f.rule_id for f in report.findings}
    assert {
        "MB-TRAILING-PAYLOAD",
        "MB-PICKLE-RCE",
        "MB-TORCH-CODE",
        "MB-TEMPLATE",
        "MB-ONNX-OP",
    }.issubset(rules)
    assert main(["selftest", "--format", "sarif"]) == 0
    sarif = json.loads(render_sarif(report))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["organization"] == ATTRIBUTION
    assert len(sarif["runs"][0]["results"]) == len(report.findings)


def test_forge_and_pin_and_drift(tmp_path: Path, capsys):
    corpus_dir = tmp_path / "corpus"
    assert main(["forge", str(corpus_dir)]) == 0
    assert len(list(corpus_dir.glob("*"))) == len(CORPUS)
    assert main(["pin", str(corpus_dir)]) == 0
    lock = corpus_dir / LOCKFILE
    assert lock.is_file()
    assert main(["scan", str(corpus_dir), "--lock", str(lock), "--require-pins"]) == 2

    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "model.gguf").write_bytes(build_gguf({"general.architecture": "llama"}, [], b""))
    assert main(["pin", str(clean)]) == 0
    report = scan_paths([str(clean)], lock_path=str(clean / LOCKFILE), require_pins=True)
    assert not any(f.rule_id == "MB-PROVENANCE" for f in report.findings)

    (clean / "model.gguf").write_bytes(build_gguf({"general.architecture": "llama"}, [], b"X"))
    drift = scan_paths([str(clean)], lock_path=str(clean / LOCKFILE), require_pins=True)
    assert any(f.rule_id == "MB-PROVENANCE" for f in drift.findings)


def test_baseline_diff(tmp_path: Path):
    good = tmp_path / "good"
    good.mkdir()
    (good / "clean.gguf").write_bytes(build_gguf({"general.architecture": "llama"}, [], b""))
    baseline = tmp_path / "baseline.json"
    assert main(["scan", str(good), "--format", "json"]) == 0
    first = scan_paths([str(good)])
    baseline.write_text(json.dumps(first.to_dict()), encoding="utf-8")
    (good / "evil.gguf").write_bytes(CORPUS["rce-gadget.pt"])
    second = scan_paths([str(good)], baseline=str(baseline))
    assert second.baseline_diff["added"]
    assert second.baseline_diff["removed"] == []


def test_policy_deny_format_and_size(tmp_path: Path):
    target = tmp_path / "rce-gadget.pt"
    target.write_bytes(CORPUS["rce-gadget.pt"])
    denied = scan_paths([str(target)], deny_formats=("pickle",))
    assert any(f.rule_id == "MB-POLICY" for f in denied.findings)
    oversized = scan_paths([str(target)], max_size=8)
    assert any(f.rule_id == "MB-SIZE" for f in oversized.findings)


def test_sniff_format():
    assert sniff_format(CORPUS["appended-payload.gguf"], "a.gguf") == "gguf"
    assert sniff_format(CORPUS["trailing.safetensors"], "a.safetensors") == "safetensors"
    assert sniff_format(CORPUS["torch-package.pt"], "a.pt") == "pytorch-zip"
    assert sniff_format(CORPUS["python-op.onnx"], "a.onnx") == "onnx"
    assert sniff_format(CORPUS["rce-gadget.pt"], "a.pt") == "pickle"
    assert sniff_format(b"random", "a.bin") == "unknown"


def test_json_attribution_and_fingerprints(capsys):
    assert main(["selftest", "--format", "json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["attribution"] == ATTRIBUTION
    assert document["engine"] == ENGINE_NAME
    assert document["bundle_digest"]
    assert all(len(f["fingerprint"]) == 16 for f in document["findings"])
