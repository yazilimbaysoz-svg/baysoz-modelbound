"""PyTorch/pickle glass-box analyzer tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import io
import zipfile

from modelbound.formats.pytorch import parse_pytorch
from modelbound.witness import forge_corpus

CORPUS = {name: data for name, _, data in forge_corpus()}


def _zip(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, payload in members.items():
            archive.writestr(name, payload)
    return buffer.getvalue()


def test_benign_allowlisted_pickle():
    raw = b"\x80\x04" + b"ccollections\nOrderedDict\n" + b"}\x94."
    result = parse_pytorch("benign.pt", raw)
    assert result.findings == []
    assert result.fmt == "pickle"


def test_rce_gadget_witness():
    result = parse_pytorch("rce-gadget.pt", CORPUS["rce-gadget.pt"])
    hits = [f for f in result.findings if f.rule_id == "MB-PICKLE-RCE"]
    assert len(hits) == 1
    assert "os.system" in hits[0].message
    assert hits[0].witness is not None
    assert hits[0].cwe == "CWE-502"


def test_torch_package_code_and_pickle():
    result = parse_pytorch("torch-package.pt", CORPUS["torch-package.pt"])
    rules = {f.rule_id for f in result.findings}
    assert {"MB-TORCH-CODE", "MB-PICKLE-RCE"}.issubset(rules)
    assert result.tensors == 1


def test_stack_global_gadget():
    arg = b"builtins"
    name = b"exec"
    raw = (
        b"\x80\x04\x8c"
        + bytes([len(arg)])
        + arg
        + b"\x8c"
        + bytes([len(name)])
        + name
        + b"\x93\x85."
    )
    result = parse_pytorch("stack.pt", raw)
    assert any("builtins.exec" in f.message for f in result.findings)


def test_persistence_opcode():
    raw = b"\x80\x04" + b"ccollections\nOrderedDict\n" + b"\x8c\x03pid" + b"Q."
    result = parse_pytorch("persist.pt", raw)
    assert any("persistence opcode" in f.message for f in result.findings)


def test_zip_traversal_and_symlink():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        info = zipfile.ZipInfo("../escape.pkl")
        archive.writestr(info, b"x")
        link = zipfile.ZipInfo("link.pt")
        link.create_system = 3
        link.external_attr = 0o120777 << 16
        archive.writestr(link, "/etc/shadow")
    result = parse_pytorch("evil.pt", buffer.getvalue())
    assert sum(1 for f in result.findings if f.rule_id == "MB-ZIP-TRAVERSAL") >= 2


def test_zip_bomb_ratio():
    payload = b"A" * 2_000_000
    data = _zip({"archive/data/0": payload})
    result = parse_pytorch("bomb.pt", data)
    assert any("zip-bomb" in f.message for f in result.findings)


def test_malformed_zip_rejected():
    result = parse_pytorch("bad.pt", b"PK\x03\x04" + b"\x00" * 20)
    assert any(f.rule_id == "MB-PICKLE-RCE" for f in result.findings)
