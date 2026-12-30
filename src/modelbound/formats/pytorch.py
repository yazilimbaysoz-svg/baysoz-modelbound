"""PyTorch archive / pickle glass-box static opcode disassembly (never unpickles).

Baysöz Labs <baysozlabs@proton.me> — Principal Engineering Division (appsec-redteam)
"""

from __future__ import annotations

import io
import pickletools
import zipfile

from modelbound.formats.common import ParseResult
from modelbound.model import Finding, RiskTier, Witness, WitnessStep, sha256_bytes

DANGEROUS_MODULES = frozenset(
    {
        "os",
        "posix",
        "nt",
        "subprocess",
        "sys",
        "shutil",
        "builtins",
        "__builtin__",
        "importlib",
        "socket",
        "urllib",
        "urllib.request",
        "requests",
        "pty",
        "commands",
        "webbrowser",
        "ctypes",
        "signal",
        "marshal",
        "torch.storage",
        "torch._dynamo",
    }
)
DANGEROUS_NAMES = frozenset(
    {
        "eval",
        "exec",
        "compile",
        "__import__",
        "getattr",
        "setattr",
        "system",
        "popen",
        "run",
        "Popen",
        "spawn",
        "check_output",
        "urlopen",
        "urlretrieve",
        "_load_from_bytes",
        "loads",
        "load",
        "reduce",
    }
)
BENIGN_GLOBALS = frozenset(
    {
        "collections.OrderedDict",
        "torch._utils._rebuild_tensor_v2",
        "torch._utils._rebuild_tensor",
        "torch._utils._rebuild_parameter",
        "torch._utils._rebuild_sparse_tensor",
        "torch._utils._rebuild_qtensor",
        "numpy.core.multiarray._reconstruct",
        "numpy.core.multiarray.scalar",
        "numpy.dtypes.Float32DType",
        "numpy.ndarray",
        "torch.nn.parameter.Parameter",
        "torch.Size",
        "torch.dtype",
        "torch.device",
        "torch.layout",
        "torch.memory_format",
    }
)
MAX_PICKLE_BYTES = 32 * 1024 * 1024
MAX_ZIP_MEMBERS = 20_000


def _is_dangerous(module: str, qualname: str) -> bool:
    full = f"{module}.{qualname}"
    if full in BENIGN_GLOBALS:
        return False
    if module in DANGEROUS_MODULES:
        return True
    leaf = qualname.split(".")[-1]
    return leaf in DANGEROUS_NAMES or "eval" in leaf.lower() or "exec" in leaf.lower()


def disassemble_pickle(
    data: bytes, path: str, base_offset: int, findings: list[Finding]
) -> tuple[RiskTier, list[str]]:
    peak = RiskTier.FORMAT
    dangerous: list[str] = []
    string_args: list[str] = []
    seen: set[tuple[int, str]] = set()
    try:
        for opcode, arg, pos in pickletools.genops(data):
            name = opcode.name
            if name in (
                "SHORT_BINUNICODE",
                "BINUNICODE",
                "UNICODE",
                "STRING",
                "BINSTRING",
                "SHORT_BINSTRING",
            ):
                if isinstance(arg, str):
                    string_args.append(arg)
                elif isinstance(arg, bytes):
                    string_args.append(arg.decode("utf-8", "replace"))
                if len(string_args) > 16:
                    string_args.pop(0)
            if name == "GLOBAL" and isinstance(arg, str):
                module, _, qualname = arg.partition(" ")
                qualified = f"{module}.{qualname}"
                if _is_dangerous(module, qualname) and (pos, qualified) not in seen:
                    seen.add((pos, qualified))
                    dangerous.append(qualified)
                    findings.append(_rce_finding(path, base_offset + pos, qualified, name))
                    peak = RiskTier.RCE
            elif name == "STACK_GLOBAL" and len(string_args) >= 2:
                module, qualname = string_args[-2], string_args[-1]
                qualified = f"{module}.{qualname}"
                if _is_dangerous(module, qualname) and (pos, qualified) not in seen:
                    seen.add((pos, qualified))
                    dangerous.append(qualified)
                    findings.append(_rce_finding(path, base_offset + pos, qualified, name))
                    peak = RiskTier.RCE
            elif name in ("PERSID", "BINPERSID"):
                findings.append(
                    Finding.from_rule(
                        "MB-PICKLE-RCE",
                        path,
                        base_offset + pos,
                        f"pickle persistence opcode {name} requires external resolution",
                        Witness(
                            "Pickle external persistence gadget",
                            (
                                WitnessStep(
                                    "pickle", f"emits {name}", path, base_offset + pos, "EXEC"
                                ),
                                WitnessStep(
                                    "loader",
                                    "delegates resolution to persistent_load",
                                    path,
                                    base_offset + pos,
                                    "RCE",
                                ),
                            ),
                            name,
                            "arbitrary object reconstruction",
                        ),
                    )
                )
                peak = max(peak, RiskTier.RCE)
    except (ValueError, IndexError, KeyError, UnicodeError) as exc:
        findings.append(
            Finding.from_rule(
                "MB-PICKLE-RCE", path, base_offset, f"malformed pickle opcode stream: {exc}"
            )
        )
        peak = max(peak, RiskTier.EXEC)
    return peak, dangerous


def _rce_finding(path: str, offset: int, qualified: str, opcode: str) -> Finding:
    return Finding.from_rule(
        "MB-PICKLE-RCE",
        path,
        offset,
        f"pickle {opcode} imports callable '{qualified}'",
        Witness(
            "Pickle gadget reaches arbitrary execution",
            (
                WitnessStep("pickle", f"{opcode} references {qualified}", path, offset, "RCE"),
                WitnessStep(
                    "REDUCE", "invokes imported callable on stream state", path, offset, "RCE"
                ),
                WitnessStep(
                    "torch.load", "executes gadget when weights_only=False", path, offset, "RCE"
                ),
            ),
            f"{opcode} {qualified}",
            "remote code execution on model load (CWE-502)",
        ),
    )


def _traversal_finding(path: str, member: str, reason: str) -> Finding:
    return Finding.from_rule(
        "MB-ZIP-TRAVERSAL",
        path,
        0,
        f"archive member '{member}': {reason}",
        Witness(
            "Malicious PyTorch archive member",
            (
                WitnessStep("zip", f"declares member '{member}'", path, 0, "EXEC"),
                WitnessStep("extractor", reason, path, 0, "EXEC"),
            ),
            member,
            "filesystem write outside extraction root or resource exhaustion",
        ),
    )


def parse_pytorch(path: str, data: bytes) -> ParseResult:
    size = len(data)
    sha256 = sha256_bytes(data)
    findings: list[Finding] = []
    peak = RiskTier.FORMAT
    metadata: dict[str, object] = {}
    tensors = 0

    if data[:2] == b"PK":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                infos = archive.infolist()
                if len(infos) > MAX_ZIP_MEMBERS:
                    findings.append(
                        Finding.from_rule(
                            "MB-ZIP-TRAVERSAL", path, 0, f"archive has {len(infos)} members"
                        )
                    )
                    peak = max(peak, RiskTier.EXEC)
                for info in infos:
                    name = info.filename
                    parts = name.replace("\\", "/").split("/")
                    if name.startswith("/") or ":" in parts[0] or ".." in parts:
                        findings.append(_traversal_finding(path, name, "path traversal"))
                        peak = max(peak, RiskTier.RCE)
                    mode = info.external_attr >> 16
                    if (mode & 0o170000) == 0o120000:
                        findings.append(_traversal_finding(path, name, "symlink entry"))
                        peak = max(peak, RiskTier.RCE)
                    if (
                        info.file_size > 1_000_000
                        and info.file_size / max(1, info.compress_size) > 100
                    ):
                        findings.append(
                            _traversal_finding(path, name, "zip-bomb compression ratio")
                        )
                        peak = max(peak, RiskTier.EXEC)
                    if "/code/" in f"/{name}/" and name.lower().endswith(
                        (".py", ".pyc", ".so", ".dll", ".pyd")
                    ):
                        findings.append(
                            Finding.from_rule(
                                "MB-TORCH-CODE",
                                path,
                                0,
                                f"torch.package executable module '{name}'",
                                Witness(
                                    "torch.package arbitrary code module",
                                    (
                                        WitnessStep("archive", f"embeds '{name}'", path, 0, "RCE"),
                                        WitnessStep(
                                            "torch.package", "imports code/ on load", path, 0, "RCE"
                                        ),
                                    ),
                                    name,
                                    "arbitrary Python execution when loading the package",
                                ),
                            )
                        )
                        peak = max(peak, RiskTier.RCE)
                    if (
                        name.endswith("data.pkl")
                        and info.file_size <= MAX_PICKLE_BYTES
                        and info.compress_size <= 8 * 1024 * 1024
                    ):
                        raw = archive.read(info)
                        tier, dangerous = disassemble_pickle(raw, f"{path}#{name}", 0, findings)
                        peak = max(peak, tier)
                        metadata[name] = {
                            "size": len(raw),
                            "dangerous_globals": dangerous,
                        }
                tensors = sum(1 for i in infos if "/data/" in i.filename)
                metadata["zip_members"] = len(infos)
        except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
            findings.append(
                Finding.from_rule("MB-PICKLE-RCE", path, 0, f"malformed ZIP archive: {exc}")
            )
            peak = max(peak, RiskTier.EXEC)
        return ParseResult(
            "pytorch-zip",
            size,
            sha256,
            metadata=metadata,
            tensors=tensors,
            risk_tier=peak,
            findings=findings,
        )

    if size <= MAX_PICKLE_BYTES and (
        data[:1] == b"\x80"
        or data[:1] == b"c"
        or path.lower().endswith((".pkl", ".pickle", ".pt", ".pth"))
    ):
        tier, dangerous = disassemble_pickle(data, path, 0, findings)
        metadata["pickle_dangerous_globals"] = dangerous
        return ParseResult(
            "pickle", size, sha256, metadata=metadata, risk_tier=tier, findings=findings
        )

    findings.append(
        Finding.from_rule("MB-PICKLE-RCE", path, 0, "unrecognized pickle/zip container")
    )
    return ParseResult("unknown", size, sha256, risk_tier=RiskTier.EXEC, findings=findings)
