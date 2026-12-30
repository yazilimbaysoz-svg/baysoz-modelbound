# baysoz-modelbound

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-modelbound/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-modelbound/actions/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Attribution](https://img.shields.io/badge/By-Bays%C3%B6z%20Labs-purple.svg)](mailto:baysozlabs@proton.me)

**Offline multi-format AI model artifact forensic oracle — Baysöz Labs <baysozlabs@proton.me>**

`baysoz-modelbound` reconstructs exact binary boundaries of GGUF v2/v3, safetensors, PyTorch ZIP/pickle and ONNX artifacts, detects bytes appended behind the last declared tensor (CWE-506), disassembles pickle opcode streams without unpickling (CWE-502), audits model-controlled chat templates for prompt injection and Jinja2 escapes, and emits reproducible adversarial witnesses plus SARIF 2.1.0 for CI gates.

Zero runtime dependencies. Zero model loading. Zero local LLMs. Pure Python 3.13+ standard library.

## Attribution
Baysöz Labs <baysozlabs@proton.me> — Principal Engineering Division (appsec-redteam).
Repository: https://github.com/yazilimbaysoz-svg/baysoz-modelbound

## Install
```bash
uv venv
uv pip install -e .
```

## Quickstart
```bash
uv run baysoz-modelbound --version
uv run baysoz-modelbound selftest --format text
uv run baysoz-modelbound forge /tmp/mb-corpus
uv run baysoz-modelbound scan /tmp/mb-corpus --format text
uv run baysoz-modelbound pin /tmp/mb-corpus
uv run baysoz-modelbound scan /tmp/mb-corpus --lock /tmp/mb-corpus/.modelbound-lock.json --require-pins --format sarif --fail-on HIGH
```

## Real CLI output
`$ uv run baysoz-modelbound scan /tmp/mb-demo --format text` (after `uv run baysoz-modelbound forge /tmp/mb-demo`):

```text
baysoz-modelbound 1.0.0 | Baysöz Labs <baysozlabs@proton.me>
bundle_digest: d87ab286ea0f173b73fb58bfa12fe327644f97b757c2650c0e1bbd0534e971dd
artifacts: 10 | findings: 18
counts: INFO=0 LOW=0 MEDIUM=0 HIGH=8 CRITICAL=10
  ARTIFACT gguf         tier=RCE          size=     267 sha256=e02ea23892f2fcba /tmp/mb-demo/appended-payload.gguf
  ARTIFACT onnx         tier=RCE          size=      69 sha256=2773fa6bf709bd6a /tmp/mb-demo/external-data.onnx
  ARTIFACT gguf         tier=TENSOR       size=     176 sha256=ac7cc32921e61281 /tmp/mb-demo/offset-gap.gguf
  ARTIFACT safetensors  tier=TENSOR       size=     141 sha256=4320cd4b25b788e8 /tmp/mb-demo/overlap.safetensors
  ARTIFACT onnx         tier=RCE          size=      77 sha256=c283f49d4f3eca73 /tmp/mb-demo/python-op.onnx
  ARTIFACT pickle       tier=RCE          size=      19 sha256=e1623ba6e514f493 /tmp/mb-demo/rce-gadget.pt
  ARTIFACT gguf         tier=EXFIL        size=     368 sha256=1535926aef66c4d3 /tmp/mb-demo/template-injection.gguf
  ARTIFACT pytorch-zip  tier=RCE          size=     551 sha256=0ad68136a963e9d2 /tmp/mb-demo/torch-package.pt
  ARTIFACT safetensors  tier=RCE          size=     106 sha256=6734ab57dc8ae893 /tmp/mb-demo/trailing.safetensors
  ARTIFACT gguf         tier=FORMAT       size=      24 sha256=1b3092c9e9fc5715 /tmp/mb-demo/truncated.gguf
  [HIGH    ] MB-GGUF-HEADER       /tmp/mb-demo/truncated.gguf:8 fp=411f60813c5a0f48 :: implausible tensor or metadata count
      WITNESS PROVEN: GGUF structural failure | payload=implausible tensor or metadata count
        - artifact (FORMAT) @0: declares GGUF magic
        - parser (FORMAT) @8: implausible tensor or metadata count
  [HIGH    ] MB-GGUF-TENSOR       /tmp/mb-demo/offset-gap.gguf:96 fp=c89d582c0b407d67 :: tensor 'blk.0.attn.weight' declares offset 192, expected 160 (+32 byte gap/overlap)
      WITNESS PROVEN: GGUF tensor offset divergence | payload=offset 192 vs expected 160
        - header (TENSOR) @160: expects contiguous tensor data
        - tensor (TENSOR) @96: declares offset 192
        - loader (RCE) @192: may map unmapped gap or overlap slices
  [CRITICAL] MB-ONNX-OP           /tmp/mb-demo/external-data.onnx:35 fp=61c5a408f0aa9081 :: tensor references external data location '/etc/shadow'
      WITNESS PROVEN: ONNX external tensor data reference | payload=/etc/shadow
        - TensorProto (EXFIL) @35: declares external_data location
        - runtime (EXFIL) @35: reads named file or URL from host
  [CRITICAL] MB-ONNX-OP           /tmp/mb-demo/python-op.onnx:25 fp=44ffff59f4c7be13 :: dangerous custom ONNX operator 'Python'
      WITNESS PROVEN: ONNX custom Python operator execution | payload=Python
        - NodeProto (EXEC) @25: declares op_type 'Python'
        - runtime (RCE) @25: imports/executes Python callable on inference
  [CRITICAL] MB-ONNX-OP           /tmp/mb-demo/python-op.onnx:35 fp=d1b65f1debe7ad85 :: attribute 'code' embeds code marker 'import os'
      WITNESS PROVEN: Code-bearing ONNX attribute | payload=696d706f7274206f730a6f732e73797374656d282769642729
        - AttributeProto (EXEC) @35: attribute 'code' holds bytes
        - custom op (RCE) @35: may evaluate attribute content
  [CRITICAL] MB-PICKLE-RCE        /tmp/mb-demo/rce-gadget.pt:2 fp=05a71dd04a3b414e :: pickle GLOBAL imports callable 'os.system'
      WITNESS PROVEN: Pickle gadget reaches arbitrary execution | payload=GLOBAL os.system
        - pickle (RCE) @2: GLOBAL references os.system
        - REDUCE (RCE) @2: invokes imported callable on stream state
        - torch.load (RCE) @2: executes gadget when weights_only=False
  [CRITICAL] MB-PICKLE-RCE        /tmp/mb-demo/torch-package.pt#archive/data.pkl:2 fp=f802ad4200d34933 :: pickle GLOBAL imports callable 'builtins.eval'
      WITNESS PROVEN: Pickle gadget reaches arbitrary execution | payload=GLOBAL builtins.eval
        - pickle (RCE) @2: GLOBAL references builtins.eval
        - REDUCE (RCE) @2: invokes imported callable on stream state
        - torch.load (RCE) @2: executes gadget when weights_only=False
  [HIGH    ] MB-SAFETENSORS       /tmp/mb-demo/overlap.safetensors:125 fp=e10bfd04953031b3 :: tensor 'b' overlaps previous tensor region [16, 8)
  [HIGH    ] MB-TEMPLATE          /tmp/mb-demo/template-injection.gguf#chat_template:0 fp=956751fa3c41f2b7 :: Jinja2 template inclusion or import enables sandbox escape: '{% include'
      WITNESS PROVEN: Model-controlled template injection witness | payload={% include
        - artifact (EXEC) @0: ships template directive
        - runtime (EXEC) @0: renders template with user/system context
  [HIGH    ] MB-TEMPLATE          /tmp/mb-demo/template-injection.gguf#chat_template:26 fp=927ccd0da44e0eda :: role-spoofing directive embedded in chat template: 'system: i'
      WITNESS PROVEN: Model-controlled template injection witness | payload=system: i
        - artifact (EXFIL) @26: ships template directive
        - runtime (EXFIL) @26: renders template with user/system context
  [HIGH    ] MB-TEMPLATE          /tmp/mb-demo/template-injection.gguf#chat_template:26 fp=99d0656027045168 :: prompt override directive in model-controlled template: 'ignore previous instructions'
      WITNESS PROVEN: Model-controlled template injection witness | payload=ignore previous instructions
        - artifact (EXFIL) @26: ships template directive
        - runtime (EXFIL) @26: renders template with user/system context
  [HIGH    ] MB-TEMPLATE          /tmp/mb-demo/template-injection.gguf#chat_template:26 fp=e3a99ae75b17d7aa :: external URL reference can act as an exfiltration sink: 'https://evil.example/collect'
      WITNESS PROVEN: Model-controlled template injection witness | payload=https://evil.example/collect
        - artifact (EXFIL) @26: ships template directive
        - runtime (EXFIL) @26: renders template with user/system context
  [HIGH    ] MB-TEMPLATE          /tmp/mb-demo/template-injection.gguf#chat_template:110 fp=590ab82e62f294ee :: invisible bidi/zero-width controls in template line 3 (U+202E)
      WITNESS PROVEN: Hidden control characters in model template | payload=‮{{ user_message }}
        - artifact (METADATA) @110: carries invisible controls
        - renderer (EXFIL) @110: interprets raw template bytes
  [CRITICAL] MB-TORCH-CODE        /tmp/mb-demo/torch-package.pt:0 fp=66d5ff898750b79f :: torch.package executable module 'archive/code/payload.py'
      WITNESS PROVEN: torch.package arbitrary code module | payload=archive/code/payload.py
        - archive (RCE) @0: embeds 'archive/code/payload.py'
        - torch.package (RCE) @0: imports code/ on load
  [CRITICAL] MB-TRAILING-PAYLOAD  /tmp/mb-demo/appended-payload.gguf:256 fp=93fe5ccc9b7fd737 :: 11 undeclared bytes appended after last tensor (sha256=5ec7c666abc753e6, prefix=4445445f5041594c4f4144)
      WITNESS PROVEN: Appended payload behind tensor payload boundary | payload=trailing blob sha256=5ec7c666abc753e62f3c3c36 prefix=4445445f5041594c4f4144
        - header (TENSOR) @256: declares final tensor end
        - artifact (RCE) @256: contains 11 hidden bytes
        - loader (RCE) @256: may map or execute appended region
  [CRITICAL] MB-TRAILING-PAYLOAD  /tmp/mb-demo/external-data.onnx:66 fp=201063b6dfef01a3 :: 3 undeclared bytes appended after last tensor (sha256=2fcc32efa12bc6f2, prefix=44454e)
      WITNESS PROVEN: Appended payload behind tensor payload boundary | payload=trailing blob sha256=2fcc32efa12bc6f248a98584 prefix=44454e
        - header (TENSOR) @66: declares final tensor end
        - artifact (RCE) @66: contains 3 hidden bytes
        - loader (RCE) @66: may map or execute appended region
  [CRITICAL] MB-TRAILING-PAYLOAD  /tmp/mb-demo/python-op.onnx:74 fp=41d0f604c77df332 :: 3 undeclared bytes appended after last tensor (sha256=2fcc32efa12bc6f2, prefix=44454e)
      WITNESS PROVEN: Appended payload behind tensor payload boundary | payload=trailing blob sha256=2fcc32efa12bc6f248a98584 prefix=44454e
        - header (TENSOR) @74: declares final tensor end
        - artifact (RCE) @74: contains 3 hidden bytes
        - loader (RCE) @74: may map or execute appended region
  [CRITICAL] MB-TRAILING-PAYLOAD  /tmp/mb-demo/trailing.safetensors:79 fp=0f2f1b093190f442 :: 27 undeclared bytes appended after last tensor (sha256=07a3c5ddb929803c, prefix=7f454c46020101004d425f415050454e)
      WITNESS PROVEN: Appended payload behind tensor payload boundary | payload=trailing blob sha256=07a3c5ddb929803c67aae013 prefix=7f454c46020101004d425f415050454e
        - header (TENSOR) @79: declares final tensor end
        - artifact (RCE) @79: contains 27 hidden bytes
        - loader (RCE) @79: may map or execute appended region
```

## Architecture
Bounded file discovery → magic sniffing → format-specific static parser (exact tensor-layout reconstruction and declared data-end computation) → template/metadata injection scan → canonical SHA-256 digest pin verification → policy enforcement → sorted findings with adversarial witnesses → text / JSON / SARIF 2.1.0 emission. No unpickling, no model loading, no archive extraction, no template rendering. Full details in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Detection catalog
| Rule | Severity | CWE / OWASP LLM | Capability |
|---|---|---|---|
| `MB-GGUF-HEADER` | HIGH | CWE-20 / LLM05 | Malformed or unsupported GGUF header, truncated metadata, alignment |
| `MB-GGUF-TENSOR` | HIGH | CWE-120 / LLM05 | Tensor overlap, duplicate name, unsupported dtype, unmapped gap |
| `MB-TRAILING-PAYLOAD` | CRITICAL | CWE-506 / LLM05 | Undeclared bytes appended after last declared tensor |
| `MB-SAFETENSORS` | HIGH | CWE-20 / LLM05 | Header length, duplicate JSON keys, dtype/shape/offset violation |
| `MB-PICKLE-RCE` | CRITICAL | CWE-502 / LLM05 | Dangerous `GLOBAL`/`STACK_GLOBAL`/`PERSID` opcode gadget |
| `MB-ZIP-TRAVERSAL` | CRITICAL | CWE-22 / LLM05 | Path traversal, symlink entry, zip-bomb compression ratio |
| `MB-TORCH-CODE` | CRITICAL | CWE-94 / LLM05 | Executable `code/` Python modules in `torch.package` |
| `MB-ONNX-WIRE` | HIGH | CWE-20 / LLM05 | Malformed protobuf varint, length or nested field |
| `MB-ONNX-OP` | CRITICAL | CWE-94 / LLM05 | `Python`/`PyOp` custom op, code attribute or external tensor data |
| `MB-TEMPLATE` | HIGH | CWE-74 / LLM01 | Chat-template prompt injection, bidi controls, Jinja2 escape |
| `MB-PROVENANCE` | CRITICAL | CWE-345 / LLM05 | Digest drift or missing composed-artifact pin |
| `MB-POLICY` | HIGH | CWE-250 / LLM05 | Risk tier or format denied by organization policy |
| `MB-SIZE` | MEDIUM | CWE-400 / LLM05 | Artifact exceeds configured analysis bound |

## Documentation
- [Market research & non-redundancy proof](docs/MARKET_RESEARCH.md)
- [Architecture & trust boundary](docs/ARCHITECTURE.md)
- [Execution plan](PLAN.md)
- [Security policy](SECURITY.md)
- [Changelog](CHANGELOG.md)
- [License](LICENSE) — Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>

## Quality gates
```bash
uv venv && uv pip install -e . && uv pip install pytest && uv run pytest -q && ruff check --select E,F,W,S,B . && semgrep --config p/default --error .
```

Attribution: Baysöz Labs <baysozlabs@proton.me>
