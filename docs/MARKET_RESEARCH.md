# Market Research & Non-Redundancy Proof — Baysöz Labs <baysozlabs@proton.me>

## Scope decision (2026-12-30)
`baysoz-modelbound` targets **offline multi-format AI model artifact forensics**: structural binary parsing of GGUF v2/v3, safetensors, PyTorch ZIP/pickle, ONNX protobuf, and model-controlled chat templates, with exact tensor-layout reconstruction, appended-payload detection, glass-box opcode disassembly, adversarial witnesses, digest pinning and SARIF 2.1.0 CI gates.

## Live ecosystem demand (GitHub, 2026-12-30)
| Signal | Evidence | Implication |
|---|---|---|
| `Root0ne/gguf-radar` — 1,077 stars | "Checks LLM model files for hidden malware and poisoned chat templates without running them" | Active 2026 demand for execution-free model file inspection |
| `huggingface/hub-docs` open issue (2026-11-29) | "Feature request: reject or flag GGUF files with data after the last tensor, and scan chat templates for hidden directive" | Unresolved upstream gap: exact tensor-end computation + template scanning |
| `vlewin/splash-control` open issue (2026-12-13) | "Explore: detect malicious GGUF models (chat-template injection, appended payloads) before launch" | Confirms the exact dual threat model as of December 2026 |
| `UnitOneAI/SecuritySkills` open issue (2026-06-03) | "[REVIEW] model-supply-chain: bind composed model artifact identity" | Composed-artifact digest binding is an open supply-chain requirement |
| `safetensors/safetensors` — 4,095 stars | Reference safe tensor container | Widely deployed format whose metadata/offset conformance must be checked |
| `mattpocock/skills` 360,764, `obra/superpowers` 345,579, `anthropics/skills` 213,508, `cloudflare/security-audit-skill` 91,142 | Agent Skills boom | Existing `baysoz-skillbound` already covers Agent Skills capability confinement |

## Adjacent 2026-2027 threat taxonomy
- **OWASP LLM Top 10**: LLM01 Prompt Injection (poisoned `chat_template`), LLM05 Supply Chain Vulnerabilities (pickle RCE, trojanized GGUF, external ONNX `external_data`).
- **CWE-506** Embedded Malicious Code: undeclared bytes appended past the final tensor region.
- **CWE-502** Deserialization of Untrusted Data: `torch.load(weights_only=False)` pickle gadget graphs.
- **CWE-94** Code Injection: `torch.package` `code/` modules and ONNX `Python` custom operators.
- **CWE-22** Path Traversal: crafted PyTorch ZIP member names and symlinks.
- **CWE-345** Insufficient Verification of Data Authenticity: missing or drifted composed-artifact digest pins.

## Non-redundancy proof against 186 live `yazilimbaysoz-svg` repositories
The live organization already contains 186 repositories. Closest adjacent projects and the exact boundary separating them:

| Existing repository | Covered boundary | Why `baysoz-modelbound` is distinct |
|---|---|---|
| `baysoz-skillbound` | Agent Skills `allowed-tools` capability lattice | No model binary formats, no tensor-layout math, no pickle/ONNX parsers |
| `baysoz-slopsquatgate` | Package-name typo/dependency origin | Does not parse GGUF/safetensors/ONNX wire formats |
| `baysoz-attestproof` | OCI image layout digest/attestation | Operates on container layers, not ML tensor containers or chat templates |
| `baysoz-archivebound` | Generic archive containment | No GGML dtype-size reconstruction, no pickle opcode disassembly, no ONNX protobuf graph analysis |
| `baysoz-actionlock`, `baysoz-sopslattice`, `baysoz-mcpbound`, `baysoz-a2abound` | CI/agent/tool protocol policy | No model-artifact format surface |

A full name/description scan of all 186 live repositories confirmed **zero** projects performing GGUF v2/v3 header + tensor table reconstruction, safetensors offset conformance, execution-free pickle opcode disassembly, ONNX protobuf wire auditing, or chat-template injection forensics.

## Why now (2026-2027)
1. Model files are distributed as opaque binaries across hubs, CI caches, artifact registries and fine-tuned derivative chains.
2. `chat_template` is attacker-controllable model metadata that reaches the inference renderer; static review of raw bytes misses bidi controls and embedded directives.
3. Pickle-based `.pt`/`.pth` checkpoints remain widespread despite safetensors migration, so glass-box opcode screening is a required enterprise control.
4. Existing scanners focus on hashes or malware signatures; none prove exact tensor-boundary containment with reproducible adversarial witnesses and SARIF CI gating.

## Deliberate non-goals
- No local LLM inference, no model loading, no `torch.load`, no `pickle.load`, no subprocess execution of untrusted content.
- No signature of upstream model trust; `baysoz-modelbound` proves *what the bytes do*, not *who published them*.
