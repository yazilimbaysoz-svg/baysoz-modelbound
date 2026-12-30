# Architecture — Baysöz Labs <baysozlabs@proton.me>

## Trust boundary
`baysoz-modelbound` reads untrusted bytes strictly as data. No deserializer, evaluator, interpreter, archive extractor or model loader is ever invoked on target content. All parsing is bounded, pure Python 3.13 standard library, and deterministic.

## Pipeline
```
targets (file / directory)
  -> iter_target_files (symlink rejection, hidden-dir skip, MAX_FILES / max_size bounds)
  -> sniff_format (magic + bounded header validation)
  -> format parser (GGUF / safetensors / PyTorch-pickle / ONNX)
        -> structural invariants + exact declared data end
        -> trailing_payload_finding (CWE-506 witness)
        -> scan_template_mapping (chat_template / metadata_props)
  -> verify_pins (.modelbound-lock.json canonical SHA-256)
  -> enforce_policy (max_tier, deny_formats, max_size)
  -> ArtifactReport (canonical JSON, bundle_digest, sorted findings)
  -> render (text | json | sarif 2.1.0)
```

## Format engines
- `formats/gguf.py`: GGUF v2/v3 little-endian header, metadata value types 0-12, v3 32-byte alignment, GGML dtype block table (0-39), tensor descriptor reconstruction, expected contiguous data offset, gap/overlap detection, exact final tensor end.
- `formats/safetensors.py`: u64 header length (<= 100 MB), duplicate-key-rejecting JSON, dtype/shape/offset conformance, 8-byte alignment, non-overlap, `__metadata__` code-key and chat-template analysis, trailing byte detection.
- `formats/pytorch.py`: `pickletools.genops` static opcode disassembly (never `pickle.load`), `GLOBAL`/`STACK_GLOBAL` dangerous module + callable allowlist/denylist, `PERSID`/`BINPERSID`, ZIP member path traversal, symlink mode bits, compression-ratio zip-bomb guard, `torch.package` `code/` module detection.
- `formats/onnx.py`: dependency-free protobuf wire parser (varint, fixed32/64, length-delimited), `ModelProto`/`GraphProto`/`NodeProto`/`AttributeProto`/`TensorProto` traversal, `Python`/`PyOp` custom operator detection, `external_data` file/URL reference detection, code-bearing attributes, trailing payload boundary.
- `templates.py`: bidi/zero-width control detection, Jinja2 include/import and attribute-traversal sandbox escape patterns, role spoofing, prompt-override directives, exfiltration URL detection.

## Risk lattice (`model.RiskTier`)
`FORMAT < TENSOR < METADATA < EXEC < EXFIL < RCE < SUPPLY_CHAIN`

Every finding carries a `Witness` with ordered `WitnessStep` actors, capabilities, byte offsets, an adversarial payload and an impact statement; `Finding.fingerprint` is a truncated canonical SHA-256 over rule, path, offset, message and witness for stable baseline diffing.

## Output contracts
- `text`: operator triage with bundle digest, artifact inventory, findings and witness chains.
- `json`: canonical, sorted, attributed machine-readable report including policy and baseline diff.
- `sarif`: SARIF 2.1.0 with `tool.driver.organization = "Baysöz Labs <baysozlabs@proton.me>"`, CWE/OWASP LLM properties, byteOffset regions, matchBasedId/v1 fingerprints and witness payloads.

## Failure bounds
- Maximum single artifact: 512 MiB by default (`--max-size` configurable).
- Maximum files per invocation: 5,000.
- Maximum GGUF string: 8 MiB; array: 4,000,000 items; metadata nesting depth: 2.
- Maximum safetensors header: 100,000,000 bytes.
- Maximum pickle stream disassembled: 32 MiB; ZIP members: 20,000.
- Maximum ONNX length-delimited field: 64 MiB.
