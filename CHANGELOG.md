# Changelog — Baysöz Labs <baysozlabs@proton.me>

## 1.0.0 (2026-12-30)
- Initial production release of `baysoz-modelbound`, an offline multi-format AI model artifact forensic oracle.
- GGUF v2/v3 header, metadata, GGML dtype block table and tensor-layout reconstruction with appended-payload detection.
- Safetensors header length, duplicate-key, dtype/shape/offset, alignment and non-overlap conformance.
- Execution-free PyTorch ZIP/pickle opcode disassembly with RCE gadget witnesses, traversal and zip-bomb detection, and `torch.package` `code/` module detection.
- Dependency-free ONNX protobuf wire parser with `Python`/`PyOp` custom operator and `external_data` detection.
- Chat-template bidi control, Jinja2 sandbox escape, role spoofing and exfiltration URL analysis.
- Canonical digest pinning, baseline diff, policy enforcement, text/JSON/SARIF 2.1.0 output and 10-artifact adversarial self-test corpus.
