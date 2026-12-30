# Security Policy — Baysöz Labs <baysozlabs@proton.me>

## Threat model
Inputs are untrusted AI model artifacts obtained from public hubs, CI caches, fine-tuning pipelines and third-party vendors. Attackers control binary headers, metadata strings, tensor payloads, archive member names, pickle opcodes and protobuf fields.

## Security controls
- Static analysis only: no `pickle.load`, no `torch.load`, no model loader, no archive extraction, no template rendering, no subprocess execution.
- All lengths, counts, offsets and compressions are bounded before allocation or iteration.
- Symlinks in target directories are ignored; ZIP symlink entries and path traversal members are reported.
- Canonical SHA-256 bundle digest and optional `.modelbound-lock.json` pin verification detect silent model substitution.
- SARIF 2.1.0 output integrates directly into CI quality gates with `--fail-on CRITICAL`.

## Responsible disclosure
Report vulnerabilities privately to `baysozlabs@proton.me`. Include a minimal reproducible artifact, the `baysoz-modelbound --version` string and the SARIF output. Do not publish exploit payloads in public issues.

## Recommended enterprise deployment
1. `baysoz-modelbound pin <model-dir>` in the release pipeline to lock upstream digests.
2. `baysoz-modelbound scan <model-dir> --lock <model-dir>/.modelbound-lock.json --require-pins --format sarif --fail-on HIGH` as a required CI check.
3. Deny raw pickle and torch.package containers with `--deny-format pickle --deny-format pytorch-zip`.
4. Diff successive release scans with `baysoz-modelbound diff <baseline.json> <model-dir>`.
