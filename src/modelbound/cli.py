"""Command-line interface for baysoz-modelbound.

Baysöz Labs <baysozlabs@proton.me> — Principal Engineering Division (appsec-redteam)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from modelbound.engine import run_selftest, scan_paths, sniff_format
from modelbound.model import (
    ATTRIBUTION,
    ENGINE_NAME,
    ENGINE_VERSION,
    LOCKFILE,
    MAX_ARTIFACT_BYTES,
    RiskTier,
    SEVERITY_ORDER,
    canonical_json,
)
from modelbound.report import render
from modelbound.witness import forge_corpus

VERSION_STRING = f"{ENGINE_NAME} {ENGINE_VERSION} | {ATTRIBUTION}"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=ENGINE_NAME,
        description=(
            "Offline multi-format AI model artifact forensic oracle (GGUF, safetensors, "
            "PyTorch pickle/zip, ONNX, chat templates) — " + ATTRIBUTION
        ),
        epilog=f"Attribution: {ATTRIBUTION}. All analysis is local, static and execution-free.",
    )
    parser.add_argument("--version", action="version", version=VERSION_STRING)
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser(
        "scan", help="Scan model artifacts or directories", epilog=f"Attribution: {ATTRIBUTION}"
    )
    scan.add_argument("targets", nargs="+")
    scan.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    scan.add_argument("--lock", default=None, help="Path to .modelbound-lock.json")
    scan.add_argument("--require-pins", action="store_true")
    scan.add_argument("--max-tier", default="SUPPLY_CHAIN", choices=tuple(RiskTier.__members__))
    scan.add_argument("--deny-format", action="append", default=[], dest="deny_formats")
    scan.add_argument("--max-size", type=int, default=MAX_ARTIFACT_BYTES)
    scan.add_argument("--baseline", default=None, help="Prior JSON report for delta comparison")
    scan.add_argument(
        "--fail-on",
        default="CRITICAL",
        choices=("none", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"),
    )

    self_cmd = sub.add_parser(
        "selftest",
        help="Run the live adversarial witness corpus",
        epilog=f"Attribution: {ATTRIBUTION}",
    )
    self_cmd.add_argument("--format", choices=("text", "json", "sarif"), default="text")

    forge = sub.add_parser(
        "forge",
        help="Materialize the adversarial corpus into a directory",
        epilog=f"Attribution: {ATTRIBUTION}",
    )
    forge.add_argument("output")

    pin = sub.add_parser(
        "pin",
        help="Write a .modelbound-lock.json digest pin file",
        epilog=f"Attribution: {ATTRIBUTION}",
    )
    pin.add_argument("targets", nargs="+")
    pin.add_argument("--output", default=None)

    diff = sub.add_parser(
        "diff",
        help="Compare current findings against a baseline JSON report",
        epilog=f"Attribution: {ATTRIBUTION}",
    )
    diff.add_argument("baseline")
    diff.add_argument("targets", nargs="+")
    diff.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    return parser


def _cmd_scan(args: argparse.Namespace) -> int:
    report = scan_paths(
        args.targets,
        lock_path=args.lock,
        require_pins=args.require_pins,
        max_tier=args.max_tier,
        deny_formats=tuple(args.deny_formats),
        max_size=args.max_size,
        baseline=args.baseline,
    )
    sys.stdout.write(render(args.format, report))
    if args.fail_on != "none":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] >= threshold for f in report.findings):
            return 2
    return 0


def _cmd_selftest(args: argparse.Namespace) -> int:
    report = run_selftest()
    sys.stdout.write(render(args.format, report))
    distinct = {f.rule_id for f in report.findings}
    required = {
        "MB-GGUF-HEADER",
        "MB-GGUF-TENSOR",
        "MB-TRAILING-PAYLOAD",
        "MB-PICKLE-RCE",
        "MB-TORCH-CODE",
        "MB-SAFETENSORS",
        "MB-TEMPLATE",
        "MB-ONNX-OP",
    }
    if not required.issubset(distinct):
        sys.stderr.write(f"selftest coverage failure: missing {sorted(required - distinct)}\n")
        return 3
    return 0


def _cmd_forge(args: argparse.Namespace) -> int:
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    for name, _, data in forge_corpus():
        target = output / name
        target.write_bytes(data)
        sys.stdout.write(f"{target} bytes={len(data)} fmt={sniff_format(data, name)}\n")
    sys.stdout.write(f"Attribution: {ATTRIBUTION}\n")
    return 0


def _cmd_pin(args: argparse.Namespace) -> int:
    from modelbound.engine import iter_target_files
    from modelbound.model import sha256_bytes

    pins: dict[str, dict[str, object]] = {}
    for file in iter_target_files(args.targets):
        data = file.read_bytes()
        pins[file.name] = {
            "sha256": sha256_bytes(data),
            "size": len(data),
            "format": sniff_format(data, str(file)),
        }
    document = {
        "attribution": ATTRIBUTION,
        "engine": ENGINE_NAME,
        "version": ENGINE_VERSION,
        "pins": pins,
    }
    output = Path(args.output) if args.output else Path(args.targets[0]) / LOCKFILE
    if output.is_dir():
        output = output / LOCKFILE
    output.write_text(json.dumps(document, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    sys.stdout.write(
        f"wrote {len(pins)} pins to {output} ({canonical_json({'attribution': ATTRIBUTION})})\n"
    )
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    report = scan_paths(args.targets, baseline=args.baseline)
    sys.stdout.write(render(args.format, report))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handlers = {
        "scan": _cmd_scan,
        "selftest": _cmd_selftest,
        "forge": _cmd_forge,
        "pin": _cmd_pin,
        "diff": _cmd_diff,
    }
    return handlers[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
