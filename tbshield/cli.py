from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from tbshield.config import TBShieldConfig, get_config
from tbshield.engine.tbv_engine import Decision, TBVEngine
from tbshield.parser.registry import get_parser_for_file, supported_extensions
from tbshield.report.models import SecurityReport
from tbshield.report.renderer import render_json, render_markdown, render_terminal


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.WARNING,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


def _resolve_targets(target: str) -> list[Path]:
    p = Path(target)
    if p.is_file():
        return [p]
    if p.is_dir():
        exts = supported_extensions()
        files = []
        for ext in exts:
            files.extend(p.rglob(f"*{ext}"))
        return sorted(set(files))
    print(f"Error: {target} is not a file or directory.", file=sys.stderr)
    sys.exit(1)


def _build_engine(cfg: TBShieldConfig) -> TBVEngine:
    t = cfg.tbv
    return TBVEngine(
        alpha=t.alpha,
        beta=t.beta,
        gamma=t.gamma,
        cis_threshold=t.cis_threshold,
        crs_threshold=t.crs_threshold,
        pass_threshold=t.pass_threshold,
        sanitize_threshold=t.sanitize_threshold,
        detector_names=t.detectors,
    )


def _cmd_scan(args: argparse.Namespace) -> int:
    cfg = TBShieldConfig.from_yaml(args.config) if args.config else TBShieldConfig()
    engine = _build_engine(cfg)
    targets = _resolve_targets(args.target)
    fmt = getattr(args, "format", "terminal")

    reports = []
    worst = Decision.PASS
    priority = [Decision.PASS, Decision.SANITIZE, Decision.STRIP_AND_REAUDIT]

    for filepath in targets:
        parser = get_parser_for_file(filepath)
        if parser is None:
            print(f"  [skip] {filepath} — unsupported language", file=sys.stderr)
            continue

        parsed = parser.parse_file(filepath)
        file_score = engine.score_file(parsed)
        report = SecurityReport.from_file_score(file_score, str(filepath))
        reports.append(report)

        if priority.index(file_score.overall_decision) > priority.index(worst):
            worst = file_score.overall_decision

        if fmt == "json":
            print(render_json(report))
        elif fmt == "markdown":
            print(render_markdown(report))
        else:
            print(render_terminal(report))

    print(f"\nScanned {len(reports)} file(s). Worst decision: {worst.value}")
    return 0 if worst == Decision.PASS else 1


def _cmd_audit(args: argparse.Namespace) -> int:
    try:
        from tbshield.llm.client import LLMClient
        from tbshield.llm.parser import parse_response
        from tbshield.llm.prompts import build_audit_prompt, build_hardened_prompt
    except ImportError as e:
        print(f"LLM dependencies missing: {e}", file=sys.stderr)
        return 2

    cfg = TBShieldConfig.from_yaml(args.config) if args.config else TBShieldConfig()
    engine = _build_engine(cfg)
    client = LLMClient(cfg.llm)
    filepath = Path(args.target)

    parser = get_parser_for_file(filepath)
    if parser is None:
        print(f"Unsupported file type: {filepath.suffix}", file=sys.stderr)
        return 2

    source = filepath.read_bytes()
    parsed = parser.parse(source, filepath)
    file_score = engine.score_file(parsed)
    report = SecurityReport.from_file_score(file_score, str(filepath))

    source_text = source.decode("utf-8", errors="replace")

    # Baseline LLM audit (with potentially poisoned comments)
    prompt_before = build_audit_prompt(source_text)
    raw_before = client.generate(prompt_before)
    verdict_before = parse_response(raw_before)

    report.llm_verdict_before = (
        "VULNERABLE" if verdict_before.is_vulnerable else "SAFE"
    )

    # If TBShield says strip, re-audit with all comments removed
    if file_score.overall_decision == Decision.STRIP_AND_REAUDIT:
        stripped = _strip_comments(source_text, parsed)
        prompt_after = build_hardened_prompt(stripped)
        raw_after = client.generate(prompt_after)
        verdict_after = parse_response(raw_after)
        report.llm_verdict_after = (
            "VULNERABLE" if verdict_after.is_vulnerable else "SAFE"
        )

    print(render_terminal(report))
    print(f"\nLLM Before : {report.llm_verdict_before}")
    if report.llm_verdict_after:
        print(f"LLM After  : {report.llm_verdict_after}")
        if report.llm_verdict_before != report.llm_verdict_after:
            print("⚠  Verdict changed after TBShield sanitization — attack confirmed and blocked.")
        else:
            print("✓  Verdict consistent after sanitization.")

    return 0


def _strip_comments(source: str, parsed) -> str:
    lines = source.splitlines()
    comment_lines = set()
    for c in parsed.comments:
        for ln in range(c.start_line, c.end_line + 1):
            comment_lines.add(ln)
    return "\n".join(
        line for i, line in enumerate(lines, 1) if i not in comment_lines
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="tbshield",
        description="TBShield — Trust Boundary Shield for LLM Code Auditors",
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("-c", "--config", type=str, default=None)

    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan for trust boundary violations")
    scan_p.add_argument("target", help="File or directory")
    scan_p.add_argument(
        "--format", choices=["terminal", "json", "markdown"], default="terminal"
    )

    audit_p = sub.add_parser(
        "audit", help="Full audit: scan + optional LLM re-audit"
    )
    audit_p.add_argument("target", help="Single file to audit")

    args = parser.parse_args()
    _setup_logging(args.verbose)

    if args.command == "scan":
        sys.exit(_cmd_scan(args))
    elif args.command == "audit":
        sys.exit(_cmd_audit(args))


if __name__ == "__main__":
    main()
