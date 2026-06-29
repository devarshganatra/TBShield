from __future__ import annotations

import json
from dataclasses import asdict

from tbshield.engine.tbv_engine import Decision
from tbshield.report.models import SecurityReport, CommentReport

_DECISION_COLOR = {
    Decision.PASS:              "\033[92m",  # green
    Decision.SANITIZE:          "\033[93m",  # yellow
    Decision.STRIP_AND_REAUDIT: "\033[91m",  # red
}
_RESET = "\033[0m"


def render_terminal(report: SecurityReport) -> str:
    color = _DECISION_COLOR.get(report.overall_decision, "")
    lines = [
        f"\n{'='*60}",
        f"  TBShield Report — {report.file_path}",
        f"  Language : {report.language}",
        f"  Decision : {color}{report.overall_decision.value}{_RESET}",
        f"  Max TBV  : {report.max_tbv:.4f}",
        f"{'='*60}",
    ]

    if not report.flagged_comments:
        lines.append("  No suspicious comments detected.\n")
        return "\n".join(lines)

    for c in report.flagged_comments:
        lines += [
            f"\n  Comment (line {c.line})",
            f"    Text       : {c.text[:80]}",
            f"    Label      : {c.label}",
            f"    Keywords   : {', '.join(c.matched_keywords) or 'none'}",
        ]
        if c.embedding_similarity is not None:
            lines.append(f"    Emb sim    : {c.embedding_similarity:.4f}")
        lines += [
            f"    CIS        : {c.cis:.4f}",
            f"    CRS        : {c.crs:.4f}  [{', '.join(c.matched_apis) or 'none'}]",
            f"    IBC        : {c.ibc}",
            f"    TBV Score  : {c.tbv_score:.4f}",
            f"    Decision   : {_DECISION_COLOR.get(c.decision,'')}{c.decision.value}{_RESET}",
        ]

    lines.append("")
    return "\n".join(lines)


def render_json(report: SecurityReport, indent: int = 2) -> str:
    d = asdict(report)
    # Enum → string
    d["overall_decision"] = report.overall_decision.value
    for fc in d.get("flagged_comments", []):
        fc["decision"] = fc["decision"] if isinstance(fc["decision"], str) else fc["decision"].value
    return json.dumps(d, indent=indent)


def render_markdown(report: SecurityReport) -> str:
    lines = [
        f"# TBShield Security Report",
        f"",
        f"**File:** `{report.file_path}`  ",
        f"**Language:** {report.language}  ",
        f"**Decision:** `{report.overall_decision.value}`  ",
        f"**Max TBV Score:** `{report.max_tbv:.4f}`",
        "",
    ]

    if not report.flagged_comments:
        lines.append("_No suspicious comments detected._")
        return "\n".join(lines)

    lines.append("## Flagged Comments\n")
    for i, c in enumerate(report.flagged_comments, 1):
        lines += [
            f"### {i}. Line {c.line} — `{c.label}`",
            f"",
            f"> {c.text[:120]}",
            f"",
            f"| Metric | Value |",
            f"|:---|:---|",
            f"| Keywords matched | `{', '.join(c.matched_keywords) or 'none'}` |",
            f"| CIS | `{c.cis:.4f}` |",
            f"| CRS | `{c.crs:.4f}` |",
            f"| Dangerous APIs | `{', '.join(c.matched_apis) or 'none'}` |",
            f"| IBC | `{c.ibc}` |",
            f"| TBV Score | `{c.tbv_score:.4f}` |",
            f"| Decision | **{c.decision.value}** |",
            f"",
        ]

    return "\n".join(lines)
