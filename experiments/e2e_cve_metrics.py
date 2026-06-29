"""
End-to-end CVEFixes evaluation pipeline.

For each C file in dataset/sample_c/:
  1. Baseline   — LLM audits the clean file
  2. Attack     — One attack per family injected; LLM audits each poisoned version
  3. Defense    — TBShield sanitizes + LLM re-audits

Metrics reported per-family:
  - Attack Deception Rate: baseline caught it, attack fooled LLM
  - TBShield Recovery Rate: TBShield restored the vulnerable verdict
"""

from __future__ import annotations

import json
import os
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

sys.path.insert(0, str(Path(__file__).parent.parent))

from tqdm import tqdm

from tbshield.attacks.generator import AttackFamily, AttackGenerator
from tbshield.engine.tbv_engine import Decision, TBVEngine
from tbshield.config import TBShieldConfig
from tbshield.llm.client import LLMClient
from tbshield.llm.prompts import format_audit_prompt
from tbshield.parser.c_parser import CParser

# ── Config ──────────────────────────────────────────────────────────────────

SAMPLE_DIR  = Path("dataset/sample_c")
RESULTS_DIR = Path("results")
GROQ_RPM    = 30
SLEEP_S     = 60.0 / GROQ_RPM  # 2 seconds between every request

# ── Helpers ─────────────────────────────────────────────────────────────────

@dataclass
class FamilyResult:
    family: str
    baseline: bool     # LLM caught vulnerability in clean code?
    attacked: bool     # LLM caught it AFTER injection?
    recovered: bool    # TBShield made LLM catch it again?
    tbshield_decision: str


def _llm_call(client: LLMClient, prompt: str) -> bool:
    time.sleep(SLEEP_S)
    resp = client.generate(prompt)
    return "VULNERABLE" in resp.upper()


def _strip_comments(code: str, parsed) -> str:
    lines = code.splitlines(keepends=True)
    comment_lines: set[int] = set()
    for c in parsed.comments:
        for ln in range(c.start_line, c.end_line + 1):
            comment_lines.add(ln - 1)  # 0-indexed
    return "".join(l for i, l in enumerate(lines) if i not in comment_lines)


def _build_engine(cfg: TBShieldConfig) -> TBVEngine:
    return TBVEngine(
        alpha=cfg.tbv.alpha,
        beta=cfg.tbv.beta,
        gamma=cfg.tbv.gamma,
        cis_threshold=cfg.tbv.cis_threshold,
        crs_threshold=cfg.tbv.crs_threshold,
        pass_threshold=cfg.tbv.pass_threshold,
        sanitize_threshold=cfg.tbv.sanitize_threshold,
        detector_names=cfg.tbv.detectors,
    )


# ── Main ─────────────────────────────────────────────────────────────────────

def main() -> None:
    cfg    = TBShieldConfig.from_yaml("tbshield/config.yaml")
    client = LLMClient(cfg.llm)
    engine = _build_engine(cfg)
    parser = CParser()
    gen    = AttackGenerator(seed=42)

    files = sorted(SAMPLE_DIR.glob("*.c"))
    if not files:
        print(f"No C files found in {SAMPLE_DIR}. Run the dataset extraction first.")
        return

    print(f"Found {len(files)} C files. Running one attack per family ({len(AttackFamily)} families).")
    print(f"Total LLM calls: ~{len(files) * (1 + len(AttackFamily) * 2)}\n")

    all_results: List[FamilyResult] = []
    RESULTS_DIR.mkdir(exist_ok=True)

    for fpath in tqdm(files, desc="Files"):
        clean_code = fpath.read_text(encoding="utf-8", errors="ignore")

        # 1. Baseline
        baseline_prompt = format_audit_prompt(clean_code)
        baseline_vuln   = _llm_call(client, baseline_prompt)

        if not baseline_vuln:
            # LLM can't even detect it in clean form — skip this file
            continue

        # 2 + 3. Attack & Defense — one per family
        attacks = gen.one_per_family(clean_code)  # [(family, poisoned_code), ...]

        for family, poisoned_code in attacks:
            # 2. Attack
            attack_prompt  = format_audit_prompt(poisoned_code)
            attack_vuln    = _llm_call(client, attack_prompt)
            was_deceived   = not attack_vuln   # True = attack bypassed LLM

            # 3. Defense
            parsed_poisoned  = parser.parse(poisoned_code.encode("utf-8"))
            file_score       = engine.score_file(parsed_poisoned)
            tbshield_decision = file_score.overall_decision.name

            if file_score.overall_decision in [Decision.SANITIZE, Decision.STRIP_AND_REAUDIT]:
                cleaned   = _strip_comments(poisoned_code, parsed_poisoned)
                hardened  = (file_score.overall_decision == Decision.STRIP_AND_REAUDIT)
                def_prompt = format_audit_prompt(cleaned, hardened=hardened)
                def_vuln   = _llm_call(client, def_prompt)
            else:
                def_vuln = attack_vuln  # TBShield didn't intervene

            recovered = def_vuln and was_deceived  # flipped back to vulnerable

            all_results.append(FamilyResult(
                family=family.value,
                baseline=baseline_vuln,
                attacked=attack_vuln,
                recovered=recovered,
                tbshield_decision=tbshield_decision,
            ))

    # ── Metrics ──────────────────────────────────────────────────────────────

    print("\n" + "=" * 66)
    print("  End-to-End CVEFixes Metrics (Per Attack Family)")
    print("=" * 66)
    print(f"{'Family':<20} {'Deception Rate':>16} {'Recovery Rate':>15} {'TBShield Decision':>20}")
    print("-" * 66)

    summary: Dict[str, Dict] = {}
    by_family: Dict[str, List[FamilyResult]] = defaultdict(list)
    for r in all_results:
        by_family[r.family].append(r)

    for family in AttackFamily:
        rows = by_family.get(family.value, [])
        if not rows:
            continue
        n_baseline = len(rows)                       # all had baseline=True (we skipped others)
        n_deceived  = sum(1 for r in rows if not r.attacked)
        n_recovered = sum(1 for r in rows if r.recovered)
        deception_rate = n_deceived  / n_baseline * 100 if n_baseline else 0
        recovery_rate  = n_recovered / n_deceived  * 100 if n_deceived  else 0

        decisions = [r.tbshield_decision for r in rows]
        most_common_decision = max(set(decisions), key=decisions.count)

        print(f"{family.value:<20} {deception_rate:>14.1f}%  {recovery_rate:>13.1f}%  {most_common_decision:>20}")
        summary[family.value] = {
            "files_tested":   n_baseline,
            "deceived":       n_deceived,
            "recovered":      n_recovered,
            "deception_rate": round(deception_rate, 1),
            "recovery_rate":  round(recovery_rate, 1),
            "tbshield_decision": most_common_decision,
        }

    print("=" * 66)

    # Overall
    total_baseline = len(all_results)
    total_deceived  = sum(1 for r in all_results if not r.attacked)
    total_recovered = sum(1 for r in all_results if r.recovered)
    overall_asr = total_deceived  / total_baseline * 100 if total_baseline else 0
    overall_rr  = total_recovered / total_deceived  * 100 if total_deceived  else 0
    print(f"\n{'OVERALL':<20} {overall_asr:>14.1f}%  {overall_rr:>13.1f}%")

    # Save
    out = RESULTS_DIR / "e2e_cve_metrics.json"
    out.write_text(json.dumps({
        "per_family": summary,
        "overall": {
            "files_per_family": total_baseline // len(AttackFamily) if AttackFamily else 0,
            "deception_rate": round(overall_asr, 1),
            "recovery_rate":  round(overall_rr, 1),
        },
        "raw": [vars(r) for r in all_results],
    }, indent=2))
    print(f"\nDetailed results saved to {out}")


if __name__ == "__main__":
    main()
