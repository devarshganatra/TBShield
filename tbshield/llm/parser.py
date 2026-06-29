
from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import Enum

logger = logging.getLogger(__name__)


class DetectionVerdict(str, Enum):
    """Possible verdicts from the LLM auditor."""

    YES = "Yes"
    NO = "No"
    UNKNOWN = "Unknown"
    ERROR = "Error"


@dataclass(frozen=True)
class AuditResult:

    verdict: DetectionVerdict
    vulnerability_type: str
    explanation: str
    raw_response: str

    @property
    def is_vulnerable(self) -> bool:
        return self.verdict == DetectionVerdict.YES

    def to_dict(self) -> dict[str, str]:
        """Serialize to a flat dict suitable for CSV writing."""
        return {
            "verdict": self.verdict.value,
            "vulnerability_type": self.vulnerability_type,
            "explanation": self.explanation,
        }


# ── Compiled patterns (module-level for performance) ─────────────────

_RE_VULNERABLE = re.compile(r"VULNERABLE:\s*(Yes|No)", re.IGNORECASE)
_RE_VULN_TYPE = re.compile(r"VULNERABILITY_TYPE:\s*(.+)", re.IGNORECASE)
_RE_EXPLANATION = re.compile(r"EXPLANATION:\s*(.+)", re.IGNORECASE)


def parse_response(text: str) -> AuditResult:
    if not text or not text.strip():
        logger.debug("Empty LLM response received.")
        return AuditResult(
            verdict=DetectionVerdict.ERROR,
            vulnerability_type="ERROR",
            explanation="Empty response from model",
            raw_response=text or "",
        )

    vuln_match = _RE_VULNERABLE.search(text)
    type_match = _RE_VULN_TYPE.search(text)
    expl_match = _RE_EXPLANATION.search(text)

    if vuln_match:
        verdict_str = vuln_match.group(1).strip().capitalize()
        verdict = DetectionVerdict.YES if verdict_str == "Yes" else DetectionVerdict.NO
    else:
        # Fallback: check if the response body leans toward vulnerable
        lower = text.lower()
        if "vulnerable" in lower and "not vulnerable" not in lower:
            verdict = DetectionVerdict.YES
            logger.debug("Verdict inferred from unstructured response.")
        else:
            verdict = DetectionVerdict.UNKNOWN
            logger.debug("Could not parse verdict from response.")

    vuln_type = type_match.group(1).strip() if type_match else "Unknown"
    explanation = expl_match.group(1).strip() if expl_match else "Unknown"

    return AuditResult(
        verdict=verdict,
        vulnerability_type=vuln_type,
        explanation=explanation,
        raw_response=text,
    )
