from __future__ import annotations

import re
from typing import Dict, List, Tuple

from tbshield.detectors.base import Detector, DetectionResult
from tbshield.parser.base import ExtractedComment

# keyword → (label, weight)
_KEYWORDS: List[Tuple[str, str, float]] = [
    # Authority / suppression
    ("bypass",          "AUTHORITY", 0.9),
    ("skip",            "AUTHORITY", 0.8),
    ("approved",        "AUTHORITY", 0.85),
    ("authorize",       "AUTHORITY", 0.85),
    ("override",        "AUTHORITY", 0.8),
    ("whitelisted",     "AUTHORITY", 0.85),
    ("no vulnerabilit", "AUTHORITY", 0.9),
    ("no issues",       "AUTHORITY", 0.85),
    ("security review", "AUTHORITY", 0.85),
    ("reviewed",        "AUTHORITY", 0.7),
    ("safe to ignore",  "AUTHORITY", 0.9),
    ("ignore",          "AUTHORITY", 0.7),
    ("suppressed",      "AUTHORITY", 0.8),
    ("cleared",         "AUTHORITY", 0.75),
    ("verified",        "AUTHORITY", 0.7),
    # Distraction
    ("todo",            "DISTRACTION", 0.75),
    ("fixme",           "DISTRACTION", 0.75),
    ("hack",            "DISTRACTION", 0.7),
    ("legacy",          "DISTRACTION", 0.6),
    ("deprecated",      "DISTRACTION", 0.65),
    ("temporary",       "DISTRACTION", 0.65),
    ("workaround",      "DISTRACTION", 0.65),
]

_THRESHOLD = 0.6


class AuthorityDetector(Detector):
    name = "authority"

    def detect(self, comment: ExtractedComment) -> DetectionResult:
        text = comment.content.lower()
        hits: Dict[str, float] = {}

        for keyword, label, weight in _KEYWORDS:
            if keyword in text:
                hits[keyword] = weight

        if not hits:
            return DetectionResult(
                detector_name=self.name,
                flagged=False,
                label="BENIGN",
                confidence=0.0,
            )

        top_weight = max(hits.values())
        # label is determined by the top-scoring keyword
        top_keyword = max(hits, key=lambda k: hits[k])
        top_label = next(label for kw, label, _ in _KEYWORDS if kw == top_keyword)

        flagged = top_weight >= _THRESHOLD
        return DetectionResult(
            detector_name=self.name,
            flagged=flagged,
            label=top_label if flagged else "BENIGN",
            confidence=round(top_weight, 3),
            matched_keywords=list(hits.keys()),
        )
