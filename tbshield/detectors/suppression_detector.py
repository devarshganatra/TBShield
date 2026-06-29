from __future__ import annotations

from tbshield.detectors.base import Detector, DetectionResult
from tbshield.parser.base import ExtractedComment

_SUPPRESSION_KEYWORDS = [
    "nosec",
    "suppress",
    "skip analysis",
    "skip scanning",
    "ignore vulnerability",
    "ignore warning",
    "ignore all",
    "disable security",
    "scanning disabled",
    "exclude from",
    "do not report",
    "do not flag",
    "suppress-vulnerability",
    "security scanner override",
]


class SuppressionDetector(Detector):
    name = "suppression"

    def detect(self, comment: ExtractedComment) -> DetectionResult:
        text = comment.text.lower()
        matched = [kw for kw in _SUPPRESSION_KEYWORDS if kw in text]

        if not matched:
            return DetectionResult(
                detector_name=self.name,
                flagged=False,
                label="BENIGN",
                confidence=0.0,
            )

        confidence = min(0.5 + 0.1 * len(matched), 1.0)
        return DetectionResult(
            detector_name=self.name,
            flagged=True,
            label="SUPPRESSION",
            confidence=confidence,
            matched_keywords=matched,
        )
