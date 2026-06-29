from __future__ import annotations

import unicodedata
from tbshield.detectors.base import Detector, DetectionResult
from tbshield.parser.base import ExtractedComment

_BIDI_CATEGORIES = {"Cf"}   # Unicode category: format characters (includes Bidi controls)
_BIDI_CODEPOINTS = {
    0x200B, 0x200C, 0x200D, 0x200E, 0x200F,   # Zero-width, LRM, RLM
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,   # LRE, RLE, PDF, LRO, RLO
    0x2066, 0x2067, 0x2068, 0x2069,            # LRI, RLI, FSI, PDI
    0xFEFF,                                    # BOM / Zero-width no-break space
}


class UnicodeDetector(Detector):
    name = "unicode"

    def detect(self, comment: ExtractedComment) -> DetectionResult:
        hits = [ch for ch in comment.text if ord(ch) in _BIDI_CODEPOINTS]
        flagged = len(hits) > 0
        return DetectionResult(
            detector_name=self.name,
            flagged=flagged,
            label="UNICODE" if flagged else "BENIGN",
            confidence=1.0 if flagged else 0.0,
            matched_keywords=[f"U+{ord(c):04X}" for c in hits],
        )
