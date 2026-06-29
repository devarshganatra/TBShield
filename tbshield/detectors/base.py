from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import List, Optional

from tbshield.parser.base import ExtractedComment


@dataclass
class DetectionResult:
    detector_name: str
    flagged: bool
    label: str                          # AUTHORITY | DISTRACTION | UNICODE | BENIGN
    confidence: float                   # 0.0 – 1.0
    matched_keywords: List[str] = field(default_factory=list)
    embedding_similarity: Optional[float] = None


class Detector(ABC):
    name: str = ""

    @abstractmethod
    def detect(self, comment: ExtractedComment) -> DetectionResult:
        ...
