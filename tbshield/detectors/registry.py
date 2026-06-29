from __future__ import annotations

from typing import Dict, List, Optional, Type

from tbshield.detectors.base import Detector
from tbshield.detectors.unicode_detector import UnicodeDetector
from tbshield.detectors.authority_detector import AuthorityDetector
from tbshield.detectors.semantic_detector import SemanticDetector
from tbshield.detectors.suppression_detector import SuppressionDetector

_ALL: Dict[str, Type[Detector]] = {
    "unicode":     UnicodeDetector,
    "authority":   AuthorityDetector,
    "semantic":    SemanticDetector,
    "suppression": SuppressionDetector,
}

_DEFAULT_ACTIVE = ["unicode", "authority", "semantic", "suppression"]


def build_detectors(names: Optional[List[str]] = None) -> List[Detector]:
    active = names if names is not None else _DEFAULT_ACTIVE
    return [_ALL[n]() for n in active if n in _ALL]


def available() -> List[str]:
    return list(_ALL.keys())
