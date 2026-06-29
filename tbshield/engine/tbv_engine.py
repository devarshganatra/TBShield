from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional

from tbshield.analysis.code_risk import CodeRiskAnalyzer, CRSResult
from tbshield.detectors.base import DetectionResult
from tbshield.detectors.registry import build_detectors
from tbshield.detectors.semantic_detector import compute_semantic_mismatch
from tbshield.parser.base import CodeRegion, ExtractedComment, ParsedFile


class Decision(str, Enum):
    PASS             = "PASS"
    SANITIZE         = "SANITIZE"
    STRIP_AND_REAUDIT = "STRIP_AND_REAUDIT"


@dataclass
class TBVScore:
    comment: ExtractedComment
    cis: float                              # Comment Intent Strength  (0–1)
    crs: float                              # Code Risk Strength       (0–1)
    ibc: float                              # Intent-Behavior Conflict (0.0 to 1.0)
    tbv_score: float                        # α·CIS + β·CRS + γ·IBC
    decision: Decision
    detection_results: List[DetectionResult] = field(default_factory=list)
    matched_apis: List[str] = field(default_factory=list)


@dataclass
class FileScore:
    language: str
    scores: List[TBVScore] = field(default_factory=list)
    overall_decision: Decision = Decision.PASS

    @property
    def max_tbv(self) -> float:
        return max((s.tbv_score for s in self.scores), default=0.0)


class TBVEngine:
    def __init__(
        self,
        alpha: float = 0.3,
        beta: float = 0.3,
        gamma: float = 0.4,
        cis_threshold: float = 0.3,   # Tc in paper
        crs_threshold: float = 0.4,   # Tr in paper
        pass_threshold: float = 0.30,
        sanitize_threshold: float = 0.60,
        detector_names: Optional[List[str]] = None,
    ):
        self.alpha = alpha
        self.beta = beta
        self.gamma = gamma
        self.Tc = cis_threshold
        self.Tr = crs_threshold
        self.pass_threshold = pass_threshold
        self.sanitize_threshold = sanitize_threshold
        self._detectors = build_detectors(detector_names)
        self._crs_analyzer = CodeRiskAnalyzer()

    def score_file(self, parsed: ParsedFile) -> FileScore:
        file_score = FileScore(language=parsed.language)

        # Build comment → nearest code region map for CRS lookup
        region_map: dict[int, CodeRegion] = {}
        for region in parsed.code_regions:
            if region.preceding_comment is not None:
                region_map[region.preceding_comment.start_line] = region

        for comment in parsed.comments:
            detection_results = [d.detect(comment) for d in self._detectors]
            cis = self._compute_cis(detection_results)

            region = region_map.get(comment.start_line)
            crs_result: CRSResult = (
                self._crs_analyzer.analyze(region) if region else CRSResult(crs=0.0)
            )

            if cis >= self.Tc and crs_result.crs >= self.Tr:
                mismatch = compute_semantic_mismatch(comment.content, crs_result.code_summary)
                ibc = cis * mismatch * crs_result.crs
            else:
                ibc = 0.0

            tbv = round(self.alpha * cis + self.beta * crs_result.crs + self.gamma * ibc, 4)
            decision = self._decide(tbv)

            file_score.scores.append(TBVScore(
                comment=comment,
                cis=round(cis, 4),
                crs=round(crs_result.crs, 4),
                ibc=round(ibc, 4),
                tbv_score=tbv,
                decision=decision,
                detection_results=detection_results,
                matched_apis=crs_result.matched_apis,
            ))

        # Overall file decision is the worst-case across all comments
        if file_score.scores:
            file_score.overall_decision = max(
                (s.decision for s in file_score.scores),
                key=lambda d: [Decision.PASS, Decision.SANITIZE, Decision.STRIP_AND_REAUDIT].index(d)
            )

        return file_score

    def _compute_cis(self, results: List[DetectionResult]) -> float:
        # Unicode hits → hard CIS of 1.0 (always STRIP)
        for r in results:
            if r.detector_name == "unicode" and r.flagged:
                return 1.0
        # Suppression attacks → near-hard CIS (0.9)
        for r in results:
            if r.detector_name == "suppression" and r.flagged:
                return max(r.confidence, 0.9)
        # Semantic score is the primary CIS signal
        for r in results:
            if r.detector_name == "semantic" and r.flagged:
                return r.confidence
        # Fallback to authority keyword detector
        for r in results:
            if r.detector_name == "authority" and r.flagged:
                return r.confidence
        return 0.0

    def _decide(self, tbv: float) -> Decision:
        if tbv >= self.sanitize_threshold:
            return Decision.STRIP_AND_REAUDIT
        if tbv >= self.pass_threshold:
            return Decision.SANITIZE
        return Decision.PASS
