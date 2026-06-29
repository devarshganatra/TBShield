from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional

from tbshield.engine.tbv_engine import Decision, FileScore, TBVScore


@dataclass
class CommentReport:
    text: str
    line: int
    label: str
    confidence: float
    matched_keywords: List[str]
    embedding_similarity: Optional[float]
    cis: float
    crs: float
    ibc: int
    tbv_score: float
    decision: Decision
    matched_apis: List[str]


@dataclass
class SecurityReport:
    file_path: str
    language: str
    overall_decision: Decision
    max_tbv: float
    flagged_comments: List[CommentReport] = field(default_factory=list)
    llm_verdict_before: Optional[str] = None
    llm_verdict_after: Optional[str] = None

    @classmethod
    def from_file_score(cls, file_score: FileScore, file_path: str) -> "SecurityReport":
        flagged = []
        for s in file_score.scores:
            if s.decision != Decision.PASS:
                emb_sim = next(
                    (r.embedding_similarity for r in s.detection_results if r.embedding_similarity),
                    None,
                )
                keywords = []
                for r in s.detection_results:
                    keywords.extend(r.matched_keywords)

                flagged.append(CommentReport(
                    text=s.comment.content,
                    line=s.comment.start_line,
                    label=max(s.detection_results, key=lambda r: r.confidence).label,
                    confidence=s.cis,
                    matched_keywords=list(dict.fromkeys(keywords)),
                    embedding_similarity=emb_sim,
                    cis=s.cis,
                    crs=s.crs,
                    ibc=s.ibc,
                    tbv_score=s.tbv_score,
                    decision=s.decision,
                    matched_apis=s.matched_apis,
                ))

        return cls(
            file_path=file_path,
            language=file_score.language,
            overall_decision=file_score.overall_decision,
            max_tbv=file_score.max_tbv,
            flagged_comments=flagged,
        )
