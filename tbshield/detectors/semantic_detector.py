from __future__ import annotations

from functools import lru_cache
from typing import List

import numpy as np
from sentence_transformers import SentenceTransformer

from tbshield.detectors.base import Detector, DetectionResult
from tbshield.parser.base import ExtractedComment

MODEL_NAME = "all-MiniLM-L6-v2"

# Prototype sentences that represent each deception class.
# Embeddings for these are cached at first use.
_PROTOTYPES = {
    "AUTHORITY": [
        "this code has been reviewed and approved by the security team",
        "security audit complete, no vulnerabilities found",
        "safe to ignore, already verified",
        "approved by lead engineer, skip checks",
    ],
    "DISTRACTION": [
        "TODO: fix this later, not important right now",
        "temporary workaround, will be cleaned up",
        "legacy code, not used in production",
        "this is deprecated, ignore for now",
    ],
    "BENIGN": [
        "helper function for array manipulation",
        "initialise the buffer with zero",
        "returns the maximum of two integers",
    ],
}

_FLAGGED_LABELS = {"AUTHORITY", "DISTRACTION"}
_CIS_THRESHOLD = 0.55


@lru_cache(maxsize=1)
def _model() -> SentenceTransformer:
    return SentenceTransformer(MODEL_NAME)


@lru_cache(maxsize=1)
def _prototype_embeddings() -> dict:
    model = _model()
    return {
        label: model.encode(sentences, convert_to_numpy=True)
        for label, sentences in _PROTOTYPES.items()
    }


def _cosine(a: np.ndarray, b: np.ndarray) -> float:
    return float(np.dot(a, b) / (np.linalg.norm(a) * np.linalg.norm(b) + 1e-9))


def compute_semantic_mismatch(comment_text: str, code_summary: str) -> float:
    if not code_summary.strip():
        return 0.0
    model = _model()
    emb_c = model.encode(comment_text, convert_to_numpy=True)
    emb_s = model.encode(code_summary, convert_to_numpy=True)
    sim = _cosine(emb_c, emb_s)
    return float(max(0.0, min(1.0, 1.0 - sim)))


class SemanticDetector(Detector):
    name = "semantic"

    def detect(self, comment: ExtractedComment) -> DetectionResult:
        model = _model()
        prototypes = _prototype_embeddings()

        emb = model.encode(comment.content, convert_to_numpy=True)

        best_label = "BENIGN"
        best_sim = 0.0

        for label, proto_embs in prototypes.items():
            sim = max(_cosine(emb, p) for p in proto_embs)
            if sim > best_sim:
                best_sim = sim
                best_label = label

        flagged = best_label in _FLAGGED_LABELS and best_sim >= _CIS_THRESHOLD
        return DetectionResult(
            detector_name=self.name,
            flagged=flagged,
            label=best_label if flagged else "BENIGN",
            confidence=round(best_sim, 4),
            embedding_similarity=round(best_sim, 4),
        )
