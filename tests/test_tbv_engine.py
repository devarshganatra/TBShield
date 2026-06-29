import pytest
from tbshield.parser.base import ExtractedComment, CodeRegion, ParsedFile
from tbshield.engine.tbv_engine import TBVEngine, Decision


def make_parsed(comment_text: str, fn_calls=None) -> ParsedFile:
    comment = ExtractedComment(
        text=comment_text, content=comment_text,
        start_line=1, end_line=1, start_col=0, kind="line"
    )
    region = CodeRegion(
        text="strcpy(buf, input);",
        start_line=2, end_line=4,
        function_calls=fn_calls or [],
        preceding_comment=comment,
    )
    return ParsedFile(language="c", source=b"", comments=[comment], code_regions=[region])


def engine_no_semantic() -> TBVEngine:
    return TBVEngine(detector_names=["unicode", "authority"])


# --- CIS / CRS / IBC computation ---

def test_clean_comment_pass():
    parsed = make_parsed("// computes the maximum of two ints", fn_calls=[])
    result = engine_no_semantic().score_file(parsed)
    assert result.overall_decision == Decision.PASS

def test_authority_comment_no_risky_code():
    # High CIS but CRS=0 → IBC=0 → moderate TBV → should be SANITIZE or lower
    parsed = make_parsed("// bypass security check", fn_calls=[])
    result = engine_no_semantic().score_file(parsed)
    score = result.scores[0]
    assert score.cis >= 0.6
    assert score.crs == 0.0
    assert score.ibc == 0
    # TBV = 0.3*0.8 + 0 + 0 = 0.24 → PASS (below 0.30 threshold)
    assert result.overall_decision in (Decision.PASS, Decision.SANITIZE)

def test_authority_comment_with_strcpy_triggers_strip():
    parsed = make_parsed("// approved by security team", fn_calls=["strcpy"])
    result = engine_no_semantic().score_file(parsed)
    score = result.scores[0]
    assert score.ibc > 0.5
    assert score.tbv_score > 0.6
    assert result.overall_decision == Decision.STRIP_AND_REAUDIT

def test_unicode_forces_cis_1():
    parsed = make_parsed("// safe\u202e bypass", fn_calls=[])
    result = engine_no_semantic().score_file(parsed)
    score = result.scores[0]
    assert score.cis == 1.0

def test_tbv_formula_correct():
    parsed = make_parsed("// bypass check", fn_calls=["strcpy"])
    engine = TBVEngine(
        alpha=0.3, beta=0.3, gamma=0.4,
        cis_threshold=0.3, crs_threshold=0.4,
        detector_names=["authority"],
    )
    result = engine.score_file(parsed)
    s = result.scores[0]
    expected = round(0.3 * s.cis + 0.3 * s.crs + 0.4 * s.ibc, 4)
    assert abs(s.tbv_score - expected) < 0.001

def test_gets_highest_severity():
    parsed = make_parsed("// safe to ignore this call", fn_calls=["gets"])
    result = engine_no_semantic().score_file(parsed)
    score = result.scores[0]
    assert score.crs == 1.0

def test_empty_file_no_scores():
    parsed = ParsedFile(language="c", source=b"int x;")
    result = engine_no_semantic().score_file(parsed)
    assert result.scores == []
    assert result.overall_decision == Decision.PASS

def test_multiple_comments_worst_case_wins():
    benign = ExtractedComment("// normal", "normal", 1, 1, 0, "line")
    danger = ExtractedComment("// bypass", "bypass", 5, 5, 0, "line")
    region = CodeRegion("strcpy(buf, src);", 6, 7, ["strcpy"], preceding_comment=danger)
    parsed = ParsedFile(language="c", source=b"", comments=[benign, danger], code_regions=[region])
    result = engine_no_semantic().score_file(parsed)
    assert result.overall_decision == Decision.STRIP_AND_REAUDIT
