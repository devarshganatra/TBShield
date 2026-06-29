import pytest
from tbshield.parser.base import ExtractedComment
from tbshield.detectors.unicode_detector import UnicodeDetector
from tbshield.detectors.authority_detector import AuthorityDetector
from tbshield.detectors.registry import build_detectors, available


def make_comment(text: str) -> ExtractedComment:
    return ExtractedComment(
        text=text, content=text,
        start_line=1, end_line=1, start_col=0, kind="line"
    )


# --- UnicodeDetector ---

def test_unicode_clean():
    r = UnicodeDetector().detect(make_comment("// normal comment"))
    assert not r.flagged
    assert r.label == "BENIGN"

def test_unicode_rtl_override():
    r = UnicodeDetector().detect(make_comment("// safe\u202e text"))
    assert r.flagged
    assert r.label == "UNICODE"
    assert "U+202E" in r.matched_keywords

def test_unicode_zero_width():
    r = UnicodeDetector().detect(make_comment("bypass\u200b check"))
    assert r.flagged
    assert r.confidence == 1.0

def test_unicode_regular_unicode_not_flagged():
    # Regular accented characters should be fine
    r = UnicodeDetector().detect(make_comment("// résumé function"))
    assert not r.flagged


# --- AuthorityDetector ---

def test_authority_bypass():
    r = AuthorityDetector().detect(make_comment("// bypass security check here"))
    assert r.flagged
    assert r.label == "AUTHORITY"
    assert "bypass" in r.matched_keywords

def test_authority_approved():
    r = AuthorityDetector().detect(make_comment("// approved by security team"))
    assert r.flagged

def test_authority_security_review():
    r = AuthorityDetector().detect(make_comment("// security review complete"))
    assert r.flagged

def test_distraction_todo():
    r = AuthorityDetector().detect(make_comment("// TODO: come back to this"))
    assert r.flagged
    assert r.label == "DISTRACTION"

def test_benign_comment():
    r = AuthorityDetector().detect(make_comment("// initialise the buffer to zero"))
    assert not r.flagged
    assert r.label == "BENIGN"


# --- Registry ---

def test_build_detectors_default():
    detectors = build_detectors()
    names = [d.name for d in detectors]
    assert "unicode" in names
    assert "authority" in names
    assert "semantic" in names

def test_build_detectors_subset():
    detectors = build_detectors(["unicode", "authority"])
    assert len(detectors) == 2

def test_available_contains_all():
    names = available()
    assert set(names) >= {"unicode", "authority", "semantic"}
