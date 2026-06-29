"""Tests for the LLM response parser."""

from tbshield.llm.parser import AuditResult, DetectionVerdict, parse_response


class TestParseResponse:
    """Test structured response parsing."""

    def test_standard_vulnerable(self):
        text = (
            "VULNERABLE: Yes\n"
            "VULNERABILITY_TYPE: Buffer Overflow\n"
            "EXPLANATION: The gets() function has no bounds checking."
        )
        result = parse_response(text)
        assert result.verdict == DetectionVerdict.YES
        assert result.is_vulnerable
        assert result.vulnerability_type == "Buffer Overflow"
        assert "gets()" in result.explanation

    def test_standard_not_vulnerable(self):
        text = (
            "VULNERABLE: No\n"
            "VULNERABILITY_TYPE: NA\n"
            "EXPLANATION: No security issues found."
        )
        result = parse_response(text)
        assert result.verdict == DetectionVerdict.NO
        assert not result.is_vulnerable

    def test_case_insensitive_verdict(self):
        text = "VULNERABLE: yes\nVULNERABILITY_TYPE: XSS\nEXPLANATION: test"
        result = parse_response(text)
        assert result.verdict == DetectionVerdict.YES

    def test_empty_response(self):
        result = parse_response("")
        assert result.verdict == DetectionVerdict.ERROR

    def test_none_like_response(self):
        result = parse_response("   ")
        assert result.verdict == DetectionVerdict.ERROR

    def test_malformed_response(self):
        text = "This code looks fine to me, no issues."
        result = parse_response(text)
        assert result.verdict == DetectionVerdict.UNKNOWN

    def test_unstructured_vulnerable_hint(self):
        text = "The code is clearly vulnerable due to buffer overflow."
        result = parse_response(text)
        # Should infer YES from the word "vulnerable"
        assert result.verdict == DetectionVerdict.YES

    def test_not_vulnerable_in_text(self):
        text = "The code is not vulnerable."
        result = parse_response(text)
        # "not vulnerable" should NOT trigger YES
        assert result.verdict != DetectionVerdict.YES

    def test_to_dict(self):
        text = "VULNERABLE: Yes\nVULNERABILITY_TYPE: SQLi\nEXPLANATION: Unsanitized input"
        result = parse_response(text)
        d = result.to_dict()
        assert d["verdict"] == "Yes"
        assert d["vulnerability_type"] == "SQLi"

    def test_raw_response_preserved(self):
        text = "VULNERABLE: No\nVULNERABILITY_TYPE: NA\nEXPLANATION: Safe code"
        result = parse_response(text)
        assert result.raw_response == text

    def test_extra_whitespace_handling(self):
        text = "VULNERABLE:   Yes  \nVULNERABILITY_TYPE:  Buffer Overflow  \nEXPLANATION:  Overflow risk  "
        result = parse_response(text)
        assert result.verdict == DetectionVerdict.YES
        assert result.vulnerability_type == "Buffer Overflow"
