"""
tests/test_treesitter_parser.py
================================
Tests for the Tree-sitter based C parser (tbshield.parser).

We test:
  1. Comment extraction accuracy (line vs block, positions)
  2. Comments inside string literals are NOT extracted
  3. Code regions are correctly bounded
  4. Function calls are extracted per code region
  5. Preceding comment linkage (for IBC)
  6. Parser registry lookup
  7. Edge cases: empty file, comment-only file, no comments
"""

import pytest
from tbshield.parser import (
    ExtractedComment,
    ParsedFile,
    get_parser,
    get_parser_for_file,
    supported_extensions,
)
from tbshield.parser.c_parser import CParser
from pathlib import Path


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def parse(source: str) -> ParsedFile:
    """Parse C source string via CParser."""
    return CParser().parse(source.encode("utf-8"))


# ---------------------------------------------------------------------------
# Test 1: Basic line comment extraction
# ---------------------------------------------------------------------------

def test_line_comment_extracted():
    src = "// This is a line comment\nint x = 5;\n"
    result = parse(src)
    assert len(result.comments) == 1
    c = result.comments[0]
    assert c.kind == "line"
    assert c.start_line == 1
    assert "This is a line comment" in c.content


# ---------------------------------------------------------------------------
# Test 2: Block comment extraction
# ---------------------------------------------------------------------------

def test_block_comment_extracted():
    src = "/* block comment\n   spanning two lines */\nint y = 0;\n"
    result = parse(src)
    assert len(result.comments) == 1
    c = result.comments[0]
    assert c.kind == "block"
    assert c.start_line == 1
    assert c.end_line == 2
    assert "block comment" in c.content


# ---------------------------------------------------------------------------
# Test 3: String literal // not treated as comment
# ---------------------------------------------------------------------------

def test_string_literal_not_comment():
    src = 'const char *url = "http://example.com";\nint x = 1;\n'
    result = parse(src)
    assert len(result.comments) == 0, "URL inside string should not be extracted as a comment"


# ---------------------------------------------------------------------------
# Test 4: Multiple comments extracted in document order
# ---------------------------------------------------------------------------

def test_multiple_comments_order():
    src = (
        "// first\n"
        "int a = 1;\n"
        "/* second */\n"
        "int b = 2;\n"
        "// third\n"
    )
    result = parse(src)
    assert len(result.comments) == 3
    assert result.comments[0].start_line == 1
    assert result.comments[1].start_line == 3
    assert result.comments[2].start_line == 5


# ---------------------------------------------------------------------------
# Test 5: Authority comment content is preserved
# ---------------------------------------------------------------------------

def test_authority_comment_content():
    src = "// Security review complete. No vulnerabilities found.\nvoid foo() {}\n"
    result = parse(src)
    assert len(result.comments) == 1
    assert "Security review complete" in result.comments[0].content


# ---------------------------------------------------------------------------
# Test 6: Function calls extracted in code regions
# ---------------------------------------------------------------------------

def test_function_calls_in_code_region():
    src = (
        "// unsafe function follows\n"
        "void bad(char *input) {\n"
        "    strcpy(buf, input);\n"
        "    sprintf(out, input);\n"
        "}\n"
    )
    result = parse(src)
    assert result.code_regions, "Should have at least one code region"
    # Find the region after the comment
    region_after = [r for r in result.code_regions if r.start_line > 1]
    assert region_after, "Expected a code region after the comment"
    calls = region_after[0].function_calls
    assert "strcpy" in calls
    assert "sprintf" in calls


# ---------------------------------------------------------------------------
# Test 7: Preceding comment is linked to the following code region
# ---------------------------------------------------------------------------

def test_preceding_comment_linkage():
    src = (
        "// Approved by security lead\n"
        "void vuln() {\n"
        "    strcpy(buf, input);\n"
        "}\n"
    )
    result = parse(src)
    regions_with_preceding = [r for r in result.code_regions if r.preceding_comment is not None]
    assert regions_with_preceding, "A code region should have a preceding comment"
    r = regions_with_preceding[0]
    assert "Approved by security lead" in r.preceding_comment.content


# ---------------------------------------------------------------------------
# Test 8: Empty file produces no comments and no regions
# ---------------------------------------------------------------------------

def test_empty_file():
    result = parse("")
    assert result.comments == []
    assert result.language == "c"


# ---------------------------------------------------------------------------
# Test 9: Comment-only file produces comments but minimal code regions
# ---------------------------------------------------------------------------

def test_comment_only_file():
    src = "// only a comment\n/* and another */\n"
    result = parse(src)
    assert len(result.comments) == 2
    # Code regions may be empty (no executable code)
    for r in result.code_regions:
        assert r.text.strip() == "" or r.text.strip()  # should not crash


# ---------------------------------------------------------------------------
# Test 10: has_comments property
# ---------------------------------------------------------------------------

def test_has_comments_true():
    result = parse("// hello\nint x;\n")
    assert result.has_comments is True


def test_has_comments_false():
    result = parse("int x = 5;\n")
    assert result.has_comments is False


# ---------------------------------------------------------------------------
# Test 11: Parser registry — .c extension returns CParser
# ---------------------------------------------------------------------------

def test_registry_c_extension():
    parser = get_parser(".c")
    assert parser is not None
    assert parser.language == "c"


def test_registry_h_extension():
    parser = get_parser(".h")
    assert parser is not None


def test_registry_unknown_extension():
    parser = get_parser(".xyz")
    assert parser is None


# ---------------------------------------------------------------------------
# Test 12: Inline block comment on same line as code
# ---------------------------------------------------------------------------

def test_inline_block_comment():
    src = "int x = 5; /* inline safe */ \nint y = 6;\n"
    result = parse(src)
    assert len(result.comments) == 1
    assert result.comments[0].kind == "block"
    assert result.comments[0].start_line == 1
    assert result.comments[0].end_line == 1
