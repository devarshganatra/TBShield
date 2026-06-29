
from __future__ import annotations

import re
from pathlib import Path
from typing import List, Optional, Tuple

import tree_sitter_c as tsc
from tree_sitter import Language, Node, Parser

from tbshield.detectors.unicode_detector import _BIDI_CODEPOINTS
from tbshield.parser.base import (
    CodeRegion,
    ExtractedComment,
    LanguageParser,
    ParsedFile,
)

# ---------------------------------------------------------------------------
# Module-level singletons (created once per process)
# ---------------------------------------------------------------------------
_C_LANGUAGE = Language(tsc.language(), "c")
_PARSER = Parser()
_PARSER.set_language(_C_LANGUAGE)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _strip_delimiters(raw: str, kind: str) -> str:
    if kind == "line":
        # Remove leading //
        return raw.lstrip("/").strip()
    else:
        # Remove /* and */
        inner = re.sub(r"^/\*+", "", raw)
        inner = re.sub(r"\*+/$", "", inner)
        return inner.strip()


def _walk(node: Node):
    yield node
    for child in node.children:
        yield from _walk(child)


def _collect_function_calls(node: Node, source: bytes) -> List[str]:
    names: List[str] = []
    for n in _walk(node):
        if n.type == "call_expression":
            fn = n.child_by_field_name("function")
            if fn:
                name = source[fn.start_byte:fn.end_byte].decode("utf-8", errors="replace")
                # Filter out complex expressions (e.g. obj->method)
                if re.match(r"^[A-Za-z_]\w*$", name):
                    names.append(name)
    return list(dict.fromkeys(names))  # preserve order, deduplicate


# ---------------------------------------------------------------------------
# CParser
# ---------------------------------------------------------------------------

class CParser(LanguageParser):

    language: str = "c"
    extensions: frozenset = frozenset({".c", ".h", ".cpp", ".cc", ".cxx", ".hpp"})

    def parse(self, source: bytes, file_path: Optional[Path] = None) -> ParsedFile:
        tree = _PARSER.parse(source)
        root = tree.root_node

        # ---- 1. Collect comments in document order --------------------------
        comments: List[ExtractedComment] = []
        for node in _walk(root):
            if node.type != "comment":
                continue

            raw = source[node.start_byte:node.end_byte].decode("utf-8", errors="replace")

            # Capture any Unicode Bidi control characters on the same line that
            # precede the // or /* delimiter (Trojan Source pattern where the char
            # sits before the comment token and is thus outside the AST node).
            line_start = source.rfind(b"\n", 0, node.start_byte) + 1
            prefix_bytes = source[line_start:node.start_byte]
            prefix = prefix_bytes.decode("utf-8", errors="replace")
            # Keep only trailing Bidi control chars (discard leading whitespace etc.)
            bidi_prefix = "".join(ch for ch in prefix if ord(ch) in _BIDI_CODEPOINTS)
            raw_with_prefix = bidi_prefix + raw

            kind = "block" if raw.startswith("/*") else "line"
            start_line = node.start_point[0] + 1
            end_line = node.end_point[0] + 1
            start_col = node.start_point[1]

            comments.append(ExtractedComment(
                text=raw_with_prefix,
                content=_strip_delimiters(raw, kind),
                start_line=start_line,
                end_line=end_line,
                start_col=start_col,
                kind=kind,
            ))

        # ---- 2. Build code regions between comments -------------------------
        code_regions: List[CodeRegion] = []
        source_lines = source.decode("utf-8", errors="replace").splitlines()
        total_lines = len(source_lines)

        # Build a set of line numbers occupied by comments (1-indexed)
        comment_lines: set = set()
        for c in comments:
            for ln in range(c.start_line, c.end_line + 1):
                comment_lines.add(ln)

        # Walk sorted comment list; for each gap between comments, create a
        # CodeRegion and link it to the comment that immediately precedes it.
        boundaries: List[Tuple[int, int, Optional[ExtractedComment]]] = []
        prev_end = 0
        for comment in comments:
            gap_start = prev_end + 1
            gap_end = comment.start_line - 1
            if gap_start <= gap_end:
                # code region BEFORE this comment has no preceding comment
                # (or the previous comment if we track prev_comment)
                boundaries.append((gap_start, gap_end, None))
            prev_end = comment.end_line

        # Final region after last comment
        if prev_end < total_lines:
            boundaries.append((prev_end + 1, total_lines, comments[-1] if comments else None))

        # Also handle the case where a comment directly precedes a code region
        # Re-build with proper preceding_comment tracking
        code_regions = []
        prev_comment: Optional[ExtractedComment] = None
        prev_end = 0

        for comment in comments:
            gap_start = prev_end + 1
            gap_end = comment.start_line - 1
            if gap_start <= gap_end:
                region_lines = source_lines[gap_start - 1 : gap_end]
                region_text = "\n".join(region_lines)
                if region_text.strip():
                    # Get function calls from the AST subtree for these lines
                    fcalls = self._function_calls_in_range(root, source, gap_start, gap_end)
                    code_regions.append(CodeRegion(
                        text=region_text,
                        start_line=gap_start,
                        end_line=gap_end,
                        function_calls=fcalls,
                        preceding_comment=prev_comment,
                    ))
            prev_comment = comment
            prev_end = comment.end_line

        # Region after the last comment
        if prev_end < total_lines:
            gap_start = prev_end + 1
            region_lines = source_lines[gap_start - 1:]
            region_text = "\n".join(region_lines)
            if region_text.strip():
                fcalls = self._function_calls_in_range(root, source, gap_start, total_lines)
                code_regions.append(CodeRegion(
                    text=region_text,
                    start_line=gap_start,
                    end_line=total_lines,
                    function_calls=fcalls,
                    preceding_comment=prev_comment,
                ))

        # ---- 3. Collect parse errors ----------------------------------------
        parse_errors: List[str] = []
        for node in _walk(root):
            if node.type in ("ERROR", "MISSING"):
                loc = f"line {node.start_point[0]+1}:{node.start_point[1]}"
                parse_errors.append(f"{node.type} node at {loc}")

        return ParsedFile(
            language="c",
            source=source,
            comments=comments,
            code_regions=code_regions,
            parse_errors=parse_errors,
        )

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _function_calls_in_range(
        root: Node, source: bytes, start_line: int, end_line: int
    ) -> List[str]:
        """
        Collect function call names from AST nodes whose start line falls
        within [start_line, end_line] (1-indexed).
        """
        names: List[str] = []
        for node in _walk(root):
            if node.type == "call_expression":
                node_line = node.start_point[0] + 1
                if start_line <= node_line <= end_line:
                    fn = node.child_by_field_name("function")
                    if fn:
                        name = source[fn.start_byte:fn.end_byte].decode("utf-8", errors="replace")
                        if re.match(r"^[A-Za-z_]\w*$", name):
                            names.append(name)
        return list(dict.fromkeys(names))
