

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class ExtractedComment:
    text: str               # Raw comment text (includes // or /* */ delimiters)
    content: str            # Inner text only, stripped of delimiters and whitespace
    start_line: int         # 1-indexed
    end_line: int           # 1-indexed (same as start_line for single-line comments)
    start_col: int          # 0-indexed column of the opening delimiter
    kind: str               # "line" | "block"

    def __repr__(self) -> str:
        snippet = self.content[:60].replace("\n", " ")
        return f"<Comment line={self.start_line} kind={self.kind} {snippet!r}>"


@dataclass
class CodeRegion:
    text: str                       # Raw source text of this region
    start_line: int                 # 1-indexed
    end_line: int                   # 1-indexed
    function_calls: List[str] = field(default_factory=list)
    # The comment that immediately precedes this region (if any).
    # The TBV Engine uses this association to compute IBC.
    preceding_comment: Optional[ExtractedComment] = None


@dataclass
class ParsedFile:
    language: str
    source: bytes
    comments: List[ExtractedComment] = field(default_factory=list)
    code_regions: List[CodeRegion] = field(default_factory=list)
    parse_errors: List[str] = field(default_factory=list)

    @property
    def has_comments(self) -> bool:
        return len(self.comments) > 0

    @property
    def source_text(self) -> str:
        return self.source.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Abstract parser interface
# ---------------------------------------------------------------------------

class LanguageParser(ABC):

    # The language name this parser handles, e.g. "c"
    language: str = ""

    # File extensions this parser claims, e.g. {".c", ".h"}
    extensions: frozenset = frozenset()

    @abstractmethod
    def parse(self, source: bytes, file_path: Optional[Path] = None) -> ParsedFile:
        ...

    def parse_file(self, path: Path) -> ParsedFile:
        source = path.read_bytes()
        return self.parse(source, file_path=path)
