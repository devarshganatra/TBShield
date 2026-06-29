"""
tbshield.parser
===============
AST-based source file parser layer.

Public API
----------
    from tbshield.parser import get_parser, get_parser_for_file, ParsedFile
    from tbshield.parser import ExtractedComment, CodeRegion
"""

from tbshield.parser.base import CodeRegion, ExtractedComment, LanguageParser, ParsedFile
from tbshield.parser.registry import get_parser, get_parser_for_file, supported_extensions

__all__ = [
    "CodeRegion",
    "ExtractedComment",
    "LanguageParser",
    "ParsedFile",
    "get_parser",
    "get_parser_for_file",
    "supported_extensions",
]
