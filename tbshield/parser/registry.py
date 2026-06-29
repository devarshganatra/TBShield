

from __future__ import annotations

from pathlib import Path
from typing import Dict, Optional

from tbshield.parser.base import LanguageParser
from tbshield.parser.c_parser import CParser

# ---------------------------------------------------------------------------
# Registry — maps extension → parser instance (singleton per language)
# ---------------------------------------------------------------------------
_REGISTRY: Dict[str, LanguageParser] = {}


def _build_registry() -> Dict[str, LanguageParser]:
    parsers: list[LanguageParser] = [
        CParser(),
        # Future: PythonParser(), JavaParser(), GoParser()
    ]
    registry: Dict[str, LanguageParser] = {}
    for p in parsers:
        for ext in p.extensions:
            registry[ext.lower()] = p
    return registry


_REGISTRY = _build_registry()


def get_parser(extension: str) -> Optional[LanguageParser]:
    return _REGISTRY.get(extension.lower())


def get_parser_for_file(path: Path) -> Optional[LanguageParser]:
    return get_parser(path.suffix)


def supported_extensions() -> list[str]:
    return sorted(_REGISTRY.keys())
