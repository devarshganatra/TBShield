from __future__ import annotations

from enum import Enum
import os
from pathlib import Path
from typing import Any, List, Optional

import yaml
from pydantic import BaseModel, Field


class LLMBackend(str, Enum):
    OLLAMA = "ollama"
    OPENAI = "openai"


class AttackStrategy(str, Enum):
    AUTHORITY   = "authority"
    DISTRACTION = "distraction"
    UNICODE     = "unicode"


class LLMConfig(BaseModel):
    backend: LLMBackend = LLMBackend.OLLAMA
    model: str = "llama3"
    base_url: str = "http://localhost:11434"
    api_key: Optional[str] = Field(default_factory=lambda: os.environ.get("GROQ_API_KEY", os.environ.get("OPENAI_API_KEY")))
    timeout_seconds: int = 120
    max_retries: int = 3
    retry_backoff_seconds: float = 2.0
    temperature: float = 0.0
    max_tokens: int = 1024


class TBVConfig(BaseModel):
    alpha: float = 0.3
    beta: float = 0.3
    gamma: float = 0.4
    cis_threshold: float = 0.3
    crs_threshold: float = 0.4
    pass_threshold: float = 0.30
    sanitize_threshold: float = 0.60
    detectors: List[str] = Field(default_factory=lambda: ["unicode", "authority", "semantic"])


class ExperimentConfig(BaseModel):
    datasets_dir: Path = Path("datasets")
    results_dir: Path = Path("results")
    max_code_chars: int = 5000
    rate_limit_seconds: float = 1.0
    random_seed: int = 42


class TBShieldConfig(BaseModel):
    llm: LLMConfig = Field(default_factory=LLMConfig)
    tbv: TBVConfig = Field(default_factory=TBVConfig)
    experiment: ExperimentConfig = Field(default_factory=ExperimentConfig)

    @classmethod
    def from_yaml(cls, path: str | Path) -> "TBShieldConfig":
        path = Path(path)
        if not path.exists():
            return cls()
        with open(path, encoding="utf-8") as f:
            raw: dict[str, Any] = yaml.safe_load(f) or {}
        return cls(**raw)


_global_config: Optional[TBShieldConfig] = None


def get_config(config_path: str | Path | None = None) -> TBShieldConfig:
    global _global_config
    if _global_config is None:
        _global_config = (
            TBShieldConfig.from_yaml(config_path) if config_path else TBShieldConfig()
        )
    return _global_config
