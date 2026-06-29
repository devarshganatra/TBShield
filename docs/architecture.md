# TBShield Architecture

## System Overview

TBShield is a pre-audit defense layer that sits between raw source code and the LLM security auditor. It detects and neutralizes deceptive comments that could manipulate the auditor's judgment.

```
                    ┌───────────────────────────────────────────────┐
                    │              TBShield Pipeline                │
                    │                                               │
  Raw Code ───────▶│  ┌──────────────┐   ┌────────────────────┐   │───────▶ LLM Auditor
  (+ deceptive     │  │   Scanner    │──▶│    Sanitizer       │   │         (clean input)
   comments)       │  │              │   │                    │   │
                    │  │ • Comment    │   │ • Strip suspicious │   │
                    │  │   Extractor  │   │ • Neutralize       │   │
                    │  │ • Unicode    │   │   unicode          │   │
                    │  │   Detector   │   │ • Redact claims    │   │
                    │  │ • Intent     │   │                    │   │
                    │  │   Classifier │   │  Report ───────────│───│──▶ Sanitization
                    │  └──────────────┘   └────────────────────┘   │       Report
                    └───────────────────────────────────────────────┘
```

## Component Details

### Scanner Layer (`tbshield/scanner/`)

The scanner layer is responsible for **detection** — finding suspicious content without modifying the source.

#### Comment Extractor (`comment_extractor.py`)
- Extracts all C-style comments (`//` and `/* */`) using multi-pass regex
- Handles edge cases: comments inside string literals are correctly skipped
- Tracks exact positions (offset, line number) for surgical removal
- Returns structured `Comment` objects with metadata

#### Unicode Detector (`unicode_detector.py`)
- Scans for invisible Unicode control characters used in "Trojan Source" attacks
- Covers: zero-width spaces (U+200B–U+200F), bidirectional overrides (U+202A–U+202E), directional isolates (U+2066–U+2069), and mid-text BOMs (U+FEFF)
- Returns a `UnicodeReport` with all anomalies and their categories

#### Intent Classifier (`intent_classifier.py`)
- Two-tier classification: fast heuristic + optional LLM-based
- Heuristic tier uses weighted keyword matching with configurable keyword lists
- Classifies comments into: FUNCTIONAL, AUTHORITY, DISTRACTION, BENIGN
- Returns confidence scores for threshold-based filtering

### Sanitizer Layer (`tbshield/sanitizer/`)

The sanitizer layer **neutralizes** detected threats using pluggable strategies.

#### Strategies (`strategies.py`)

| Strategy | Description | Use Case |
|----------|-------------|----------|
| `StripSuspiciousComments` | Removes authority/distraction comments | **Primary defense** |
| `NeutralizeUnicode` | Strips hidden Unicode control characters | Unicode attack defense |
| `StripAllComments` | Removes ALL comments | Ablation baseline |
| `RedactAuthorityClaims` | Replaces suspicious comments with redaction notices | Preserves structure |

#### Pipeline (`pipeline.py`)
- Orchestrates multiple strategies in sequence
- Each strategy receives the output of the previous one
- Produces a comprehensive `SanitizationReport` documenting every action
- Configurable via `TBShieldConfig`

### LLM Integration Layer (`tbshield/llm/`)

#### Client (`client.py`)
- Unified interface supporting Ollama (local) and OpenAI-compatible APIs
- Exponential backoff retry logic with configurable max retries
- Structured logging for all LLM interactions

#### Parser (`parser.py`)
- Parses structured `VULNERABLE/VULNERABILITY_TYPE/EXPLANATION` responses
- Graceful fallback for malformed outputs (infers from unstructured text)
- Returns typed `AuditResult` dataclass with `DetectionVerdict` enum

#### Prompts (`prompts.py`)
- Standard audit prompt (baseline evaluation)
- Hardened audit prompt (instructs LLM to ignore comments — defense variant)
- Comment classification prompt (for LLM-based intent classification)

### Configuration (`config.py`)
- Pydantic-based with typed sub-configs: `LLMConfig`, `ScannerConfig`, `SanitizerConfig`, `ExperimentConfig`
- Supports YAML file override with defaults fallback
- Singleton pattern for global config access

## Data Flow

```mermaid
graph TD
    A[Source Code] --> B[Comment Extractor]
    A --> C[Unicode Detector]
    B --> D[Intent Classifier]
    C --> E{Anomalies Found?}
    D --> F{Suspicious?}
    E -->|Yes| G[NeutralizeUnicode Strategy]
    E -->|No| H[Pass Through]
    F -->|Yes| I[StripSuspiciousComments Strategy]
    F -->|No| H
    G --> J[Sanitized Source]
    I --> J
    H --> J
    J --> K[SanitizationReport]
    J --> L[LLM Auditor]
```
