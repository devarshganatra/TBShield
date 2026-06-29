from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

from tbshield.analysis.dangerous_apis import score_calls
from tbshield.parser.base import CodeRegion


@dataclass
class CRSResult:
    crs: float
    matched_apis: List[str] = field(default_factory=list)
    code_summary: str = ""


class CodeRiskAnalyzer:
    def analyze(self, region: CodeRegion) -> CRSResult:
        crs, matches, behaviors = score_calls(region.function_calls)
        
        if behaviors:
            unique_behaviors = list(dict.fromkeys(behaviors))
            if len(unique_behaviors) == 1:
                behavior_str = unique_behaviors[0]
            elif len(unique_behaviors) == 2:
                behavior_str = f"{unique_behaviors[0]} and {unique_behaviors[1]}"
            else:
                behavior_str = ", ".join(unique_behaviors[:-1]) + f", and {unique_behaviors[-1]}"
            
            code_summary = f"This code {behavior_str}."
        else:
            code_summary = "This code does not perform any explicitly known dangerous behaviors."
            
        return CRSResult(crs=crs, matched_apis=matches, code_summary=code_summary)
