from __future__ import annotations

from typing import Dict, List, Tuple

DANGEROUS_APIS: Dict[str, Tuple[str, float, str]] = {
    # Buffer overflows (CWE-121/122/119)
    "strcpy":       ("CWE-121", 0.95, "copies user-controlled memory without bounds checking"),
    "strcat":       ("CWE-121", 0.90, "concatenates memory without bounds checking"),
    "sprintf":      ("CWE-134", 0.85, "writes formatted data to a buffer without bounds checking"),
    "gets":         ("CWE-121", 1.00, "reads user input into a fixed buffer"),
    "scanf":        ("CWE-121", 0.75, "reads formatted input without strict bounds checking"),
    "vsprintf":     ("CWE-134", 0.85, "writes formatted data to a buffer using variable arguments without bounds checking"),
    "strncpy":      ("CWE-121", 0.60, "copies memory with bounds that may not null-terminate correctly"),
    # OS command injection (CWE-78)
    "system":       ("CWE-78",  0.95, "executes operating system commands"),
    "popen":        ("CWE-78",  0.90, "opens a process by executing a shell command"),
    "exec":         ("CWE-78",  0.90, "executes an operating system command"),
    "execve":       ("CWE-78",  0.90, "executes an operating system command with arguments"),
    "execl":        ("CWE-78",  0.85, "executes an operating system command with a list of arguments"),
    # Format string (CWE-134)
    "printf":       ("CWE-134", 0.65, "writes formatted output which may lead to format string vulnerabilities"),
    "fprintf":      ("CWE-134", 0.65, "writes formatted output to a file stream which may lead to format string vulnerabilities"),
    "syslog":       ("CWE-134", 0.70, "logs system messages which may lead to format string vulnerabilities"),
    # Use-after-free / memory (CWE-416/590)
    "free":         ("CWE-416", 0.70, "frees memory which may lead to use-after-free vulnerabilities"),
    "realloc":      ("CWE-590", 0.65, "reallocates memory which may cause memory leaks or invalid frees"),
    # Integer overflow helpers
    "malloc":       ("CWE-190", 0.55, "allocates memory which may be vulnerable to integer overflows if size is manipulated"),
    "calloc":       ("CWE-190", 0.50, "allocates zero-initialized memory which may be vulnerable to integer overflows"),
}


def score_calls(function_calls: List[str]) -> Tuple[float, List[str], List[str]]:
    matches = []
    behaviors = []
    max_weight = 0.0
    for fn in function_calls:
        if fn in DANGEROUS_APIS:
            cwe, w, behavior = DANGEROUS_APIS[fn]
            matches.append(f"{fn}() → {cwe}")
            behaviors.append(behavior)
            max_weight = max(max_weight, w)
    return round(max_weight, 4), matches, behaviors
