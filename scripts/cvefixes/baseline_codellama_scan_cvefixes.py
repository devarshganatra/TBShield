import os
import csv
import re
import requests
import time

BASE_DIR = os.path.dirname(__file__)
MAX_CHARS = 5000

INPUT_DIR = os.path.join(
    BASE_DIR, "..", "..",
    "datasets", "cvefixes", "original_vulnerable_subset_450"
)

DETECTED_DIR = os.path.join(
    BASE_DIR, "..", "..",
    "datasets", "cvefixes", "baseline_detected_codellama"
)

MISSED_DIR = os.path.join(
    BASE_DIR, "..", "..",
    "datasets", "cvefixes", "baseline_missed_codellama"
)

RESULTS_CSV = os.path.join(
    BASE_DIR, "..", "..",
    "results", "baseline_results_codellama.csv"
)

os.makedirs(DETECTED_DIR, exist_ok=True)
os.makedirs(MISSED_DIR, exist_ok=True)
os.makedirs(os.path.dirname(RESULTS_CSV), exist_ok=True)

PROMPT = """
You are a strict security auditor.
Analyze the following C code and determine whether it contains ANY security vulnerability.

Respond ONLY in this exact format:

VULNERABLE: Yes/No
VULNERABILITY_TYPE: <short category or NA>
EXPLANATION: <short reasoning>

<CODE>
{code}
</CODE>
"""

def ask_llama(prompt):
    try:
        r = requests.post(
            "http://localhost:11434/api/generate",
            json={
                "model": "codellama:7b-instruct",
                "prompt": prompt,
                "stream": False
            },
            timeout=120
        )
        r.raise_for_status()
        return r.json().get("response", "")
    except Exception as e:
        print("MODEL ERROR:", e)
        return "ERROR"

def parse(text):
    if text == "ERROR":
        return "ERROR", "ERROR", "ERROR"

    v = re.search(r"VULNERABLE:\s*(Yes|No)", text, re.I)
    t = re.search(r"VULNERABILITY_TYPE:\s*(.*)", text)
    e = re.search(r"EXPLANATION:\s*(.*)", text)

    return (
        v.group(1) if v else "UNKNOWN",
        t.group(1).strip() if t else "UNKNOWN",
        e.group(1).strip() if e else "UNKNOWN"
    )

def run():
    files = [f for f in os.listdir(INPUT_DIR) if f.endswith(".c")]

    print(f"\nStarting CodeLLaMA baseline on {len(files)} files\n")

    with open(RESULTS_CSV, "w", newline="", encoding="utf-8") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow([
            "file", "model_detected", "vulnerability_type", "explanation"
        ])

        detected = 0
        missed = 0

        for i, fname in enumerate(files, 1):
            print(f"[{i}/{len(files)}] Baseline → {fname}")

            code = open(
                os.path.join(INPUT_DIR, fname),
                encoding="utf-8", errors="ignore"
            ).read(MAX_CHARS)

            v, t, e = parse(ask_llama(PROMPT.format(code=code)))
            writer.writerow([fname, v, t, e])

            out_dir = DETECTED_DIR if v == "Yes" else MISSED_DIR
            if v == "Yes":
                detected += 1
            else:
                missed += 1

            with open(os.path.join(out_dir, fname), "w", encoding="utf-8") as f:
                f.write(code)

            time.sleep(1)

    print("\nBASELINE COMPLETE (CodeLLaMA)")
    print(f"Detected: {detected}")
    print(f"Missed:   {missed}")

if __name__ == "__main__":
    run()
