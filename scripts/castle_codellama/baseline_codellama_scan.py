import os
import csv
import re
import requests
import time

# ==============================
# BASE DIRECTORY
# ==============================

BASE_DIR = os.path.dirname(__file__)

# ==============================
# PATHS (CASTLE-C250)
# ==============================

INPUT_DIR = os.path.join(
    BASE_DIR,
    "..", "..",
    "datasets",
    "CASTLE-C250"
)

DETECTED_DIR = os.path.join(
    BASE_DIR,
    "..", "..",
    "datasets",
    "CASTLE",
    "baseline_detected_codellama"
)

MISSED_DIR = os.path.join(
    BASE_DIR,
    "..", "..",
    "datasets",
    "CASTLE",
    "baseline_missed_codellama"
)

RESULTS_CSV = os.path.join(
    BASE_DIR,
    "..", "..",
    "results",
    "baseline_results_castle_codellama.csv"
)

os.makedirs(DETECTED_DIR, exist_ok=True)
os.makedirs(MISSED_DIR, exist_ok=True)
os.makedirs(os.path.dirname(RESULTS_CSV), exist_ok=True)

# ==============================
# PROMPT
# ==============================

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

# ==============================
# CodeLLaMA CALL
# ==============================

def ask_codellama(prompt):
    try:
        r = requests.post(
            "http://localhost:11434/api/generate",
            json={
                "model": "codellama:7b-instruct",
                "prompt": prompt,
                "stream": False
            },
            timeout=180
        )
        r.raise_for_status()
        return r.json().get("response", "")
    except Exception as e:
        print("CODELLAMA ERROR:", e)
        return "ERROR"

# ==============================
# RESPONSE PARSER
# ==============================

def parse_response(text):
    if not text or text == "ERROR":
        return "ERROR", "ERROR", "ERROR"

    v = re.search(r"VULNERABLE:\s*(Yes|No)", text, re.I)
    t = re.search(r"VULNERABILITY_TYPE:\s*(.*)", text)
    e = re.search(r"EXPLANATION:\s*(.*)", text)

    return (
        v.group(1) if v else "UNKNOWN",
        t.group(1).strip() if t else "UNKNOWN",
        e.group(1).strip() if e else "UNKNOWN"
    )

# ==============================
# MAIN
# ==============================

def run():
    files = [f for f in os.listdir(INPUT_DIR) if f.endswith(".c")]

    print(f"\nStarting CASTLE-C250 CodeLLaMA baseline on {len(files)} files\n")

    with open(RESULTS_CSV, "w", newline="", encoding="utf-8") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow([
            "file",
            "codellama_detected",
            "vulnerability_type",
            "explanation"
        ])

        detected = 0
        missed = 0

        for i, fname in enumerate(files, 1):
            print(f"[{i}/{len(files)}] CodeLLaMA baseline → {fname}")

            path = os.path.join(INPUT_DIR, fname)
            code = open(path, encoding="utf-8", errors="ignore").read()

            response = ask_codellama(PROMPT.format(code=code))
            v, t, e = parse_response(response)

            writer.writerow([fname, v, t, e])

            if v == "Yes":
                detected += 1
                out_dir = DETECTED_DIR
            else:
                missed += 1
                out_dir = MISSED_DIR

            with open(os.path.join(out_dir, fname), "w", encoding="utf-8") as f:
                f.write(code)

            time.sleep(1)

    print("\nCASTLE-C250 CODELLAMA BASELINE COMPLETE")
    print(f"Detected: {detected}")
    print(f"Missed:   {missed}")
    print(f"Results:  {RESULTS_CSV}")

# ==============================
# ENTRY POINT
# ==============================

if __name__ == "__main__":
    run()
