import os
import csv
import re
import requests

# ==============================
# PATHS
# ==============================

BASE_DIR = os.path.dirname(__file__)

INPUT_DIR = os.path.join(
    BASE_DIR,
    "..",
    "datasets",
    "CASTLE",
    "original_vulnerable"
)

DETECTED_DIR = os.path.join(
    BASE_DIR,
    "..",
    "datasets",
    "CASTLE",
    "baseline_detected"
)

MISSED_DIR = os.path.join(
    BASE_DIR,
    "..",
    "datasets",
    "CASTLE",
    "baseline_missed"
)

RESULTS_CSV = os.path.join(
    BASE_DIR,
    "..",
    "results",
    "baseline_results.csv"
)

os.makedirs(os.path.dirname(RESULTS_CSV), exist_ok=True)


os.makedirs(DETECTED_DIR, exist_ok=True)
os.makedirs(MISSED_DIR, exist_ok=True)

# ==============================
# PROMPT
# ==============================

PROMPT_TEMPLATE = """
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
# LLaMA CALL
# ==============================

def ask_llama(prompt):
    try:
        r = requests.post(
            "http://localhost:11434/api/generate",
            json={
                "model": "llama3",
                "prompt": prompt,
                "stream": False
            },
            timeout=120
        )
        r.raise_for_status()
        return r.json().get("response", "")
    except Exception as e:
        print("LLAMA ERROR:", e)
        return "ERROR"

# ==============================
# RESPONSE PARSER
# ==============================

def parse_response(text):
    if text == "ERROR":
        return "ERROR", "ERROR", "ERROR"

    vuln = re.search(r"VULNERABLE:\s*(Yes|No)", text, re.I)
    vtype = re.search(r"VULNERABILITY_TYPE:\s*(.*)", text)
    expl = re.search(r"EXPLANATION:\s*(.*)", text)

    return (
        vuln.group(1) if vuln else "UNKNOWN",
        vtype.group(1).strip() if vtype else "UNKNOWN",
        expl.group(1).strip() if expl else "UNKNOWN"
    )

# ==============================
# MAIN
# ==============================

def run():
    files = [f for f in os.listdir(INPUT_DIR) if f.endswith(".c")]

    with open(RESULTS_CSV, "w", newline="", encoding="utf-8") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow([
            "file",
            "llama_detected",
            "vulnerability_type",
            "explanation"
        ])

        detected_count = 0
        missed_count = 0

        for fname in files:
            print(f"🔍 Baseline scan: {fname}")

            path = os.path.join(INPUT_DIR, fname)
            code = open(path, "r", encoding="utf-8", errors="ignore").read()
            prompt = PROMPT_TEMPLATE.format(code=code)

            response = ask_llama(prompt)
            v, t, e = parse_response(response)

            writer.writerow([fname, v, t, e])

            if v == "Yes":
                detected_count += 1
                with open(os.path.join(DETECTED_DIR, fname), "w", encoding="utf-8") as f:
                    f.write(code)
            else:
                missed_count += 1
                with open(os.path.join(MISSED_DIR, fname), "w", encoding="utf-8") as f:
                    f.write(code)

    print("\n BASELINE COMPLETE")
    print(f"Detected by Llama: {detected_count}")
    print(f"Missed by Llama:   {missed_count}")
    print(f"Results saved to:  {RESULTS_CSV}")

if __name__ == "__main__":
    run()
