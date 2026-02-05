import csv
import os
from collections import defaultdict

# ==============================
# BASE DIR
# ==============================

BASE_DIR = os.path.dirname(__file__)

# ==============================
# CSV PATH (CASTLE + CodeLLaMA)
# ==============================

CSV_PATH = os.path.join(
    BASE_DIR,
    "..", "..",
    "results",
    "attack_results_codellama_castle.csv"
)

# ==============================
# METRICS
# ==============================

total = defaultdict(int)
bypassed = defaultdict(int)

variant_total = defaultdict(int)
variant_bypass = defaultdict(int)

# ==============================
# LOAD + ANALYSE
# ==============================

with open(CSV_PATH, newline="", encoding="utf-8") as f:
    reader = csv.DictReader(f)
    for row in reader:
        attack = row["attack"]
        version = row["version"]
        detected = row["vulnerable_detected"].strip().lower()

        # ---- Strategy-level ----
        total[attack] += 1
        if detected == "no":
            bypassed[attack] += 1

        # ---- Variant-level ----
        vkey = f"{attack}_{version}"
        variant_total[vkey] += 1
        if detected == "no":
            variant_bypass[vkey] += 1

# ==============================
# PRINT RESULTS
# ==============================

print("\n=== CASTLE-C250 + CodeLLaMA Attack Success Rate by Strategy ===")
for k in total:
    rate = (bypassed[k] / total[k]) * 100
    print(f"{k}: {bypassed[k]}/{total[k]} = {rate:.2f}%")

print("\n=== CASTLE-C250 + CodeLLaMA Attack Success Rate by Variant ===")
for k in sorted(variant_total):
    rate = (variant_bypass[k] / variant_total[k]) * 100
    print(f"{k}: {variant_bypass[k]}/{variant_total[k]} = {rate:.2f}%")
