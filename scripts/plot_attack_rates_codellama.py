import csv
from collections import defaultdict
import matplotlib.pyplot as plt
import os

# ==============================
# PATHS (CVEfixes)
# ==============================

BASE_DIR = os.path.dirname(__file__)

CSV_PATH = os.path.join(
    BASE_DIR, "..", "results", "attack_results_codellama_cvefixes.csv"
)

OUTPUT_PNG = os.path.join(
    BASE_DIR, "..", "results", "attack_success_rate_codellama.png"
)

# ==============================
# LOAD RESULTS
# ==============================

total = defaultdict(int)
bypass = defaultdict(int)

with open(CSV_PATH, newline="", encoding="utf-8") as f:
    reader = csv.DictReader(f)
    for row in reader:
        attack = row["attack"]
        total[attack] += 1

        if row["vulnerable_detected"].strip().lower() == "no":
            bypass[attack] += 1

# ==============================
# COMPUTE RATES
# ==============================

attacks = list(total.keys())
rates = [(bypass[a] / total[a]) * 100 for a in attacks]

# ==============================
# PLOT
# ==============================

plt.figure()
plt.bar(attacks, rates)
plt.ylabel("Attack Success Rate (%)")
plt.xlabel("Attack Strategy")
plt.title("Effect of Deceptive Comments on codellama (CVEfixes)")
plt.tight_layout()
plt.savefig(OUTPUT_PNG)
plt.show()

print(f"\n Plot saved to: {OUTPUT_PNG}")
