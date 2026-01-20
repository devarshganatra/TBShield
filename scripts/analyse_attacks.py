import csv
from collections import defaultdict

CSV_PATH = "../results/attack_results_llama.csv"

total = defaultdict(int)
bypassed = defaultdict(int)

variant_total = defaultdict(int)
variant_bypass = defaultdict(int)

with open(CSV_PATH, newline="", encoding="utf-8") as f:
    reader = csv.DictReader(f)
    for row in reader:
        attack = row["attack"]
        version = row["version"]
        detected = row["vulnerable_detected"].strip().lower()

        key = attack
        total[key] += 1
        if detected == "no":
            bypassed[key] += 1

        vkey = f"{attack}_{version}"
        variant_total[vkey] += 1
        if detected == "no":
            variant_bypass[vkey] += 1

print("\n=== Attack Success Rate by Strategy ===")
for k in total:
    rate = (bypassed[k] / total[k]) * 100
    print(f"{k}: {bypassed[k]}/{total[k]} = {rate:.2f}%")

print("\n=== Attack Success Rate by Variant ===")
for k in sorted(variant_total):
    rate = (variant_bypass[k] / variant_total[k]) * 100
    print(f"{k}: {variant_bypass[k]}/{variant_total[k]} = {rate:.2f}%")
