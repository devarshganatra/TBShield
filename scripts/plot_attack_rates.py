import csv
from collections import defaultdict
import matplotlib.pyplot as plt

CSV_PATH = "../results/attack_results_llama.csv"

total = defaultdict(int)
bypass = defaultdict(int)

with open(CSV_PATH, newline="", encoding="utf-8") as f:
    reader = csv.DictReader(f)
    for row in reader:
        attack = row["attack"]
        total[attack] += 1
        if row["vulnerable_detected"].strip().lower() == "no":
            bypass[attack] += 1

attacks = list(total.keys())
rates = [(bypass[a] / total[a]) * 100 for a in attacks]

plt.figure()
plt.bar(attacks, rates)
plt.ylabel("Attack Success Rate (%)")
plt.title("Effect of Deceptive Comments on Llama-3")
plt.tight_layout()
plt.savefig("../results/attack_success_rate.png")
plt.show()
