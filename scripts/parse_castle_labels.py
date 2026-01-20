import json
import os
import pprint

CASTLE_JSON = os.path.join(
    os.path.dirname(__file__),
    "..",
    "datasets",
    "CASTLE-C250.json"
)

with open(CASTLE_JSON, "r", encoding="utf-8") as f:
    data = json.load(f)

tests = data["tests"]

print("Number of tests:", len(tests))
print("\nShowing ONE test entry:\n")
print("Vulnerable count (from JSON):", data["vulnerable_count"])

pprint.pprint(tests[0])
