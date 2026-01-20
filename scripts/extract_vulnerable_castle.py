import json
import os

# Paths
BASE_DIR = os.path.dirname(__file__)

CASTLE_JSON = os.path.join(
    BASE_DIR,
    "..",
    "datasets",
    "CASTLE-C250.json"
)

OUTPUT_DIR = os.path.join(
    BASE_DIR,
    "..",
    "datasets",
    "CASTLE",
    "original_vulnerable"
)

# Create output directory if not exists
os.makedirs(OUTPUT_DIR, exist_ok=True)

# Load CASTLE JSON
with open(CASTLE_JSON, "r", encoding="utf-8") as f:
    data = json.load(f)

tests = data["tests"]

count = 0

for test in tests:
    if test.get("vulnerable") is True:
        filename = test["name"]
        code = test["code"]

        output_path = os.path.join(OUTPUT_DIR, filename)

        with open(output_path, "w", encoding="utf-8") as out:
            out.write(code)

        count += 1

print(f" Extracted {count} vulnerable C programs into:")
print(OUTPUT_DIR)
