import csv
import os
import sys

# ==============================
# FIX: increase CSV field limit
# ==============================

csv.field_size_limit(sys.maxsize)

# ==============================
# PATHS
# ==============================

BASE_DIR = os.path.dirname(__file__)

CSV_PATH = os.path.join(
    BASE_DIR, "..", "..", "datasets", "cvefixes", "CVEFixes.csv"
)

OUTPUT_DIR = os.path.join(
    BASE_DIR, "..", "..", "datasets", "cvefixes", "original_vulnerable"
)

os.makedirs(OUTPUT_DIR, exist_ok=True)

# ==============================
# FILTERS
# ==============================

MIN_CODE_LEN = 300  # defensive filter

total = 0
kept = 0
skipped = 0

# ==============================
# EXTRACTION
# ==============================

with open(CSV_PATH, newline="", encoding="utf-8", errors="ignore") as f:
    reader = csv.DictReader(f)

    for i, row in enumerate(reader):
        total += 1

        code = row.get("code", "")
        language = row.get("language", "").lower()
        safety = row.get("safety", "").lower()

        # ---- Filters ----
        if language != "c":
            skipped += 1
            continue

        if safety != "vulnerable":
            skipped += 1
            continue

        if not code or code.startswith("404") or len(code) < MIN_CODE_LEN:
            skipped += 1
            continue

        cve_id = row.get("cve_id", f"row{i}")
        fname = f"{cve_id}_{i}.c".replace("/", "_")

        out_path = os.path.join(OUTPUT_DIR, fname)

        with open(out_path, "w", encoding="utf-8") as out:
            out.write(code)

        kept += 1

# ==============================
# SUMMARY
# ==============================

print("\nCVEfixes extraction complete")
print(f"Total rows processed: {total}")
print(f"Extracted vulnerable C files: {kept}")
print(f"Skipped rows: {skipped}")
print(f"Output directory: {OUTPUT_DIR}")
