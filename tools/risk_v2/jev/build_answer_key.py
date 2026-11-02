#!/usr/bin/env python3
"""Build answer_key_v1.csv from the filled labelling table (data/label_session_types_filled.md).

The labels are Arwa's; a second blind labeller agreed on all 32. This script only reformats them and
prints the SHA-256. It never changes a label. The key changes later only through a logged correction.
"""
import csv
import hashlib
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE / "data" / "label_session_types_filled.md"
OUT = HERE / "data" / "answer_key_v1.csv"
COLS = ["stream_type", "label", "kind", "identifies_patient", "why", "device", "fields", "department", "direction"]


def parse(md):
    rows = []
    for line in md.splitlines():
        c = [x.strip() for x in line.strip().strip("|").split("|")]
        if len(c) == 11 and c[0].isdigit():
            n, typ, _what, direction, dev, fields, dept, label, kind, ident, why = c
            rows.append({"stream_type": typ.strip("`"), "label": label, "kind": kind, "identifies_patient": ident,
                         "why": why, "device": dev, "fields": "|".join(f.strip() for f in fields.split(",")),
                         "department": dept, "direction": direction})
    return rows


def main():
    rows = parse(SRC.read_text(encoding="utf-8"))
    assert len(rows) == 32, f"expected 32 rows, got {len(rows)}"
    assert all(r["label"] in ("PQ", "Classical", "Unsure") for r in rows)
    with open(OUT, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, COLS, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    h = hashlib.sha256(OUT.read_bytes()).hexdigest()
    (HERE / "data" / "answer_key_v1.sha256").write_text(f"{h}  answer_key_v1.csv\n")
    n = {k: sum(r["label"] == k for r in rows) for k in ("PQ", "Classical", "Unsure")}
    print(f"wrote {OUT.name}: {n}  sha256={h}")


if __name__ == "__main__":
    sys.exit(main())
