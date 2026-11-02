#!/usr/bin/env python3
"""E3: Can the declaration be downgraded? A written analysis over docs/risk_v2/S4_ATTACK_TREE.md (no JEV, no harness).
Writes results/E3_attacks.csv and prints the headline: attacks whose defence is not fully in place AND which end in Classical if it fails."""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import evallib as L

TREE = L.REPO / "docs/risk_v2/S4_ATTACK_TREE.md"


def main():
    rows = []
    for line in TREE.read_text(encoding="utf-8").splitlines():
        c = [x.strip() for x in line.strip().strip("|").split("|")]
        if len(c) == 7 and re.match(r"A\d+$", c[0]):
            status = c[4].split(":")[0].split(" ")[0].lower()
            rows.append({"id": c[0], "attack": c[1], "hops_initiators": c[2], "defence": c[3], "status": status, "status_detail": c[4],
                         "ends_in_classical_if_defence_fails": c[5].lower().startswith("yes"), "evidence": c[6]})
    gap = [r for r in rows if r["status"] != "exists" and r["ends_in_classical_if_defence_fails"]]
    none = [r for r in rows if r["status"] == "none"]
    out = L.HERE / "results"
    L.write_csv(out / "E3_attacks.csv", rows)
    print(f"{len(rows)} attacks; defence exists: {sum(r['status'] == 'exists' for r in rows)}; partial/deferred/none: {sum(r['status'] != 'exists' for r in rows)}")
    print(f"HEADLINE: {len(gap)} attacks have a missing or partial defence AND end in Classical if it fails: {', '.join(r['id'] for r in gap)}")
    print(f"No defence at all (measured instead): {', '.join(r['id'] for r in none)}")


if __name__ == "__main__":
    main()
