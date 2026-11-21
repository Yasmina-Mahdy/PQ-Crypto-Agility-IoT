#!/usr/bin/env python3
"""Check catalogue v2 against the handbook rules. Usage: python3 -I validate_catalogue.py ORIGINAL.json OUT_DIR"""
import collections, itertools, json, os, re, sys

H = ["ephemeral", "short-term", "long-term", "permanent"]
R = ["recoverable", "partial", "irreversible"]
A = ["one-off", "recurring"]
NAME = re.compile(r"^[a-z0-9-]{1,63}$")
TEXT = re.compile(r"^[A-Za-z0-9 _\-/&]{1,40}$")
errs = []
def chk(c, m):
    if not c: errs.append(m)

src, out = sys.argv[1], sys.argv[2]
base = json.load(open(src))["entries"]
reg = json.load(open(os.path.join(out, "medical_catalogue_v2.json")))["entries"]
dev = json.load(open(os.path.join(out, "device_catalogue.json")))["device_classes"]
unk = json.load(open(os.path.join(out, "unknown_types_SX.json")))["types"]

# registry
chk(reg[:len(base)] == base, "base-32 entries changed")
names = [e["stream_type"] for e in reg]
chk(len(names) == len(set(names)), "duplicate registry names")
keys = set(base[0])
for e in reg:
    chk(NAME.match(e["stream_type"]), f"bad name {e['stream_type']}")
    chk(set(e) == keys, f"schema differs {e['stream_type']}")
    chk(e["horizon"] in H and e["reversibility"] in R and e["aggregation"] in A, f"bad label {e['stream_type']}")
cells = collections.Counter((e["horizon"], e["reversibility"], e["aggregation"]) for e in reg)
empty = [c for c in itertools.product(H, R, A) if c not in cells]
chk(not empty, f"empty cells {empty}")
by = {e["stream_type"]: e for e in reg}

# devices
classes = {d["class"] for d in dev}
for e in reg:
    for c in e["allowed_classes"]:
        chk(c == "*" or c in classes, f"{e['stream_type']} allows unknown class {c}")
for d in dev:
    for s in d["streams"]:
        e = by.get(s["type"])
        chk(e is not None, f"{d['class']} emits unregistered {s['type']}")
        if e: chk("*" in e["allowed_classes"] or d["class"] in e["allowed_classes"], f"{d['class']} not allowed for {s['type']}")
for e in reg:
    if "*" not in e["allowed_classes"]:
        chk(any(e["stream_type"] in [s["type"] for s in d["streams"]] for d in dev), f"no device emits {e['stream_type']}")

# unknown set
un = [x["name"] for x in unk]
chk(len(un) == len(set(un)), "duplicate unknown names")
for x in unk:
    n = x["name"]
    chk(NAME.match(n) and n != "undefined", f"bad unknown name {n}")
    chk(n not in by, f"unknown {n} is already in the registry (JEV would not be called)")
    chk(TEXT.match(x["device"]), f"{n}: device text")
    chk(TEXT.match(x["department"]), f"{n}: department text")
    chk(1 <= len(x["fields"]) <= 8 and all(TEXT.match(f) for f in x["fields"]), f"{n}: fields")
    chk(x["direction"] in (None, 0, 1) and x["kind"] in (None, 0, 1, 2, 3) and x["retention"] in (None, 0, 1, 2, 3), f"{n}: keys")
    chk(x["device_class"] in classes, f"{n}: class {x['device_class']} missing")
    g = x["gold"]
    chk(g["horizon"] in H and g["reversibility"] in R and g["aggregation"] in A, f"{n}: gold")
    if x["paired_known"]:
        chk(x["paired_known"] in by, f"{n}: paired {x['paired_known']} missing")

ucells = collections.Counter((x["gold"]["horizon"], x["gold"]["reversibility"], x["gold"]["aggregation"]) for x in unk)
print("registry types:", len(reg), "| cells covered:", len(cells), "/ 24 | min per cell:", min(cells.values()))
print("device classes:", len(dev), "| streams per class (median):", sorted(len(d["streams"]) for d in dev)[len(dev)//2])
print("unknown types:", len(unk), dict(collections.Counter(x["category"] for x in unk)))
print("unknown gold cells covered:", len(ucells), "/ 24 | missing:", [c for c in itertools.product(H, R, A) if c not in ucells])
print("unknown with patient-ish fields:", sum(any("patient" in f or "infant" in f or "mrn" in f for f in x["fields"]) for x in unk))
print("ERRORS:", len(errs)); [print(" -", m) for m in errs]
sys.exit(1 if errs else 0)
