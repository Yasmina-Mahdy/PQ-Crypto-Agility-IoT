#!/usr/bin/env python3
"""Generate fleet scenarios for X5 (arrival rate of unknown types, amortised delay, exposure weighting).

    python3 tools/gen_fleet_scenario.py --devices data/catalogue_v2/device_catalogue.json \
        --sx data/catalogue_v2/unknown_types_SX.json --n-devices 24 --opens 5000 \
        --churn 0.1 1 10 50 --seed 7 --out results/X5/scenarios

For each churn rate (new types per 1,000 stream opens) it writes:
  scenario_c<rate>.json   devices (name, class, transport, pq_capable, stream_layer, manifest types) and an ordered
                          list of OPEN events: {"seq", "device", "kind": "named"|"undefined", "type" | "declaration"}
  opens_c<rate>.csv       the same events as a flat table
  manifests_c<rate>.sh    one `scripts/rv2_test_manifest.sh` call per device (handbook section 20.4)
and summary.csv with, per rate: opens, unknown first-opens, unique new types, share of opens that are unknown.

Rules that mirror the gateway (handbook sections 8-9):
- a device opens only types in its manifest (named) or an SX type as `undefined`;
- the FIRST open of an SX type in the fleet is unknown (JEV runs); later opens of the same type by the same device
  are named opens of an enrolled type (enrolled_for), and by other devices are `undefined` with a name the registry
  already has, so rho decides at once without JEV.
- devices are drawn only from classes with registered streams; only server-initiated types are left out of manifests.
Stream-open choice is weighted by the type's records/s (log-scaled) so busy streams reopen more often.
"""
import argparse, csv, json, math, os, random


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--devices", required=True); ap.add_argument("--sx", required=True)
    ap.add_argument("--n-devices", type=int, default=24); ap.add_argument("--opens", type=int, default=5000)
    ap.add_argument("--churn", type=float, nargs="+", default=[0.1, 1, 10, 50])
    ap.add_argument("--exclude-categories", nargs="*", default=["ADV", "AMB"],
                    help="SX categories not used as realistic arrivals (attacks and vague declarations)")
    ap.add_argument("--seed", type=int, default=7); ap.add_argument("--out", required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    classes = [d for d in json.load(open(a.devices))["device_classes"] if not d["only_infrastructure_streams_registered"]]
    sx = [t for t in json.load(open(a.sx))["types"] if t["category"] not in a.exclude_categories]
    summary = []
    for rate in a.churn:
        rng = random.Random(f"{a.seed}-{rate}")
        devs = []
        for i in range(a.n_devices):
            c = classes[i % len(classes)] if i < len(classes) else rng.choice(classes)
            devs.append({"name": f"device-{i + 1:02d}", "class": c["class"], "transport": c["transport"],
                         "pq_capable": c["pq_capable"], "stream_layer": c["stream_layer"],
                         "manifest": c["manifest_types"],
                         "weights": {s["type"]: 1 + math.log10(1 + 1000 * s["records_per_s"]) for s in c["streams"]
                                     if s["type"] in c["manifest_types"]},
                         "candidates": [t for t in sx if t["device_class"] == c["class"]]})
        pool = list(sx); rng.shuffle(pool)
        enrolled = {}  # name -> set(devices)
        events, unknown_first = [], 0
        p_new = rate / 1000.0
        for seq in range(1, a.opens + 1):
            d = rng.choice(devs)
            if d["stream_layer"] and rng.random() < p_new and (d["candidates"] or pool):
                fresh = [t for t in d["candidates"] if t["name"] not in enrolled]
                t = fresh[0] if fresh else next((t for t in pool if t["name"] not in enrolled), None)
                if t is not None:
                    enrolled[t["name"]] = {d["name"]}
                    unknown_first += 1
                    events.append({"seq": seq, "device": d["name"], "kind": "undefined", "type": t["name"],
                                   "first_in_fleet": True, "sx_id": t["id"], "declaration": t["open_undefined"]})
                    continue
            # otherwise reopen a manifest type or an already enrolled type of this device
            mine = [n for n, ds in enrolled.items() if d["name"] in ds]
            if mine and rng.random() < 0.2:
                n = rng.choice(mine)
                events.append({"seq": seq, "device": d["name"], "kind": "named-enrolled", "type": n, "first_in_fleet": False})
                continue
            types, w = zip(*d["weights"].items())
            events.append({"seq": seq, "device": d["name"], "kind": "named", "type": rng.choices(types, w)[0],
                           "first_in_fleet": False})
        tag = f"c{rate:g}".replace(".", "p")
        json.dump({"churn_per_1000": rate, "seed": a.seed, "devices": [{k: v for k, v in d.items() if k not in ("weights", "candidates")} for d in devs],
                   "events": events}, open(os.path.join(a.out, f"scenario_{tag}.json"), "w"), indent=1)
        with open(os.path.join(a.out, f"opens_{tag}.csv"), "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["seq", "device", "kind", "type", "first_in_fleet", "sx_id", "declaration"])
            w.writeheader(); [w.writerow({k: e.get(k, "") for k in w.fieldnames}) for e in events]
        with open(os.path.join(a.out, f"manifests_{tag}.sh"), "w") as f:
            f.write("#!/bin/sh\n# generated by gen_fleet_scenario.py; issuer key must exist: ./rv2_manifest_tool keygen rv2/issuer\nset -e\n")
            for d in devs:
                types = ", ".join(f'"{t}"' for t in d["manifest"])
                f.write(f"sh scripts/rv2_test_manifest.sh rv2 {d['name']} {d['class']} '{types}'\n")
        summary.append({"churn_per_1000": rate, "opens": a.opens, "unknown_first_opens": unknown_first,
                        "unique_new_types": len(enrolled), "share_unknown": round(unknown_first / a.opens, 6)})
    with open(os.path.join(a.out, "summary.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(summary[0].keys())); w.writeheader(); w.writerows(summary)
    for s in summary:
        print(s)


if __name__ == "__main__":
    main()
