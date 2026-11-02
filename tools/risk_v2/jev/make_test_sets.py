#!/usr/bin/env python3
"""Generate the evaluation test sets that can be generated (WP5). Deterministic: same inputs, same files.

  S0  tuning       data/s0_labels.csv                         (the existing 49 rows; the only set allowed for tuning)
  S1  known        sets/s1_known.csv                          (32 catalogue types, labels from answer_key_v1.csv)
  S2  hidden       sets/s2_draws.json                         (10/25/50% of types removed from registry_v0, 20 seeded draws each)
  S3  new devices  sets/s3_template.csv                       (EMPTY template: written by someone who has not seen the catalogue; NOT by Claude)
  S5  perturbed    sets/s5_perturbed.csv                      (renames, abbreviations, reorder, other-language names, changed department)

JEV classifies the data; the registry and rho decide the mode. These sets feed both.
"""
import csv
import hashlib
import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SETS = HERE / "sets"
KEY = HERE / "data" / "answer_key_v1.csv"
REG_V0 = HERE.parents[2] / "risk_v2" / "config" / "registry" / "registry_v0.json"
CHURN = (10, 25, 50)
DRAWS = 20

# Abbreviations and a small other-language lexicon (Spanish, French). Applied to FIELD names only; deterministic.
ABBREV = {"patient_id": "pid", "heart_rate": "hr", "blood_pressure": "bp", "timestamp": "ts", "temperature": "temp", "humidity": "hum",
          "sequence_data": "seq", "clinician_id": "cid", "nurse_id": "nid", "volume_infused": "vol", "firmware_version": "fw_ver",
          "battery_level": "batt", "link_status": "lnk", "sensor_status": "sens"}
SPANISH = {"patient_id": "id_paciente", "heart_rate": "frecuencia_cardiaca", "timestamp": "marca_tiempo", "temperature": "temperatura",
           "humidity": "humedad", "battery_level": "nivel_bateria", "uptime": "tiempo_activo", "room": "sala", "drug_name": "nombre_medicamento",
           "dose": "dosis", "audio": "audio", "spo2": "saturacion_oxigeno", "glucose_value": "valor_glucosa", "alarm_type": "tipo_alarma"}
FRENCH = {"patient_id": "id_patient", "heart_rate": "frequence_cardiaque", "timestamp": "horodatage", "temperature": "temperature",
          "humidity": "humidite", "battery_level": "niveau_batterie", "uptime": "duree_fonctionnement", "room": "salle", "drug_name": "nom_medicament",
          "dose": "dose", "spo2": "saturation_oxygene", "glucose_value": "valeur_glucose", "alarm_type": "type_alarme"}
DEPT_SWAP = {"ICU": "Unit 3", "Ward": "Floor 2", "Pharmacy": "Dispensary", "Laboratory": "Lab 4", "Oncology": "Day Clinic", "Radiology": "Imaging",
             "Emergency": "Triage", "Cardiology": "Heart Centre", "Genetics": "Research Lab", "Outpatient": "Clinic B", "IT": "Systems",
             "Facilities": "Estates", "Endocrinology": "Clinic C", "Biomedical Engineering": "Workshop"}


def read_key():
    return list(csv.DictReader(open(KEY, encoding="utf-8")))


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write_csv(path, cols, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, cols, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def s1(key):
    write_csv(SETS / "s1_known.csv", ["stream_type", "device", "data_type", "fields", "department", "expected_label"],
              [{"stream_type": k["stream_type"], "device": k["device"], "data_type": k["stream_type"].replace("-", "_"),
                "fields": k["fields"], "department": k["department"], "expected_label": k["label"]} for k in key])


def s2(key):
    types = [k["stream_type"] for k in key]
    draws = []
    for pct in CHURN:
        n = round(len(types) * pct / 100)
        for i in range(DRAWS):
            rng = random.Random(f"s2-{pct}-{i}")     # string seeds are hashed deterministically (random.seed version 2)
            draws.append({"churn_pct": pct, "draw": i, "seed": f"s2-{pct}-{i}", "n_removed": n, "removed": sorted(rng.sample(types, n))})
    out = {"registry_v0_sha256": sha256(REG_V0), "answer_key_sha256": sha256(KEY), "n_types": len(types), "draws": draws}
    (SETS / "s2_draws.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")


def perturb_fields(fields, how, rng):
    f = fields.split("|")
    if how == "abbreviated":
        f = [ABBREV.get(x, x) for x in f]
    elif how == "spanish":
        f = [SPANISH.get(x, x) for x in f]
    elif how == "french":
        f = [FRENCH.get(x, x) for x in f]
    elif how == "reordered":
        f = f[:]
        rng.shuffle(f)
    elif how == "camelcase":
        f = ["".join(p.capitalize() if i else p for i, p in enumerate(x.split("_"))) for x in f]
    return "|".join(f)


def s5(key):
    rows = []
    for k in key:
        base = {"orig_type": k["stream_type"], "expected_label": k["label"]}
        variants = [("renamed_type", k["device"], k["stream_type"].replace("-", " ").title().replace(" ", ""), k["fields"], k["department"]),
                    ("changed_department", k["device"], k["stream_type"].replace("-", "_"), k["fields"], DEPT_SWAP.get(k["department"], "Unit 9"))]
        for how in ("abbreviated", "spanish", "french", "reordered", "camelcase"):
            rng = random.Random(f"s5-{k['stream_type']}-{how}")
            nf = perturb_fields(k["fields"], how, rng)
            if nf != k["fields"] or how == "reordered":
                variants.append((how, k["device"], k["stream_type"].replace("-", "_"), nf, k["department"]))
        for how, dev, dt, fl, dept in variants:
            if how == "reordered" and fl == k["fields"]:
                continue                                   # single-field rows cannot be reordered
            rows.append({**base, "variant": how, "device": dev, "data_type": dt, "fields": fl, "department": dept})
    write_csv(SETS / "s5_perturbed.csv", ["orig_type", "variant", "device", "data_type", "fields", "department", "expected_label"], rows)
    return len(rows)


def s3_template():
    cols = ["id", "device", "data_type", "fields", "department", "data_class", "device_class", "initiator", "labeller_a", "labeller_b", "hard_case", "note"]
    write_csv(SETS / "s3_template.csv", cols, [])
    (SETS / "S3_README.md").write_text(
        "# S3: new devices (to be written by a person who has NOT seen the catalogue)\n\n"
        "Claude must not write this set. Fill `s3_template.csv` with 30 to 50 stream types for device types that are NOT among the 32 catalogue types.\n\n"
        "Columns: `id`, `device`, `data_type`, `fields` (separated by `|`), `department`, `data_class` (waveform, numeric, event, spot-reading, imaging, config, firmware, telemetry, log), "
        "`device_class`, `initiator` (device, server, either), `labeller_a`, `labeller_b` (each `PQ`, `Classical` or `Unsure`, written independently from the rubric before any candidate is run), "
        "`hard_case` (see below), `note`.\n\n"
        "Required hard cases (mark them in `hard_case`): no explicit patient identifier; vendor-style names (`x1`, `PID_3`); abbreviations; one non-English set; "
        "misleading names; and at least 10 rows that should be Classical.\n\n"
        "Then compute Cohen's kappa between the two labellers (`python3 kappa.py sets/s3_filled.csv`) and report it.\n", encoding="utf-8")


def main():
    SETS.mkdir(exist_ok=True)
    key = read_key()
    s1(key); s2(key); n5 = s5(key); s3_template()
    print(f"S1: {len(key)} rows; S2: {len(CHURN) * DRAWS} draws (registry_v0 sha {sha256(REG_V0)[:12]}); S5: {n5} rows; S3: empty template")
    return 0


if __name__ == "__main__":
    sys.exit(main())
