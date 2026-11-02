#!/usr/bin/env python3
"""Freeze the JEV thresholds, mapping, question set and test sets BEFORE any real run on S1-S5.

Records the SHA-256 of questions.py, decision.py, mapping.py, jev_adapter.py, the answer key, the S1/S2/S5 files, registry_v0.json and policy.json in frozen.json.
Real (non-mock) experiment runs refuse to start if frozen.json is missing or any hash has changed. Tune on S0 only (tune_s0.py), then run this once.
Any later change means re-freezing and re-running every affected experiment.
"""
import evallib as L

if __name__ == "__main__":
    for f, h in L.freeze().items():
        print(f"{h}  {f}")
    print("frozen.json written. Do not edit the frozen files again without restarting the affected experiments.")
