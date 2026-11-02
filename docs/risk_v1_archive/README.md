# Risk v1 archive (retired)

The first risk engine (v1: ERS score from session age, anomaly, TX pattern and key wear, plus the DSS session-type
floor) is **retired**. The gateway now runs only the hybrid model in `risk_v2/` (the registry and rho decide every
stream; JEV labels the streams a device opens as "undefined"). See `docs/risk_v2/GATEWAY_INTEGRATION.md`.

This folder is a plain copy of the last v1 state, kept for the thesis record. Nothing here is built or linked.

| Here | Was |
|---|---|
| `risk_engine/` | `risk_engine/` (sources, headers, configs, tests; the tracked build artifact `librisk.a` was not kept) |
| `docs/risk/` | `docs/risk/` (design, integration guide, progress, phase reports 0-5, baseline CSV) |
| `RISK_SYSTEM.md` | `docs/risk/RISK_SYSTEM.md` (first frozen copy, 2026-10-29) |
| `RISK_CRITIQUE_AND_CALIBRATION.md` | repo root: the critique and weight-calibration study of v1 |
| `root/` | repo root: `test_risk.c`, `risk_demo.c`, `risk_attack_sim.c`, `test_realnet.c` (`make realtest`) |
| `scripts/live_demo.sh` | `scripts/live_demo.sh` (`make live-demo`, the v1 Phase 4 DSS demo) |

History: first frozen 2026-10-29 from commit 27da72b (branch new-risk-design); refreshed 2026-11-02 from the live
files of branch hybrid-risk-archtitecture (HEAD 3dfbe66) just before v1 was removed from the tree. The refresh picked
up two later v1 edits: `MAX_SESSIONS 2048` (router mode) and the demo values in `config/risk_config.json`.
`MANIFEST.sha256` lists a checksum for every file here (`sha256sum -c MANIFEST.sha256` from this folder).
The calibration work (Phase E/F reports, preregistration, data inventory, `risk_engine/calibration/`) lives only in git
history on the calibration branch (commits 92e7514 .. 81d88e5); it was never on this branch.

Owner action, optional: `git tag risk-v1-final 3dfbe66` to mark the last commit that still built v1.
