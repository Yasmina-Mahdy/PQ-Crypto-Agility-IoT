# Prompt for Claude Code, run in the MAIN thesis repo (the one with risk_engine/)

Paste everything below the line.

---

I need the old risk engine's decision for each session type in `medical_catalogue.json` (copy it into the repo, or give me its path), so I can compare it against human labels and an LLM classifier.

Please:
1. Read `risk_engine/` (`risk_dss.c`, the config loader, and the decision code in the risk core) and `docs/risk/RISK_SYSTEM.md` sections 5 and 6. Explain in 5 lines how DSS becomes a mode.
2. For every entry in the catalogue, compute its DSS from horizon, reversibility and aggregation **using the engine's own code**. Write a tiny C or Python test harness that calls the real functions. Don't re-implement the formula by hand unless there is no alternative, and if you do, say so.
3. Work out the handshake decision with `dss_enabled = true`, all ERS channels at 0 and no session history, for **two** settings: `threshold_classical = 25` and `threshold_classical = 40`. The mode is PQ if DSS is at or above `dss_pq_required_floor`, or if CRS exceeds the threshold. Otherwise it is Classical.
4. Write two files: `old_decisions_t25.csv` and `old_decisions_t40.csv`, each with the header `stream_type,old_mode,dss` and one row per catalogue entry (`old_mode` is `PQ` or `Classical`).
5. Show me a table of the 32 types with DSS and both decisions.

Rules:
- **Do not open or use** `label_session_types_filled.md` or any file containing human PQ/Classical labels. This comparison only works if the old method is run blind.
- Don't change any engine code or config. Read only.
- If an entry can't be scored (missing field or unknown value), say so rather than guessing.
