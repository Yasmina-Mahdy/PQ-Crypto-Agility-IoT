# Conformance report: hybrid risk model

Audit date 2026-11-01, branch `hybrid-risk-archtitecture`. Audited against the requirements pasted into the session (DR-1..DR-32, CT-1..CT-25). No code was changed.

**Limits of this audit**

- `ENCODER_DECODER_SPEC.md` and `DESIGN_REQUIREMENTS_AND_CONFORMANCE.md` do not exist in the repo. I used the pasted requirements text. For the encoder/decoder I used the header comment in `risk_v2/include/rv2_wire.h:3-31` as the stand-in spec, so DR-17..25 were not checked against the real spec.
- "Agreed handshake baseline" is not defined anywhere. I used `HEAD` (`0b180bb`).
- Test run: `tools/risk_v2/wsl_run_all.sh` in WSL Ubuntu (LF copy of the tree, repo untouched).

**Test run result (pasted from the run)**

```
UNIT: 461 passed, 4 failed
  FAIL T-32_every_entry_opens_with_expected_escalation_and_rejects_its_negatives
  FAIL catalogue_expected_modes_match_policy
  FAIL COV-5_single_label_pairs_differ_in_mode
  FAIL COV-6_expected_modes_from_file_and_flips_listed
CRYPTO: 57 passed, 1 failed
  FAIL T-31_classical_only_population_costs_the_same_bytes_as_all_classical
check_portable_core: PASS      status_check: PASS (111 IDs)
Phase 7 e2e (real enroll_type.py + MOCK Jev server): 8 PASS, "e2e ok"
Python tests: Ran 39 tests ... OK
```

The 5 failures are the ones `docs/risk_v2/DECISIONS.md:113` already lists: `equipment-asset-scan` now has rho 1.082 (PQ) but the expectation files still say Classical. I did not run a clean baseline to prove they fail the same way without the working-tree changes. None of them touches the hybrid path.

---

## 1. Design requirements (DR)

| ID | Status | Evidence |
|---|---|---|
| DR-1 | **Pass** (engine) | Known types go through `open_one` → `rv2_lookup_stream` → `evaluate` (rho): `rv2_engine.c:133-143, 85-91`. The park branch fires only if `!rv2_registry_find(...)`: `rv2_engine.c:212-214`. Test `known_type_with_declaration_is_decided_by_the_registry_and_not_parked`. |
| DR-2 | **Partial** | The engine never calls JEV (`rv2_engine.h:64`). JEV is reached only through `rv2_label` → `enroll_type.py` after a stream is parked (`rv2_label.c:59-87`). But **nothing in `gateway.c` / `server.c` calls `rv2_label_*` or `rv2_wire_pending_get`** (grep: only the tests and e2e use them). So in a real gateway an unknown type is parked and never labelled; it ends PQ-required after the 60 s `RV2_WIRE_LABEL_TIMEOUT_MS` (`rv2_wire.c:349`). The rule holds, but the path is not integrated. |
| DR-3 | **Pass** | `mapping.py:49-55` produces labels only; `enroll_type.py:165-171` runs the same `ev.evaluate` (rho) on them. `test_enroll.py` mapping tests. |
| DR-4 | **Partial** | Entry is added automatically with no approval step (`enroll_type.py:175-190`). **No `added_by: jev` field exists** (grep `added_by`: no hits). The entry carries `approved_by: "JEV v2 / Open-Jev-9B"` (`enroll_type.py:81`), and the question-set and model version only inside the free-text `label_rationale` (`:69-71`). **Raw JEV answers are not stored in the entry**: they go to the on-disk cache and to `--raw-dir` (`:62-64, 191-193`), which the C adapter does not pass. |
| DR-5 | **Partial** | Same session: after the reload the type is in the registry, so `rv2_engine.c:212-214` no longer parks it (`e2e_second_session_does_not_call_jev_again`). **A later session is refused** `type_not_in_manifest` until the device manifest is re-issued (`second_session_does_not_park_again_and_is_refused_until_the_manifest_is_reissued`). Section 4 item 1. |
| DR-6 | **Partial** | Reversibility matches the table in substance (`mapping.py:36-42`). Horizon does **not** use the plain level lookup: it takes the highest level whose summed probability is at least `pq_prob`, then applies raise-only rules R4'-R7 (`mapping.py:16-33`). Aggregation is `recurring` for JEV-added types in practice, because the wire never carries a data class and the decoder sets `"telemetry"` (`rv2_wire.c:169`; `mapping.py:45-46`). Arwa's confirmation of the aggregation rule is still open. |
| DR-7 | **Pass** | Only `QUESTIONS` and the sentence are sent (`jev_adapter.py:28`); `LEVEL_OF` and `decision.py` stay local. Fields are names only. Test `test_device_text_is_sanitised_and_policy_never_reaches_jev` (`test_enroll.py:219`). |
| DR-8 | **Partial: differs from design** | JEV down, timeout or invalid → `enroll_type.py` exit 3 / timeout kill (`rv2_label.c:102-104`) → `rv2_wire_label_failed` → `rv2_fail_pending` → stream is **admitted PQ-required, tier "unknown"** (`rv2_engine.c:259-277, 105-114`), with an alert `label_failed`. It is never Classical, but it is **not refused**: if both hops can do PQ the data flows on PQ. Refused only if a hop cannot do PQ (`:116-118`). Tests assert PQ, not refusal (`e2e_jev_down_stream_is_pq_required_never_classical`, `timeout_gives_pq_never_classical`). Decision needed (section 3). |
| DR-9 | **Pass** | `git diff HEAD --stat -- gateway.c server.c session-management Crypto hal client.c` is empty. The only `RISK_V2` code near the handshake is the committed `#ifdef` block (`gateway.c:814-1181`) that runs after Finished. |
| DR-10 | **Not implemented** | The data flows the other way: the gateway passes the negotiated mode *into* the engine (`gateway.c:1147` `rq.start_pq = (g->kem_mode == KEM_PQ)`), and the initial mode still comes from the v1 `risk_get_session_score` (`gateway.c:1260`). The v2 engine gives no step-2 recommendation. Open point 3. |
| DR-11 | **Pass** | Escalation is `request_rekey(g, KEM_PQ, g->sig_mode, 0x03)` from `rv2_gw_step` (`gateway.c:1164-1180`), triggered by the engine's escalate decision (`rv2_engine.c:123-125`). |
| DR-12 | **Partial** | Engine side holds: committed mode only rises (`rv2_engine.c:89, 124`), `rv2_close_stream` does not change mode (`:294`), reload only raises (`reevaluate`, `:373-404`). Test `classical_label_never_lowers_a_pq_session`. **Renegotiation is not covered**: `request_renegotiation` takes the recommendation from the v1 engine (`gateway.c:1260-1266`) and never consults the v2 session mode, so nothing shown prevents it from recommending Classical after a PQ escalation. |
| DR-13 | **Pass** | No call path from handshake code to `rv2_label` / `enroll_type.py` (grep). The only caller is the stream-open parking flow. |
| DR-14 | **Partial** | Single hop: parked slot gets no ACCEPT and `rv2_wire_on_plaintext` drops data on any slot not in state 1 (`rv2_wire.c:274-281, 321-327`); held slots are released only after `rv2_escalation_done` succeeds (`:227-230`). Tests `no_data_flows_before_the_label`, `label_ready_after_apply_pq_stream_escalates_and_opens`. **The relay (second hop) has no parking or description handling** (`rv2_relay.c`: no match for pend/park/desc), so "rekey finished on both hops" is not shown for new types. |
| DR-15 | **Pass** | Parked = no data, no provisional mode. Timeout makes it PQ-required and held until the rekey, not provisional PQ (`rv2_wire.c:298-305, 349`). |
| DR-16 | **Partial** | Per-slot state means other streams are untouched. Existing tests cover held-for-escalation (`wire_timeout_does_not_touch_other_streams`, `test_wire.c:122`), none covers a *parked* stream beside an open one. |
| DR-17 | **Partial** | Format supports keys 1-5 (`rv2_wire.h:19-24`). Sending it is **optional**: a v1 OPEN with no tail still parses (`rv2_wire.c:182`), and `server.c:600` / the existing device sender still use `rv2_wire_build_open` without a description. Not "every STREAM_OPEN, known types too". |
| DR-18 | **Pass** | uint = 11073-10101 code, otherwise text; names only (`rv2_wire.c:71-78, 133-143`). Codes are resolved by `data/mdc_codes.json`; an unknown code fails the enrolment toward PQ (`enroll_type.py:134-148`). |
| DR-19 | **Pass** | Layout `[1][id 4][init 1][type_len 1][type][desc_len 2 LE][CBOR]`, cap 512 (`rv2_wire.h:19, 43`; `rv2_wire.c:93-101, 148-153`). Length validation updated in `rv2_wire_ctl_parse` (`:177-184`). Owner confirmation (open point) not evidenced. |
| DR-20 | **Pass** | Strict reader: unknown/repeated key, wrong type, indefinite length, non-shortest int, over-length string, desc_len over cap, key 1 ≠ type all give -1 (`rv2_wire.c:116-172`); `handle_open` refuses `malformed` before the engine is called (`:262`). Tests `cbor_*`, `desc_*` in `test_unknown_type.c`. |
| DR-21 | **Pass** | `allow` only controls parking of *unknown* types (`rv2_wire.c:270`; `rv2_engine.c:212-214`); for a known type the description is parsed and then not used. Test `known_type_with_declaration_is_decided_by_the_registry_and_not_parked`. |
| DR-22 | **Pass** | OPEN is sent as a normal record plaintext through `dc_send` after Finished (`gateway.c:822-828`). Record tamper tests with the real AEAD pass (`tamper_flipped_*` in `test_hndl.c:174-184`). |
| DR-23 | **Pass** | `sha256` appears only for cache keys (`enroll_type.py:46`), registry version ids (`:119`) and file-integrity freezing (`evallib.py`, `build_answer_key.py`). Nothing is used as declaration protection. The 11073 table is a decode lookup, not protection. |
| DR-24 | **Partial** | Decoder: codes → words (`enroll_type.py:134-148`), `sanitize` (`questions.py:105-110`), sentence builder (`questions.py:84-100`). Wording differs from the template: the code produces "...in the <dept> **department of a hospital** is sending..." and can add direction/size sentences. Decoder is Python, outside the C core. |
| DR-25 | **Not implemented (optional)** | No COSE_Mac0 or installation key anywhere in `risk_v2/` or `tools/`. |
| DR-26 | **Fail** | Server-opened unknown types are never parked: `rv2_engine.c:212` requires `opener == RV2_INIT_DEVICE`, `rv2_wire.c:270` requires `peer == DEVICE`. Test `server_opened_unknown_type_is_never_parked` asserts the opposite of DR-26 (refused `type_undefined`). Fails safe, but no JEV path. |
| DR-27 | **Partial** | Engine refuses a PQ stream when a hop cannot do PQ (`rv2_engine.c:82, 116-118, 391-395`), also on the label-failed path (`label_failed_with_hop_that_cannot_pq_is_refused_never_classical`). `gateway.c:1146` sets both hops from one peer's caps ("the other hop is the relay"); two-hop behaviour for new types is not built (see DR-14). |
| DR-28 | **Partial** | Log line has tier, L, f_now, p_q, q, rho, mode, reason, policy version, registry version, entry version, and no key material (`rv2_engine.c:92-97`). **Missing:** source (`registry`/`jev`), the three labels, JEV raw answers, JEV model and question-set version. |
| DR-29 | **Pass** (mock) | `same_input_same_versions_same_decision_log` (`test_unknown_type.c`); `test_deterministic_output` (`test_enroll.py:152`). |
| DR-30 | **Pass** | `experiments/e1_known.py` over the 32 types vs `answer_key_v1.csv`: correct, false-Classical, false-PQ separate, Unsure counted apart (`E1_summary.csv`). Live result in repo (source `live`, 2026-11-01): candidate 1 = 28/29 correct, false-Classical 0/17, false-PQ 1/12, 3 Unsure. |
| DR-31 | **Partial** | `experiments/e4_churn.py` removes 10/25/50% of types in 20 seeded draws and reports the same numbers. It is one of eight experiment scripts, not one script with modes. |
| DR-32 | **Partial** | Repeat x10: `e6_determinism.py --repeats 10`. Cost: `e8_cost.py` (PQ share, JEV time per type). **Messy names not run**: the S3 set is an empty template (`sets/s3_template.csv`, `S3_README.md`), Arwa's to fill. |

**Totals (32 DRs):** Pass 15, Partial 14, Fail 1 (DR-26), Not implemented 2 (DR-10; DR-25, optional).

---

## 2. Conformance tests (CT)

| ID | Test exists? | Result |
|---|---|---|
| CT-1 | Partial | No test for `ecg-waveform-stream` that also asserts no JEV call. Related and passing: `T-14_heartbeat_keeps_flowing_during_escalation`, `known_type_with_declaration_is_decided_by_the_registry_and_not_parked`. `T-32_every_entry_opens...` (which covers ecg) **FAILS**, for the `equipment-asset-scan` reason above. |
| CT-2 | Partial | `T-14_heartbeat_keeps_flowing_during_escalation` PASS; no JEV-counter assertion. |
| CT-3 | Partial | `e2e_patient_vitals_type_is_enrolled_and_decided_pq` PASS (mock JEV), `label_ready_after_apply_pq_stream_escalates_and_opens` PASS. No `added_by`, no two-hop check. |
| CT-4 | Yes | `e2e_status_type_is_enrolled_and_decided_classical` PASS (mock). |
| CT-5 | Yes | `e2e_second_session_does_not_call_jev_again` PASS; `test_second_call_is_served_from_cache` OK. |
| CT-6 | Yes, **expectation differs** | `e2e_jev_down_stream_is_pq_required_never_classical` PASS, but it asserts PQ-required, not "refused" (DR-8). |
| CT-7 | Yes, **expectation differs** | `slow_job_is_killed_at_deadline_and_failed`, `timeout_gives_pq_never_classical`, `test_jev_timeout_is_exit_3` PASS; same difference. |
| CT-8 | Yes | `no_data_flows_before_the_label` PASS. |
| CT-9 | Missing | Only the held-for-escalation case exists (`wire_timeout_does_not_touch_other_streams`). |
| CT-10 | Partial | `test_device_text_is_sanitised_and_policy_never_reaches_jev` PASS. It does not compare against the DR-24 template, and the wording differs. |
| CT-11 | Yes | `cbor_*`, `desc_*` tests PASS. They check the parser; "engine not reached" is by construction (`rv2_wire.c:262`), not asserted. |
| CT-12 | Partial | The known-type test uses a valid declaration, not a misleading one. |
| CT-13 | Partial | AEAD tamper tests PASS (`tamper_flipped_bit_in_encrypted_stream_id_fails_authentication`, `..._tag_bit_...`); none targets a STREAM_OPEN record. |
| CT-14 | No test | Done by grep in this audit: none found (DR-23). |
| CT-15 | No test | Done by `git diff HEAD` in this audit: no handshake changes (DR-9). |
| CT-16 | No test | Done by grep in this audit: only the parking flow calls JEV (DR-13). |
| CT-17 | Missing | |
| CT-18 | Partial | `classical_label_never_lowers_a_pq_session` PASS. No test combining stream close with a later-curve policy reload. |
| CT-19 | Missing | The opposite is tested: `server_opened_unknown_type_is_never_parked`. |
| CT-20 | Yes | `label_failed_with_hop_that_cannot_pq_is_refused_never_classical` PASS. |
| CT-21 | Missing | Related: `explanation_shows_rho_decided`, `label_failed_is_logged_with_tier_unknown`. Log lacks source and JEV answers (DR-28). |
| CT-22 | Yes | `same_input_same_versions_same_decision_log` PASS. |
| CT-23 | Partial | `test_status_data_is_ephemeral_recoverable`, `test_patient_health_identifiable_is_permanent_irreversible`, `test_patient_health_alone_is_partial`, `test_aggregation_from_data_class` OK. They test the implemented mapping, which differs from the DR-6 table. |
| CT-24 | Partial | Experiments E1-E8 exist with live results; no single script with all modes; messy names not run. |
| CT-25 | Missing (optional) | DR-25 not implemented. |

---

## 3. Gaps by risk

**A. False-Classical risks (patient data sent Classical)**

1. **A wrong JEV answer becomes a permanent Classical entry.** Entries are added with no approval (DR-4) and no `added_by` marker, so they cannot be listed or rolled back as JEV-made. Every later session then decides from that entry. Live E1 shows 0/17 false-Classical on the catalogue, but that is 17 cases (upper bound 0.184 in `E1_summary.csv`). Add the `added_by` / raw-answer / version fields, and decide whether JEV-Classical entries need a confirmation (the `--h-strict` mode exists but the gateway does not use it).
2. **Renegotiation can lower the mode (DR-12 / CT-17).** The recommendation at HelloRequest comes from the v1 engine and ignores the v2 session mode (`gateway.c:1260-1266`). Add "at least the current mode" and a test.
3. **Second hop is not covered for new types (DR-14 / DR-27).** The relay has no parking path. Today an unknown type there is refused (safe), but the requirement of "PQ on both hops before data" is not demonstrated.

I found no code path where a labelling failure produces a Classical stream: every failure path ends PQ-required or refused.

**B. Handshake changes**

4. None against `HEAD`. DR-10 is not met in the other direction: the engine gives no initial-mode recommendation; the v1 engine and the negotiated mode do. Open point 3 (default when nothing is known) is still undecided.

**C. Everything else**

5. **Gateway is not wired to the labeller** (DR-2, DR-5, DR-13): unknown types park, then time out to PQ-required after 60 s. Wire `rv2_wire_pending_get` → `rv2_label_submit` → `rv2_label_poll` → `rv2_label_apply` → `rv2_wire_label_ready` into the gateway loop.
6. **DR-8 behaviour differs from the design** (PQ-required instead of refuse). Pick one and align the tests (CT-6/7) or the requirement.
7. **DR-26 fails**: server-opened unknown types are refused, not labelled.
8. **DR-28 log** misses source, labels and JEV answers/versions.
9. **DR-5 manifest effect:** a JEV-added type is refused in later sessions until the manifest is re-issued.
10. **DR-17:** descriptions are optional; no sender emits them yet.
11. DR-6 mapping differs from the stated table; DR-24 sentence wording differs; DR-25 not implemented.
12. Missing tests: CT-9, 12, 17, 19, 21, and the full-path versions of CT-1, 2, 3, 13, 18.
13. DR-31/32: one script with modes does not exist; S3 (messy names) is unfilled.
14. 5 failing tests from the `equipment-asset-scan` label (documented, waiting on Arwa).

---

## 4. Things the code does that the design does not mention

1. **Manifest exemption for parked streams** and later-session refusal until the manifest is re-issued (`rv2_engine.c:232-257`; alert `unlisted_type_enrolled`).
2. **Failed labelling → PQ-required stream with tier "unknown"**, and `reeval` keeps it PQ-required until the registry learns the type (`rv2_engine.c:382-383`).
3. **Limits:** 4 parked streams per session (`RV2_MAX_PENDING`), 5th refused `table_full`; 60 s label timeout; 5 s held timeout; one JEV job at a time, 16 queued; 32 streams per session.
4. **Only the device can describe a type**; description is ignored from the server side.
5. **New entry's `allowed_classes` = the opening device's class only** (`enroll_type.py:81`).
6. **`data_class` is not on the wire** and defaults to `telemetry`.
7. **Each enrolment forks a Python child** and rewrites and fully reloads the registry file (`rv2_label.c`, `rv2_label_apply`).
8. **On-disk JEV answer cache** keyed by device, type, sorted fields, department, question-set and model version (`enroll_type.py:44-65`).
9. `--h-strict` / `--confirm-classical`, `--audit`, and `--sign-manifest` options in `enroll_type.py` (an approval path the requirements say should not exist for the automatic flow).
10. Stream protocol version 2 (`RV2_WIRE_PROTO_VERSION`) with v1 OPENs still accepted.
11. The gateway's default registry is `medical_catalogue.json` (`gateway.c:1094`), not `registry_v0.json`.
