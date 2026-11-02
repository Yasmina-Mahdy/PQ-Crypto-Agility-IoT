# Phase 7: unknown stream type at open, labelled by JEV at enrolment

> **Update 2026-11-02 (owner's decisions, implemented):** only the reserved type `undefined` (with the declaration, key 1 = proposed name) triggers labelling; an unknown *name* is refused as before. JEV down no longer gives PQ-required: the stream stays parked with no data and the request is retried until JEV answers; an unusable answer refuses the stream. The gateway now runs the labeller in its loop. See `GATEWAY_INTEGRATION.md` and `DECISIONS.md`; sections 1, 4, 5 and 7 below describe the earlier behaviour on these two points.

Written 2026-11-02. Status: **implemented and tested, but written ahead of your sign-off** (the brief said "propose, then implement after approval"; you asked for everything finished overnight). Everything is additive and nothing is committed, so you can review and revert it as one change. Read section 8 first.

Rule for every file: **JEV classifies the data; the registry and rho decide the mode.**

## 1. What changes for a device and for the gateway

A device opening a stream type the registry does not know used to be refused (FR-2). Now, if it sends a short description with the OPEN, the gateway **parks** the stream (no ACCEPT, no data), asks a labelling service for registry labels, adds the type with `rv2_reload`, and **rho decides** as for any known type. If the labelling does not finish in time or fails in any way, the stream is **PQ-required** (never Classical). An OPEN without a description for an unknown type is refused exactly as before.

```
device OPEN(type, description) ──► rv2_wire ──► rv2_open_stream_ex(allow_pending)
                                      │               │ type undefined → PENDING_LABEL (data_allowed 0, alert)
                                      ▼               ▼
                        rv2_wire_pending (id, type, facts, device class)
                                      │  gateway loop hands it to the adapter
                                      ▼
            rv2_label_submit ──► enroll_type.py (child process, argv only) ──► JEV service (GPU PC)
                                      │ new registry file, validated by the v2 loader
                                      ▼
            rv2_label_poll ─► rv2_label_apply (rv2_reload) ─► rv2_wire_label_ready ─► rho decides: escalate / accept
                    any error, kill on timeout, invalid file ─► rv2_wire_label_failed ─► PQ-required
```

## 2. Wire format (stream protocol version 2)

OPEN keeps its layout. After the type, an optional description is allowed:

```
OPEN [1][stream_id 4][initiator 1][type_len 1][type]                                   <- version 1, unchanged
     + [dev_len 1][device][dc_len 1][data_class][n_fields 1]{[f_len 1][field]}*[dep_len 1][department]   <- optional
```
Strict: lengths must match exactly, 1..8 fields, each string 1..40 bytes of `[A-Za-z0-9 _-/&]`, at most 240 description bytes. Trailing bytes that are not a valid description make the whole OPEN malformed. `RV2_WIRE_PROTO_VERSION` is 2. A version-1 OPEN still parses. There is no negotiation (as today, a v1 and a v2 build are not meant to interoperate in a mixed fleet; a v2 gateway accepts v1 devices, a v1 gateway would reject a described OPEN as malformed). The description is advisory: it is used only when the type is unknown.

## 3. Engine (`rv2_engine.h`, additive)

| Function | Meaning |
|---|---|
| `rv2_open_stream_ex(..., allow_pending, res)` | Like `rv2_open_stream`. With `allow_pending` and a **device-opened** type undefined in the registry: action `RV2_ACT_PENDING_LABEL`, `data_allowed = 0`, alert `unknown_type_pending`. At most `RV2_MAX_PENDING` (4) per session; beyond that, refused as `type_undefined`. `rv2_open_stream` is unchanged (passes 0). |
| `rv2_resolve_pending(...)` | The registry now knows the type: decide normally. Manifest check skipped **only here**; class and initiator still checked. Alert `unlisted_type_enrolled` (the manifest should be re-issued). -2 if still unknown. |
| `rv2_fail_pending(...)` | Labelling failed: the stream is PQ-required, tier `unknown`, reason `label_failed`; escalates if the session is Classical; refused only if a hop cannot do PQ. |
| `rv2_session_device_class(...)` | The device class a new entry's `allowed_classes` must contain. |

The engine stays pure: it never calls JEV, a file tool or the network. Re-evaluation (tick, reload) keeps an unlabelled stream PQ until the registry learns the type, then rho takes over (the stream mode only rises).

## 4. Wire layer (`rv2_wire.h`)
Slot state 3 = parked. `rv2_wire_pending_count/get` expose parked streams to the adapter loop; `rv2_wire_label_ready` / `rv2_wire_label_failed` finish them; `rv2_wire_poll` fails a parked stream after `label_timeout_ms` (default `RV2_WIRE_LABEL_TIMEOUT_MS` = 60 s, settable with `rv2_wire_set_timeouts`; the 5 s held-stream timeout is unchanged and still applies to streams waiting for an escalation). `rv2_relay` (two-hop) is **not** changed: it still refuses an unknown OPEN (LABEL-4, later).

## 5. Adapter (`rv2_label.h`, `src/adapters/rv2_label.c`, POSIX)
Runs `enroll_type.py` as a child with an argv array (no shell). One job at a time; each job starts from the latest **applied** registry, so two enrolments can never overwrite each other. A job past `timeout_ms` is killed and reported failed. Exit code 5 (type already exists) is success with the current registry. A job that exits 0 but wrote an invalid file fails at `rv2_label_apply` (the reload validates; the old registry stays active). The JEV link is the local HTTP service on the GPU PC (`JEV_URL`); no token handling is implemented (see section 8).

## 6. Enrolment tool (`tools/risk_v2/jev/enroll_type.py`, `mapping.py`)
4 facts + data class + device class + initiator, JEV answers, mapping, a complete entry (`approved_by: "JEV v2.1 / Open-Jev-9B"`, `review_by` one year on, rationale containing "because" and JEV's top candidate), validated by the Python mirror and by the real v2 loader (`rv2_registry_report`). Never edits an existing entry (exit 5). JEV error or invalid output: nothing written (exit 3). `--h-strict` stops before writing if the entry would be Classical (exit 4) unless the data owner passes `--confirm-classical` (evaluation comparison only). `--audit` reports where JEV's labels would change the decision for approved entries and never writes a registry. Answers are cached by device, type, sorted fields, department, question-set version and model version; raw answers are kept. `--sign-manifest` signs a manifest with `rv2_manifest_tool` **after** the registry file is written.

Mapping (`mapping.py`, frozen after tuning on S0):
- horizon level = the highest level L with P(level ≥ L) ≥ 0.5 over the summed candidate probabilities; then backup rules can only raise it: free-form content → ≥ long-term; lifelong-sensitive → permanent; patient health about an identifiable/linkable individual → permanent; any patient-health content → ≥ long-term;
- reversibility: lifelong-sensitive, or patient health + identifier/link → irreversible; patient health alone → partial; else recoverable;
- aggregation from the declared data class: waveform, telemetry, numeric → recurring; else one-off.

## 7. Invariants and the tests that prove them
No data before the decision (`no_data_flows_before_the_label`); JEV down, timeout, invalid output → PQ, never Classical (`label_failed_*`, `label_timeout_*`, `jev_down_gives_pq_never_classical`, `invalid_output_gives_pq_never_classical`, `e2e_jev_down_*`); nothing lowers a mode (`classical_label_never_lowers_a_pq_session`, `existing_type_is_never_edited`); known-but-not-in-manifest still refused; second session does not call JEV again; policy values never in the text sent to JEV (`device_text_is_sanitised_and_policy_never_reaches_jev`); device text sanitised (`desc_bad_charset_rejected`, `argv_is_passed_as_separate_arguments_no_shell`); determinism (`same_input_same_versions_same_decision_log`).

## 8. What you need to decide or check
1. **Approve or reject the whole Phase 7 change.** It touches `risk_v2/include/rv2_engine.h`, `rv2_wire.h`, `src/engine/rv2_engine.c`, `src/wire/rv2_wire.c` and adds `rv2_label.h`, `src/adapters/rv2_label.c`. Nothing in other teams' files, nothing in v1. `RV2_WIRE_CTL_MAX` grew from 74 to 314 bytes, so `rv2_wire` and `rv2_relay` structs are bigger.
2. **Label timeout.** 60 s is a guess for the JEV warm-up on the GPU PC; measure it tomorrow (E8) and set it.
3. **Second device of the same class** opening the same newly enrolled type is refused as `type_not_in_manifest` until its manifest is re-issued (this is the plan's rule, with an alert). Do you want the first device only, or a smoother path (e.g. allow any device whose class is in the entry's `allowed_classes`)?
4. **Squatting.** Because entries are never edited and the first label sticks, a device can enrol a name with a weak label first (S4 attack A12). Who may widen `allowed_classes`, or replace a JEV label, is governance, not code.
5. **No rate limit** per device or globally beyond 4 parked streams per session and one job at a time.
6. **JEV link authentication.** The service is on loopback or a trusted link; no token is sent. If the JEV machine is remote, add a token via the environment (never in a file).
7. **What "PQ" means** (pure ML-KEM-768 or hybrid X25519 + ML-KEM-768) is still open and does not affect this change.
8. **Relay** (two-hop) unknown-type handling is not done.
9. Not run on a real gateway: `gateway_v2` / `server_v2` were never built (RELAY-1, WIRE-6 are other owners' work). Phase 7 is proven at module level plus the end-to-end test with the real tool and the **mock** Jev server.

## Update 2026-11-01: the declaration is now CBOR
The text-format description in this proposal was replaced by the agreed encoder/decoder spec: a CBOR map (RFC 8949) after the type, `[desc_len 2 LE][map]`, keys 1 stream_type, 2 device_type, 3 fields, 4 department, 5 direction. See `DECISIONS.md` ("Stream declaration encoder/decoder") for the format, strictness rules and the three points that differ from or go beyond the spec (in-house CBOR subset, `data_class` default `telemetry`, JEV-down gives PQ-required instead of refuse). Everything else in this proposal still applies.
