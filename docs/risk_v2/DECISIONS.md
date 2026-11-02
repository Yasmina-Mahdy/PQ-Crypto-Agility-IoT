# Decisions, open questions, conflicts

## Conflicts with the repo
- 2026-10-29: prompt names `RISK_SYSTEM.md` as a root file; it lives at `docs/risk/RISK_SYSTEM.md`. Archived to `docs/risk_v1_archive/RISK_SYSTEM.md` and hashed at its real path. Decides: owner (informational).
- 2026-10-29: prompt says match the repo's language standard if it differs. Repo is `gnu11`; v2 core uses strict `c11` (portability, NFR-9), which is a subset-compatible choice. Deviation recorded. Decides: owner.
- 2026-10-29: working tree already had `CLAUDE_CODE_RISK_REDESIGN_PROMPT.md` deleted and `.DS_Store` modified before Phase 0; not touched by me.

## Deviations / choices in Phase 0
- 2026-10-29: `REQUIREMENTS.md` also carries the acceptance tests (section 8) and coverage/rejection/profile/API items (sections 9.2-9.4, 4 Phase 4) as IDs `T-*`, `COV-*`, `REJ-1`, `PROF-1`, `API-1`, so every STATUS row has requirement wording. T-9 is tracked in Phase 2 (needs the registry); the rest of T-1..T-13 in Phase 1. Decides: owner.
- 2026-10-29: `MANIFEST.sha256` also covers root `risk_demo.c` and `risk_attack_sim.c` (originals only; not copied into the archive).
- 2026-10-29: Archive files are `chmod a-w`.

## Open questions (conservative default in brackets)
- D-1 Stream-open message and stream-tagged records need session-management agreement (blocks Phase 5 wire work). [no protocol edits]
- D-2 Sign-off of q and horizon years. [PLACEHOLDER]
- D-3 Arrival-curve source other than 10 and 15 years. [PLACEHOLDER]
- D-4 Peer cannot do PQ. [refuse]
- D-5 Wear rekey on PQ sessions: derive only vs fresh exchange. [derive only; policy flag `wear_rekey_fresh_exchange=false`]
- D-6 Device allow-list source. [registry + manifest]
- D-7 Calendar tick frequency. [24 h]
- D-8 Same type opened twice. [one stream per instance, same type]
- D-9 Meaning of "JEV". [unknown; nothing built]
- D-10 Who plays data owner for registry label sign-off. [open; catalogue marked PROPOSED]
- D-11 Literature facts (NIST IR 8547, CSWP 39, Babbush et al. 2026, Mosca 2018, FIPS 203, RFC 8446 s5.5, SP 800-38D). [UNVERIFIED]
- Q-1 Should `git tag risk-v1-final` be run before any commit of Phase 0 files? [owner runs it; not done by tooling]
- Q-2 `risk_engine/librisk.a` is a tracked binary; archived as-is. [no action]

## Phase 1 / Phase 2 decisions
- 2026-10-29 (Phase 1): unit tests use frozen policy copies under `tests/risk_v2/fixtures/` (`policy_acceptance.json` = placeholder policy) so editing `config/policy.json` never breaks math tests; coverage against the live policy comes via `expected_modes.json` (Phase 2). Decides: owner.
- 2026-10-29 (Phase 1): policy loader rejects unknown top-level fields unless they start with `_` (typo protection); duplicate JSON keys rejected. Decides: owner.
- 2026-10-29 (Phase 1): T-12 is split: core flips (early/late curve) done; no-downgrade needs the engine (Phase 3), row stays In progress.
- 2026-10-29 (Phase 1): `now` = (clock days - epoch days) / 365.25. Fixed clock at 2031-10-29 is 4.9993 years, not exactly 5; year-exact tests pass years directly.
- 2026-10-29 (Phase 2): rejection precedence for a stream open is undefined > withdrawn > not_in_manifest > class_not_allowed > wrong_initiator (the spec lists manifest first; an undefined type is the more fundamental reason). Decides: owner.
- 2026-10-29 (Phase 2): manifest membership is checked only for device-opened streams; server-opened streams (e.g. firmware push) are checked against registry, class and initiator only. Decides: owner.
- 2026-10-29 (Phase 2): "label_rationale mentions the reason" is implemented as: text contains "because" or "reason" (case-insensitive). Applies to permanent/irreversible entries with contains_patient_identifiers=false. Decides: owner.
- 2026-10-29 (Phase 2): manifest signed bytes = `rv2-manifest-v1` canonical text of all fields except `signature` (see rv2_manifest_signed_bytes). Manifests with unknown fields (e.g. labels) are rejected. A mismatch between manifest `registry_version` and the active registry is NOT checked (open question Q-3). Decides: owner.
- 2026-10-29 (Phase 2): `optional/manifest_verify_cryptoapi.c` (Ed25519 via crypto_api.h `verify`) is syntax-checked only (`make -C risk_v2 check-adapter`); it is not linked or run because libsodium is not built here. Single issuer key; no key-per-issuer map.
- 2026-10-29 (Phase 2): registry holder swap is single-threaded; a refcount for concurrent readers arrives with the engine (Phase 3).
- Q-3 Should a manifest whose `registry_version` differs from the active registry be rejected, warned, or ignored? [ignored]
- Q-4 Alert events are returned as an `alert` flag at lookup level; the alert sink/log is Phase 3 (FR-15).

## Phase 3 decisions
- 2026-10-30 (Phase 3) CONFLICT in the prompt's own data: profile 9.4 "Sequencer" opens `qc-calibration-result`, but catalogue 9.1 allows that type only for `lab-analyzer, point-of-care`. I added `sequencer` to its `allowed_classes` so the profile can run; expected modes are unaffected. Owner/data owner must confirm (alternative: change the profile). Decides: owner.
- 2026-10-30 (Phase 3): the engine DECIDES, the gateway EXECUTES. `rv2_open_stream` returns `escalate` to exactly one caller and marks the session "escalating"; the gateway runs the key exchange and calls `rv2_escalation_done(ok)`. Until then PQ streams have `data_allowed=0`; concurrent PQ opens return `none` with `data_allowed=0`. The IF-4 callback wrapper is Phase 4.
- 2026-10-30 (Phase 3): one engine mutex held only for short pure computation (lookup, evaluation, bookkeeping); never held across an escalation. Spec says "state per session"; per-session locks were not needed to meet the stress test (8 threads, ~280k ops/s on the dev laptop) and add lifetime complexity. `ponytail: per-session locks if contention is measured`. Decides: owner.
- 2026-10-30 (Phase 3): re-evaluation (tick/reload) logs only decisions that change a stream's mode, not every unchanged stream every day. Stream mode, like session mode, only rises. Streams of a withdrawn/removed type keep their last evaluation.
- 2026-10-30 (Phase 3): tick/reload return events (`ESCALATE`, `STREAM_CLOSED`) for the gateway to act on; if a re-evaluation needs PQ but a hop cannot do it, the stream is closed with alert `peer_cannot_pq` (FR-12) rather than silently continuing in Classical.
- 2026-10-30 (Phase 3): `rv2_tick` does not self-schedule; the host calls it every `calendar_tick_hours`.
- 2026-10-30 (Phase 3): NFR-6 "undecided" engine (policy or registry missing/invalid at start): every stream is PQ-required, tier logged as `unknown`, refused (`peer_cannot_pq`) if PQ is unavailable. A bad reload on a running engine is not "undecided": old files stay active.
- 2026-10-30 (Phase 3): process note: while sanity-checking I accidentally ran `git checkout --` with no pathspec. It is a no-op (branch and working tree verified unchanged) but it is a command your rules forbid; flagging it for honesty.

## Phase 4 decisions
- 2026-10-30 (Phase 4): IF-4 callback is optional (`rv2_engine_cfg.escalate`). With it, `rv2_open_stream` runs the callback outside the engine lock and returns `ESCALATE` meaning "already escalated, data allowed"; on failure it returns `REFUSE/escalation_failed`. Without it, the gateway calls `rv2_escalation_done` itself (Phase 3 model). Same for tick/reload events (`handled=1`). Decides: owner/session-management owners when Phase 5 wiring starts.
- 2026-10-30 (Phase 4): new optional policy field `wear.request_fraction` (PLACEHOLDER, default 0.9, in (0,1]); the wear manager requests a rekey at that fraction of either limit. Unknown `wear.*` keys are rejected. Limits stay the old v1 placeholders (2^32 bytes, 2^20 records). Decides: owner (D-2).
- 2026-10-30 (Phase 4): wear counters are per session (one key per session for now), not per direction. `ponytail: per-direction counters if the gateway keeps separate keys per direction.`
- 2026-10-30 (Phase 4): D-5 stays open: `wear_rekey_fresh_exchange=false` (derive only). The manager only reports the flag in `rv2_wear_report.fresh_exchange`; it never changes a mode.
- 2026-10-30 (Phase 4): tick/reload re-evaluation skips a session whose possible events do not fit in the caller's array and logs `reeval_truncated`; it is retried next tick, so escalations are never silently lost.
- 2026-10-30 (Phase 4): build now tracks header changes (stale test binaries caused a false "flaky" result in Phase 3).

## Phase 5 (step 1, proposal only)
- 2026-10-30 (Phase 5): wrote `PROTOCOL_PROPOSAL.md` after reading `protocol.h`, `data_channel.h`, `gateway.c`, `server.c`, `Crypto` headers. No other team's file was edited. Findings that affect scope: (1) the repo already has a live rekey flow that changes KEM mode, so escalation reuses it; (2) `gateway.c` handles one peer per process, so FR-10 on the wire needs a relay that does not exist; (3) the project brief says device-side changes are out of scope but IF-9 needs devices to announce stream types (Q1). Decides: owner + session-management/gateway owners (D-1).
- Open questions Q1-Q6 are listed in section 6 of the proposal.

## Phase 5a decisions (implemented per the owner's approval message)
- 2026-10-30: the "revised (lite)" proposal was not in the repo; implemented from the approval message and described in `PROTOCOL_5A.md`. Please check it matches. Decides: owner.
- 2026-10-30: stream id lives in the encrypted record plaintext (not in AD, no new frame type, no capability bit, no key-derivation change). Consequence: v1 and RISK_V2 builds cannot interoperate, and FR-9's "AND old context" binding is not implemented. Decides: owner.
- 2026-10-30: STOPPED ON: (a) device side - `client.c` has no data path and no device firmware with a record layer exists here; the device role over `--l2` is `server.c`, which was done instead; (b) live peer-certificate binding of the manifest needs a read-only hook inside handshake step 10 (off-limits) - serial comes from `--risk-v2-cert-serial` meanwhile. Decides: device owner / gateway owner.
- 2026-10-30: failure rule = close the session and send nothing more (keys may be mid-switch). Held-stream timeout 5 s, table cap 32, unopened-stream drop limit 256: PLACEHOLDERs.
- 2026-10-30: escalation keeps the signature mode (no certificate change); reason byte 0x03 in `MSG_REKEY_REQUEST` ("stream escalation").
- 2026-10-30: FOUND, NOT FIXED: `server.c` at HEAD (merge `7da712c`) does not compile: stray lines `if (argc > 1) host = argv[1]; if (argc > 2) port = atoi(argv[2]);` in `run_session`, and the `oqs_sha3_hw_install` block probably belongs in `main`. Owner of server.c should fix. The default-identity proof removes those two lines in a scratch copy of BOTH sides.
- 2026-10-30: the crypto-backed tests are separate (`make -C risk_v2 test-crypto`, need libsodium + liboqs); `run_all_tests.sh` runs them when available and says SKIP otherwise.
- 2026-10-30: risk_v2 now builds with `-D_POSIX_C_SOURCE=200809L` and `<strings.h>` so strict `-std=c11` also works with glibc; NOT verified on Linux.

## Phase 5b decisions (relay)
- 2026-10-30: `gateway.c` runs ONE peer per process (it dials, or accepts one TCP/L2 peer). A real relay needs two sessions in one process. That is a structural change to the gateway, not an addition, so it was NOT done; STOPPED ON IT (RELAY-1). Instead `rv2_relay` (risk_v2/src/wire/rv2_relay.c) implements the relay logic without sockets so the gateway owner can wire it to two connections. Decides: gateway owner.
- 2026-10-30: one engine session covers both hops. Each stream is decided once; if it needs PQ, BOTH hops are escalated (per-hop callback, sync or async) before the OPEN is forwarded; any hop failure closes the whole session (T-24 rule). ACCEPT reaches the opener only after the other hop's peer accepts; the peer's REFUSE reason is passed back.
- 2026-10-30: belt check on every data record: dropped unless the stream is open on both hops, the engine allows it, and (if the engine session is PQ) both hops really run PQ. Counted as `violations`. Never forwarded in Classical for a PQ stream.
- 2026-10-30: same wire format and reason codes as 5a on both hops; stream ids are kept the same on both hops (device-opened top bit clear, server-opened set). A mismatch is refused. PLACEHOLDER limits reused (cap 32, 5 s timeout, 256 drops).
- Not verified: only mock peers; no real connections, no Linux build.

## Phase 6 decisions
- 2026-10-30: the replay population mix (counts per device profile) and records per stream are PLACEHOLDERs, not hospital data; the replayer reads profiles from `tests/risk_v2/device_profiles.json`. Decides: owner (a real trace would replace them).
- 2026-10-30: the evaluation reports only what is measured: key-exchange CPU time and payload bytes (public key + ciphertext), 4 bytes of stream id per record, and latency without network. Certificates, rekey request/ack messages and network round trips are NOT counted.
- 2026-10-30: the replayer uses the test engine harness (stub manifest verifier) because manifest signing is not what is evaluated; it uses the live PLACEHOLDER policy and the real catalogue.
- 2026-10-30: NFR-9: replaced POSIX `strncasecmp` in the registry loader with a `tolower` loop so the core is strict ISO C11. Behaviour unchanged (all tests pass). Linux build still untested.
- 2026-10-30: T-32 finding recorded as expected behaviour: server-opened streams are not checked against the device manifest (the manifest lists device-opened types only), so `type_not_in_manifest` applies to device-opened streams.

## Hybrid approach (2026-11-01 / 2026-11-02): JEV labels new types, the registry and rho decide
Source: `CLAUDE_CODE_BRIEF.md` and `PLAN.md` (now in `docs/risk_v2/design/`). Rule for every file: JEV classifies the data; the registry and rho decide the mode.

| # | Decision | Answer | Status |
|---|---|---|---|
| 1 | Approach | Hybrid: registry + rho decides every stream; JEV labels new types | decided (brief) |
| 2 | Meaning of "JEV" (closes D-9) | The Open-Jev-9B labeller described in `JEV_ONBOARDING.md` | decided (brief) |
| 3 | Who signs registry labels in the prototype (closes D-10 for the prototype) | Arwa as stand-in data owner (`approved_by: Arwa (stand-in)`); the shipped catalogue stays "PROPOSED" until she signs `registry_v1.json` | decided; signing pending |
| 4 | Policy for every candidate | v2 `policy.json` (literature-fit curve, optimistic reading, q = 0.5/0.2/0.05); Z = 15 / margin 5 only in sensitivity runs | decided |
| 5 | Migration time y | 0 for main results; 2 and 5 in sensitivity runs (E7) | decided |
| 6 | Unknown type at stream open (changes FR-2) | Not refused when it carries a description: held, labelled, rho decides; no valid entry in time means PQ-required, never Classical | decided; implemented as Phase 7 (`PHASE_7_PROPOSAL.md`), awaiting review |
| 7 | Human check on JEV labels | No (H-trust is the design); H-strict exists only as an evaluation comparison | decided |
| 8 | What "PQ" means (pure ML-KEM-768 or hybrid X25519 + ML-KEM-768) | not decided | **OPEN** (ask the gateway owner) |
| 9 | Second labeller | Done: a second person labelled the 32 types blind; 32 of 32 agree (kappa = 1.0) | done |

Still open and not guessed: final labels for the 3 Unsure types (patient-location, infection-contact-proximity, consent-preference-update); every label change in Phase 2 (7 disagreements in `phase-reports/WP2_DISAGREEMENTS.md`).

### Implementation choices made without asking (review these)
- 2026-11-02: Phase 7 was implemented ahead of sign-off because the work was requested overnight; see `PHASE_7_PROPOSAL.md` section 8 for the questions it leaves open. Nothing is committed.
- 2026-11-02: The suite is run from an LF copy (`tools/risk_v2/wsl_run_all.sh`) because `core.autocrlf=true` gives the Windows checkout CRLF files, which breaks `bad_policy_bad_epoch` and the v1 hash checks.
- 2026-11-02: `test_coverage.c:102` got braces so gcc 13 `-Werror` accepts it (same behaviour; clang already did).
- 2026-11-02: `registry_v0.json` is a byte copy of `medical_catalogue.json` at git HEAD (version `2026-10-29-proposed`); it is read-only and never edited. `answer_key_v1.csv` is generated from `label_session_types_filled.md` without changing a label; its SHA-256 is in `tools/risk_v2/jev/data/answer_key_v1.sha256`.
- 2026-11-02: The mapping from JEV answers to labels (`mapping.py`, version `map-1`) is a proposal by Claude, written before any real JEV run. It is NOT yet tuned on S0 or frozen; tuning on S0 and `freeze_hashes.py` come first (`RUN_TOMORROW.md`).
- 2026-11-02: Pending streams per session capped at 4; label timeout default 60 s (placeholder); one labelling job at a time; exit code 5 (type already exists) treated as success.
- 2026-11-02: `verify_v1_untouched.sh` fails 3 checks that predate this work (`risk_engine/config/risk_config.json`, `risk_engine/include/risk_internal.h` changed by other teams' commits after the archive; `librisk.a` missing from the archive). Not touched; the owner must re-baseline the archive or accept the difference.
- 2026-11-02: The 5 failing tests (`catalogue_expected_modes_match_policy`, `COV-5`, `COV-6`, `T-32_every_entry_opens_...`, `T-31_classical_only_population...`) all come from `equipment-asset-scan` (rho 1.082, now PQ). They are left failing on purpose and STATUS marks them In progress; regenerate expectations only after Phase 2 settles that label.

## Stream declaration encoder/decoder (spec agreed with Arwa 2026-10-31; implemented 2026-11-01)
The declaration of an OPEN is now a CBOR map (RFC 8949) after the type, `[desc_len 2 LE][map]`, replacing the earlier length-prefixed text format. Handshake untouched; it travels only inside the encrypted records after Finished. Encoder: `rv2_wire_build_open_desc`; decoder: `rv2_wire_ctl_parse`; both in `risk_v2/src/wire/rv2_wire.c`.

| Point | What was done | Differs from the spec? |
|---|---|---|
| CBOR library | A small in-house encoder/decoder for the subset used (definite map/array/uint/text), canonical on write, strict on read. No third-party library was added: none is vendored, ISO C11 portable-core rules apply, and the subset is about 100 lines. TinyCBOR or QCBOR can replace it behind the same two functions. | spec says "pick a library": open |
| Strictness | Rejects unknown or repeated keys (keys must be 1,2,3,4[,5] in order), wrong types, indefinite lengths, tags, floats, non-shortest integers, 64-bit integers, trailing bytes, desc_len 0 or over 512 or not equal to the rest of the OPEN, and key 1 different from the OPEN type. All give `malformed`. | as spec |
| 11073 codes | A uint is accepted and carried as the token `mdc:<n>`; the gateway turns it into words in `enroll_type.py` through `tools/risk_v2/jev/data/mdc_codes.json`. **That table is empty on purpose**: the codes must be copied from the licensed standard, not written from memory. A code missing from the table fails the enrolment (exit 2) and the stream is PQ-required. | as spec; table needs filling |
| Always sent | The device may send the declaration for every stream; for a type the registry knows it is parsed and ignored (`known_type_with_declaration_is_decided_by_the_registry_and_not_parked`). The device-side sender is another team's code; only the builder is provided. | as spec |
| Direction (key 5) | Decoded and kept (`has_direction`, `direction`); not used by the labeller yet. | as spec |
| data_class | The spec has no data class; the registry entry needs one. The decoder sets `telemetry` (aggregation recurring, the conservative reading) and `enroll_type.py --data-class` now defaults to it. This is a Claude assumption: confirm, or add a data class to the declaration. | **assumption** |
| JEV down or timeout | Superseded 2026-11-02 (see "v2 becomes the only risk engine"): the stream is held and the request retried until JEV answers; an unusable answer refuses it. | decided by the owner |
| Optional COSE_Mac0 | Not implemented (the spec marks it optional). | open |
| Two-hop relay | Still refuses an unknown OPEN. | open |
| WIRE-2 | The exact-length rule now accepts the declaration tail (UNK-5); v1 OPENs are unchanged. Confirm with the stream-layer owner that extending OPEN is allowed. | open |

## v2 becomes the only risk engine (2026-11-02, decided by the owner in conversation)
| # | Decision | What was done |
|---|---|---|
| 1 | The hybrid model is the risk engine of the system; v1 is removed | `risk_engine/`, `test_risk.c`, `risk_demo.c`, `risk_attack_sim.c`, `test_realnet.c`, `scripts/live_demo.sh`, `docs/risk/` removed from the tree and archived in `docs/risk_v1_archive/` (refreshed from the live files first). `verify_v1_untouched.sh` and `prove_default_identical.sh` deleted: v1 no longer exists and the default build now changes on purpose. |
| 2 | Stream layer always on between `gateway.c` and `server.c` | no `-DRISK_V2`; the hello's sender advertises `WIRE_CAP_STREAMS` (0x80 in `supported_kem`, `protocol.h`); the gateway runs the stream layer only with such a peer. Old binaries do not interoperate with new ones. |
| 3 | Device hops: "anything in the registry goes through rho; the session takes the highest stream risk" | a peer without the stream layer (device firmware) gets the highest mode over every stream type in its signed manifest; stream-layer peers are decided stream by stream and escalated live. |
| 4 | The agreed "undefined" signal triggers JEV | a device opens the reserved type `undefined` with the CBOR declaration (key 1 = proposed name). Only that parks a stream for labelling; any other unknown name is refused `type_undefined`. A proposed name the registry already knows is decided by rho at once (manifest exemption, alert). |
| 5 | JEV down: refuse to establish the stream until JEV is up, queue the request | the stream stays parked (no ACCEPT, no data) and is resubmitted every `--jev-retry` s; default label timeout 0 = wait; optional `--label-timeout` refuses with `label_unavailable`. JEV answered but unusable (`enroll_type.py` exit 6, invalid registry) refuses with `label_failed`. Replaces "PQ-required on failure". |
| 6 | Manifest binding | by certificate name (`device_id` == the name the CA-issued certificate proved), because each node has two certificates (Classical and PQ) with different serials. Claude's choice; a serial binding would need the manifest to list both. |
| 7 | "PQ" for a session | ML-KEM-768; the signature follows when the peer offers ML-DSA (so a PQ-KEM-only device is accepted with PQ KEM + Ed25519; before, KEM and SIG were one decision and it was rejected). Claude's choice; "pure vs hybrid PQ" is still open. |
| 8 | JEV down: both branches of the owner's diagram (2026-11-02) | `--jev-down queue` (default: refuse the stream with `label_unavailable`, keep the labelling job queued so the registry learns the type when JEV is back), `--jev-down pq` (PQ for now: the stream is PQ-required and accepted, job queued), `--jev-down hold` (the earlier behaviour: parked, retried). Tested in `make test-risk-e2e` B1-B3. |
