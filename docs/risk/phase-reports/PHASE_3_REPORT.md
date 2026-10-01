# Phase 3 Report — Flaw D: per-socket TCP_INFO instead of host-wide /proc/net/snmp

**Date:** 2026-09-20
**Branch:** `risk/redesign-risk-arch`
**Scope:** `risk_engine/` (all scoring/collection logic) + one small, isolated
`gateway.c` change (the named cross-team touch point).

---

## 1. What changed

**Files:**
- `risk_engine/include/risk_engine.h` — new `risk_anomaly_source_t` enum
  (`HOST_WIDE_DEGRADED=0` default, `PER_SOCKET=1`), `RiskDecision.anomaly_source`, new
  public `risk_register_socket(session_id, fd)`.
- `risk_engine/include/risk_internal.h` — new `SocketTcpInfo` snapshot type (decoupled
  from `<netinet/tcp.h>` so this header stays kernel-header-free); `SessionState` gets
  `registered_fd` (-1 default — 0 is a valid fd), `tcp_info_prev`, `tcp_info_seeded`,
  `score_socket_anomaly`, `anomaly_source`. `GatewayConfig` gets the six new
  `socket_w_*`/`socket_*_max` fields for the per-socket scoring function.
- `risk_engine/include/risk_collect.h` / `src/risk_collect.c` — new
  `risk_collect_socket_tcp_info(fd, out)`: `getsockopt(fd, IPPROTO_TCP, TCP_INFO, ...)`,
  reading `tcpi_total_retrans`, `tcpi_lost`, `tcpi_rtt`, `tcpi_rttvar` — all part of
  `struct tcp_info`'s original, long-stable layout (unlike `tcpi_segs_in/out`, which came
  much later and this design doesn't need — see §6). Fails safely (returns -1, logs once,
  never crashes) on a bad fd or a kernel too old to report enough of the struct.
- `risk_engine/include/risk_scores.h` / `src/risk_scores.c` — new `SocketAnomalyInputs`
  struct and `score_socket_anomaly()`, with its own PLACEHOLDER maxes/weights (distinct
  from the host-wide path's — different physical units, see §5).
- `risk_engine/include/risk_ers.h` / `src/risk_ers.c` — `ERSResult` gets
  `anomaly_source`; `compute_ers()` now reads `session->anomaly_source` (set by the
  caller before it runs) to decide whether `anomaly_score` comes from
  `session->score_socket_anomaly` or the existing `score_behavioral_anomaly(anomaly)`
  call. **`compute_ers()`'s signature is unchanged** — deliberately, since
  `risk_engine/tests/test_ers.c` calls it directly with the current 5-arg form in ten
  places, and I'm not allowed to touch test files (Phase 0/1/2's same ground rule).
- `risk_engine/src/risk_decision.c` — `component_anomaly`'s source (`anomaly_source`)
  copied into `RiskDecision`.
- `risk_engine/src/risk_session.c` — `risk_session_create()` now explicitly sets
  `registered_fd = -1` (the surrounding `memset` alone would leave it at 0, a valid fd).
- `risk_engine/src/risk_api.c` — new `update_socket_anomaly()` helper, called from
  `collect_and_compute()` right where `pkt_delta` is already available (reused as the
  per-socket path's rate denominator — no new counter needed); new
  `risk_register_socket()` public function; `risk_get_session_score()` propagates
  `anomaly_source`.
- `risk_engine/src/risk_config.c` — defaults, JSON keys, and validation
  (`socket_w_retransmit + socket_w_loss + socket_w_rtt_spike` must sum to 1.0; the three
  `*_max` fields must be `> 0`) for the six new fields.
- All three `risk_engine/config/*.json` — the six new fields added identically.
- `gateway.c` — **the one cross-team touch point:** `risk_register_socket(g->sess.session_id,
  g->conn_fd)` added right after `step2_evaluate_risk(g)` in `run_handshake()` (session_id
  doesn't exist before that call). Also extended `log_risk_score()`'s anomaly line with
  `anomaly_source`, bundled in since that log line was already being touched.
- `docs/risk/RISK_SYSTEM.md` — §4.3 rewritten (both paths, when the fallback fires), §7
  config table, §9 gateway touch points, §10 gap #9 marked fixed-with-fallback, §13
  changelog.

**No changes to:** `session-management/protocol.h` (not needed for this phase), any test
file, `compute_ers()`'s or any other existing function's signature.

## 2. Design decision worth flagging: why no `risk_register_socket(fd)` compatibility
   layer for `tcpi_segs_in/out`

The prompt's design step 2 named `tcpi_segs_in`/`tcpi_segs_out` as candidate fields and
asked for "a small compatibility layer" for kernel-version differences, since those
segment counters were added to `struct tcp_info` well after the four fields this
implementation actually reads. I didn't end up needing them: the per-socket retransmit
and loss **rates** need a denominator ("out of how many packets"), and rather than lean
on `tcpi_segs_out` (kernel-version-dependent) I reused `pkt_delta` — the same
app-level packet count `risk_report_tx()` already accumulates for tx-pattern scoring,
already gated by `anomaly_min_packet_sample`. This sidesteps the segs-availability
question entirely (fewer new concepts, one fewer kernel-compatibility surface) while
still being genuinely per-socket, per-session data — `tcpi_total_retrans` and `tcpi_lost`
are inherently per-connection already, which is the whole point of this phase. The
"small compatibility layer" the prompt asked for still exists, just narrower than
originally scoped: `risk_collect_socket_tcp_info()`'s `optlen` check against
`offsetof(tcpi_rttvar)` is the one guard needed, since that's the latest-added field this
design actually reads.

## 3. Before/after on the concrete case named in the flaw description

`risk_demo.c` Run 2 (RISK_SYSTEM.md §4.3, gap #9): unrelated loopback traffic on the same
host produced a false `anomaly=40.0` for a session that had no injected fault, because
`/proc/net/snmp`'s TCP retransmit counter is host-wide.

| | Before Phase 3 | After Phase 3 |
|---|---|---|
| Session with `risk_register_socket()` called (the live gateway, after this phase) | N/A — anomaly always host-wide | Retransmits on *other* connections on the same host never appear in this session's `tcpi_total_retrans` delta — the kernel tracks that counter per-socket already. `anomaly_source = PER_SOCKET`. The false-positive class gap #9 named is structurally gone for this session. |
| Session that never registers a socket (or a test harness constructing a bare `SessionState`) | anomaly always host-wide | Unchanged — still host-wide, but now **labeled** `anomaly_source = HOST_WIDE_DEGRADED` in `RiskDecision` and the gateway log, instead of being indistinguishable from a genuine per-socket reading |
| `fd` becomes invalid mid-session (caller closed it) | N/A | `getsockopt` returns `EBADF`, logged once, falls back to host-wide for that cycle — does not crash, does not silently zero the anomaly score |

I did not hand-compute a full numeric trace for this phase the way Phases 1-2 did,
because the interesting behavior here is structural (which measurement source is used,
and that it degrades safely) rather than a formula whose output changed for a fixed
input — `score_socket_anomaly()`'s arithmetic is a direct analogue of
`score_behavioral_anomaly()`'s and was checked by inspection against the same
weight-sum/clamp invariants Phase 1's config validation already enforces.

## 4. Cross-team touch point

**One, exactly as the prompt anticipated:** `gateway.c` must call
`risk_register_socket()` right after `accept()`/`connect()`. In this codebase,
`session_id` isn't generated until `step2_evaluate_risk()` runs (inside
`run_handshake()`, well after `accept()` at the top of `main()`), so the call is placed
immediately after that, in `run_handshake()` — the earliest point both `session_id` and
`conn_fd` are simultaneously valid. Single line, isolated to that one call site plus the
already-touched `log_risk_score()`.

## 5. Doc updates made

`docs/risk/RISK_SYSTEM.md` §4.3 (full rewrite: both paths, fallback trigger conditions),
§7 (six new config fields), §9 (new `risk_register_socket()` row), §10 (gap #9 marked
fixed-with-fallback, not deleted — the fallback path is still exactly the old flaw for
any session that doesn't register), §13 changelog.

## 6. Open questions / things found

- `tcpi_lost` (RFC 3517 loss estimate) is this design's stand-in for "loss rate," as a
  closer per-connection analogue to the host-wide path's `drop_rate` than anything else
  `TCP_INFO` exposes directly. This is an interpretive choice, not a direct
  field-for-field port — worth a second look once real traffic is available to check
  whether `tcpi_lost` actually correlates with the kind of loss `drop_rate` was meant to
  catch.
- The per-socket weights/maxes (§7) are placeholders chosen to mirror the host-wide
  path's relative emphasis (retransmit weighted highest), not fit to data — same caveat
  as every other Phase 1/2 placeholder.
- Confirmed by reading `risk_engine/Makefile`/`CMakeLists.txt`: `risk_collect.c` (which
  now includes `<sys/socket.h>`, `<netinet/in.h>`, `<netinet/tcp.h>`) is already
  Linux-only per its existing `/proc` code and its own header's REVIEW LATER note
  ("verified on Ubuntu x86-64; confirm on Zynq ARM") — this phase adds no new
  cross-platform constraint beyond what already existed.
- `risk_session_close()` doesn't need an explicit "drop the fd reference" line: it already
  calls `risk_session_delete()`, which `memset`s the whole slot to 0, and
  `risk_session_create()` explicitly re-sets `registered_fd = -1` for the next occupant of
  that slot — the existing delete+create pattern already satisfies "drops the reference,
  never closes it" without a new line of code.

---

**STOP gate — awaiting review before starting Phase 4 (DSS port + t=0 policy floor +
application packet tracing — the largest remaining phase).**
