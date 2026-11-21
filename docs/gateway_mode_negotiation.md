# Gateway mode negotiation policy

Applies to `gateway.c` (helper: `session-management/gateway_negotiate.h`).

## Policy
- The risk engine's recommendation decides the KEM and SIG mode, and **a recommended mode is
  mandatory**. The risk engine returns one 0/1 mode and has no "preferred" vs "required" notion,
  so a PQ recommendation is always treated as required.
- The Gateway proposes exactly the recommended mode if the peer offered it in its GatewayHello
  (`supported_kem` / `supported_sig`). It never proposes more than the recommendation, and never
  falls back to a weaker mode.
- If the peer did not offer the required mode, the session is **rejected**: no ServerHello is
  sent, the session is closed, and the reason is logged (peer identity, recommended modes, the
  peer's capabilities). A `MSG_ERROR {code, message}` is sent best-effort first. (A peer never
  starts a rekey: any peer `MSG_REKEY_REQUEST` is refused with `MSG_REKEY_ACK accepted=0`.)
- The peer's offered capabilities are kept for the whole session (`peer_kem_caps`,
  `peer_sig_caps`) and refreshed by each renegotiation's hello.
- It applies at every place a recommendation is applied: the initial handshake, renegotiation,
  and the Gateway's rekey (all through `negotiate_modes()` in `gateway.c`).
- The peer's `ConfirmMode` must equal the modes the Gateway proposed in its ServerHello;
  otherwise the handshake aborts before any key is derived.

## Error codes (`gw_err_t`, `gateway_negotiate.h`)
| Code | Value | Meaning |
|---|---|---|
| `GW_ERR_PEER_KEM_CAP` | -100 | peer did not offer the KEM mode the policy requires |
| `GW_ERR_PEER_SIG_CAP` | -101 | peer did not offer the SIG mode the policy requires |
| `GW_ERR_CONFIRM_KEM_MISMATCH` | -102 | ConfirmMode KEM differs from the proposal |
| `GW_ERR_CONFIRM_SIG_MISMATCH` | -103 | ConfirmMode SIG differs from the proposal |

`MSG_ERROR.code` carries the absolute value (100..103). `GW_ERR_PEER_*` also fires when classical
is recommended but the peer offers only PQ (the requested mode must always have been offered).

## Notes
- The device side is unchanged: it advertises classical only and has no handler for `MSG_ERROR`,
  so it sees the rejection as an unexpected message / closed link.
- Tests: `make test-gateway-negotiate`.
