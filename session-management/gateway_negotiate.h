/*
 * gateway_negotiate.h — the Gateway's mode-negotiation policy, kept free of I/O so it can be
 * unit tested (tests/test_gateway_negotiate.c).
 *
 * Policy: the risk engine's recommendation decides the mode, and a recommended mode is
 * MANDATORY. The Gateway proposes exactly the recommended mode if the peer offered it in its
 * GatewayHello, and otherwise rejects the session. It never upgrades past the recommendation
 * and never silently falls back to a weaker mode. KEM and SIG are decided independently.
 * (The risk engine returns a single 0/1 mode and has no notion of "preferred" vs "required".)
 */
#ifndef GATEWAY_NEGOTIATE_H
#define GATEWAY_NEGOTIATE_H

#include <stdint.h>
#include "session-management/protocol.h"

/* Gateway handshake error codes (0 = none). Negative, outside the CRYPTO_ERR_* range. */
typedef enum {
    GW_OK                       = 0,
    GW_ERR_PEER_KEM_CAP         = -100,  /* peer did not offer the KEM mode the policy requires */
    GW_ERR_PEER_SIG_CAP         = -101,  /* peer did not offer the SIG mode the policy requires */
    GW_ERR_CONFIRM_KEM_MISMATCH = -102,  /* ConfirmMode KEM differs from the one we proposed    */
    GW_ERR_CONFIRM_SIG_MISMATCH = -103,  /* ConfirmMode SIG differs from the one we proposed    */
} gw_err_t;

static inline const char *gw_err_name(int err)
{
    switch (err) {
    case GW_OK:                       return "GW_OK";
    case GW_ERR_PEER_KEM_CAP:         return "GW_ERR_PEER_KEM_CAP";
    case GW_ERR_PEER_SIG_CAP:         return "GW_ERR_PEER_SIG_CAP";
    case GW_ERR_CONFIRM_KEM_MISMATCH: return "GW_ERR_CONFIRM_KEM_MISMATCH";
    case GW_ERR_CONFIRM_SIG_MISMATCH: return "GW_ERR_CONFIRM_SIG_MISMATCH";
    default:                          return "GW_ERR_UNKNOWN";
    }
}

/*
 * gw_negotiate_modes — apply the policy.
 *
 * @param rec_kem, rec_sig   modes the risk engine recommends (anything but PQ counts as classical)
 * @param kem_caps, sig_caps the peer's offered capabilities (WIRE_KEM_CAP_* / WIRE_SIG_CAP_* bits)
 * @param kem_out, sig_out   the modes to propose; written only on GW_OK
 * @return GW_OK, GW_ERR_PEER_KEM_CAP or GW_ERR_PEER_SIG_CAP (KEM is checked first)
 */
static inline int gw_negotiate_modes(wire_kem_mode_t rec_kem, wire_sig_mode_t rec_sig,
                                     uint8_t kem_caps, uint8_t sig_caps,
                                     wire_kem_mode_t *kem_out, wire_sig_mode_t *sig_out)
{
    uint8_t need_kem = (rec_kem == KEM_PQ) ? WIRE_KEM_CAP_PQ : WIRE_KEM_CAP_CLASSICAL;
    uint8_t need_sig = (rec_sig == SIG_PQ) ? WIRE_SIG_CAP_PQ : WIRE_SIG_CAP_CLASSICAL;
    if (!(kem_caps & need_kem)) return GW_ERR_PEER_KEM_CAP;
    if (!(sig_caps & need_sig)) return GW_ERR_PEER_SIG_CAP;
    *kem_out = (rec_kem == KEM_PQ) ? KEM_PQ : KEM_CLASSICAL;
    *sig_out = (rec_sig == SIG_PQ) ? SIG_PQ : SIG_CLASSICAL;
    return GW_OK;
}

#endif /* GATEWAY_NEGOTIATE_H */
