/*
 * test_gateway_negotiate.c — unit tests for gw_negotiate_modes() (session-management/gateway_negotiate.h).
 * Policy: a recommended mode is mandatory; the peer must have offered it, else the distinct
 * rejection result; never upgrade beyond the recommendation. KEM and SIG are decided separately.
 * Pure function, no I/O: builds with no libraries.
 */
#include <stdio.h>
#include "session-management/gateway_negotiate.h"

static int fails;
#define CHECK(name, cond) do { if (cond) printf("  ok:   %s\n", name); else { printf("  FAIL: %s\n", name); fails++; } } while (0)

#define CL_KEM WIRE_KEM_CAP_CLASSICAL
#define PQ_KEM WIRE_KEM_CAP_PQ
#define CL_SIG WIRE_SIG_CAP_CLASSICAL
#define PQ_SIG WIRE_SIG_CAP_PQ

int main(void)
{
    wire_kem_mode_t k = 99;
    wire_sig_mode_t s = 99;
    int rc;

    /* ---- KEM ---- */
    rc = gw_negotiate_modes(KEM_PQ, SIG_CLASSICAL, CL_KEM, CL_SIG | PQ_SIG, &k, &s);
    CHECK("KEM: classical-only peer + PQ recommended -> GW_ERR_PEER_KEM_CAP", rc == GW_ERR_PEER_KEM_CAP);
    CHECK("KEM: rejection leaves the outputs untouched", k == 99 && s == 99);

    rc = gw_negotiate_modes(KEM_PQ, SIG_CLASSICAL, CL_KEM | PQ_KEM, CL_SIG, &k, &s);
    CHECK("KEM: peer offers PQ + PQ recommended -> PQ", rc == GW_OK && k == KEM_PQ);

    rc = gw_negotiate_modes(KEM_CLASSICAL, SIG_CLASSICAL, CL_KEM | PQ_KEM, CL_SIG, &k, &s);
    CHECK("KEM: classical recommended + PQ-capable peer -> classical (no upgrade)", rc == GW_OK && k == KEM_CLASSICAL);

    rc = gw_negotiate_modes(KEM_PQ, SIG_CLASSICAL, PQ_KEM, CL_SIG, &k, &s);
    CHECK("KEM: PQ-only peer + PQ recommended -> PQ", rc == GW_OK && k == KEM_PQ);

    rc = gw_negotiate_modes(KEM_CLASSICAL, SIG_CLASSICAL, PQ_KEM, CL_SIG, &k, &s);
    CHECK("KEM: PQ-only peer + classical recommended -> rejected (not offered)", rc == GW_ERR_PEER_KEM_CAP);

    /* ---- SIG ---- */
    k = 99; s = 99;
    rc = gw_negotiate_modes(KEM_CLASSICAL, SIG_PQ, CL_KEM, CL_SIG, &k, &s);
    CHECK("SIG: classical-only peer + PQ recommended -> GW_ERR_PEER_SIG_CAP", rc == GW_ERR_PEER_SIG_CAP);
    CHECK("SIG: rejection leaves the outputs untouched", k == 99 && s == 99);

    rc = gw_negotiate_modes(KEM_CLASSICAL, SIG_PQ, CL_KEM, CL_SIG | PQ_SIG, &k, &s);
    CHECK("SIG: peer offers PQ + PQ recommended -> PQ", rc == GW_OK && s == SIG_PQ);

    rc = gw_negotiate_modes(KEM_CLASSICAL, SIG_CLASSICAL, CL_KEM, CL_SIG | PQ_SIG, &k, &s);
    CHECK("SIG: classical recommended + PQ-capable peer -> classical (no upgrade)", rc == GW_OK && s == SIG_CLASSICAL);

    /* ---- both at once, the real case: one risk mode drives both ---- */
    rc = gw_negotiate_modes(KEM_PQ, SIG_PQ, CL_KEM | PQ_KEM, CL_SIG | PQ_SIG, &k, &s);
    CHECK("both PQ recommended, peer offers both -> PQ/PQ", rc == GW_OK && k == KEM_PQ && s == SIG_PQ);
    rc = gw_negotiate_modes(KEM_PQ, SIG_PQ, CL_KEM | PQ_KEM, CL_SIG, &k, &s);
    CHECK("PQ KEM offered but not PQ SIG -> GW_ERR_PEER_SIG_CAP", rc == GW_ERR_PEER_SIG_CAP);
    rc = gw_negotiate_modes(KEM_PQ, SIG_PQ, CL_KEM, CL_SIG, &k, &s);
    CHECK("neither PQ offered -> GW_ERR_PEER_KEM_CAP (KEM reported first)", rc == GW_ERR_PEER_KEM_CAP);
    rc = gw_negotiate_modes(KEM_PQ, SIG_PQ, 0, 0, &k, &s);
    CHECK("no capabilities at all -> rejected", rc != GW_OK);

    CHECK("error codes are distinct and non-zero",
          GW_ERR_PEER_KEM_CAP != GW_ERR_PEER_SIG_CAP && GW_ERR_CONFIRM_KEM_MISMATCH != GW_ERR_CONFIRM_SIG_MISMATCH &&
          GW_ERR_PEER_KEM_CAP != GW_ERR_CONFIRM_KEM_MISMATCH && GW_ERR_PEER_KEM_CAP != 0);

    puts(fails ? "FAILED" : "ALL PASSED");
    return fails ? 1 : 0;
}
