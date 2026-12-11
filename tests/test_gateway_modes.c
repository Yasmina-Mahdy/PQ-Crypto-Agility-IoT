/*
 * test_gateway_modes.c — handshake-level tests of the Gateway's mode handling, driving the real
 * static functions in gateway.c over a socketpair (gateway.c is #included with its main()
 * renamed; production code is not modified for the test).
 *
 *   step4_recv_confirm_mode      confirmed modes must equal the proposed ones
 *   handle_rekey_request         peer-initiated rekey must be in modes the peer offered
 *   request_rekey                gateway-initiated rekey never asks for a mode the peer lacks
 *   negotiate_modes              the wrapper used by step 2 and the renegotiation path
 *
 * Not driven end to end: step2_evaluate_risk and request_renegotiation, which need an
 * initialised risk engine and a live peer; they call the same negotiate_modes() tested here.
 */
#define main gateway_main
#include "apps/gateway.c"
#undef main

#include <sys/socket.h>

static int fails;
#define CHECK(name, cond) do { if (cond) printf("  ok:   %s\n", name); else { printf("  FAIL: %s\n", name); fails++; } } while (0)

/* g talks on fds[0]; the test plays the peer on fds[1] */
static int fds[2];

static void setup(gw_ctx_t *g, uint8_t kem_caps, uint8_t sig_caps, kem_mode_t kem, sig_mode_t sig)
{
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) { perror("socketpair"); exit(2); }
    memset(g, 0, sizeof(*g));
    g->conn_fd = fds[0];
    struct timeval tv = { 2, 0 };           /* a regression must fail the test, not hang it */
    setsockopt(fds[0], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    strcpy(g->device_id, "test-peer");
    strcpy(g->device_ip, "l2");
    g->peer_kem_caps = kem_caps;
    g->peer_sig_caps = sig_caps;
    uint8_t sid[STUB_SESSION_ID_SIZE] = {1};
    if (session_init(&g->sess, kem, sig, sid) != CRYPTO_OK) { puts("session_init failed"); exit(2); }
    g->kem_mode = g->proposed_kem = (wire_kem_mode_t)kem;
    g->sig_mode = g->proposed_sig = (wire_sig_mode_t)sig;
}

static void teardown(gw_ctx_t *g) { session_destroy(&g->sess); close(fds[0]); close(fds[1]); }

static void peer_send_confirm(wire_kem_mode_t k, wire_sig_mode_t s)
{
    msg_confirm_mode_t cm = { .kem_mode = k, .sig_mode = s };
    net_send_frame(fds[1], MSG_CONFIRM_MODE, &cm, sizeof(cm));
}

/* read one frame the gateway sent to the peer; -1 if nothing is waiting */
static int peer_recv(msg_type_t *type, void *buf, size_t cap)
{
    struct timeval tv = { 1, 0 };
    setsockopt(fds[1], SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    size_t len = 0;
    return net_recv_frame(fds[1], type, buf, cap, &len) < 0 ? -1 : (int)len;
}

int main(void)
{
    gw_ctx_t g;
    uint8_t buf[256];
    msg_type_t type;

    puts("== step4: confirm must equal proposal");
    setup(&g, WIRE_KEM_CAP_CLASSICAL | WIRE_KEM_CAP_PQ, WIRE_SIG_CAP_CLASSICAL | WIRE_SIG_CAP_PQ, KEM_PQ, SIG_PQ);
    peer_send_confirm(KEM_PQ, SIG_PQ);
    CHECK("equal modes -> proceeds", step4_recv_confirm_mode(&g) == 0 && g.hs_error == 0);
    CHECK("equal modes -> state set as before", g.kem_mode == KEM_PQ && g.sig_mode == SIG_PQ && g.sess.kem_mode == KEM_PQ);
    teardown(&g);

    setup(&g, WIRE_KEM_CAP_CLASSICAL | WIRE_KEM_CAP_PQ, WIRE_SIG_CAP_CLASSICAL | WIRE_SIG_CAP_PQ, KEM_PQ, SIG_PQ);
    peer_send_confirm(KEM_CLASSICAL, SIG_PQ);
    CHECK("KEM differs -> abort", step4_recv_confirm_mode(&g) < 0);
    CHECK("KEM differs -> GW_ERR_CONFIRM_KEM_MISMATCH", g.hs_error == GW_ERR_CONFIRM_KEM_MISMATCH);
    CHECK("KEM differs -> nothing written to g / g->sess",
          g.kem_mode == KEM_PQ && g.sig_mode == SIG_PQ && g.sess.kem_mode == KEM_PQ && g.sess.sig_mode == SIG_PQ);
    teardown(&g);

    setup(&g, WIRE_KEM_CAP_CLASSICAL | WIRE_KEM_CAP_PQ, WIRE_SIG_CAP_CLASSICAL | WIRE_SIG_CAP_PQ, KEM_PQ, SIG_PQ);
    peer_send_confirm(KEM_PQ, SIG_CLASSICAL);
    CHECK("SIG differs -> abort", step4_recv_confirm_mode(&g) < 0);
    CHECK("SIG differs -> GW_ERR_CONFIRM_SIG_MISMATCH", g.hs_error == GW_ERR_CONFIRM_SIG_MISMATCH);
    CHECK("SIG differs -> nothing written", g.sig_mode == SIG_PQ && g.sess.sig_mode == SIG_PQ);
    teardown(&g);

    puts("== negotiate_modes (step 2 / renegotiation wrapper)");
    {
        wire_kem_mode_t k = 99; wire_sig_mode_t s = 99;
        setup(&g, WIRE_KEM_CAP_CLASSICAL, WIRE_SIG_CAP_CLASSICAL, KEM_CLASSICAL, SIG_CLASSICAL);
        CHECK("classical-only peer + PQ recommended -> rejected",
              negotiate_modes(&g, KEM_PQ, SIG_PQ, 1, &k, &s) == GW_ERR_PEER_KEM_CAP && k == 99 && s == 99);
        CHECK("rejection sets hs_error", g.hs_error == GW_ERR_PEER_KEM_CAP);
        int n = peer_recv(&type, buf, sizeof(buf));
        CHECK("peer receives a MSG_ERROR with the code",
              n == (int)sizeof(msg_error_t) && type == MSG_ERROR && ((msg_error_t *)buf)->code == (uint8_t)-GW_ERR_PEER_KEM_CAP);
        CHECK("classical-only peer + classical recommended -> classical",
              negotiate_modes(&g, KEM_CLASSICAL, SIG_CLASSICAL, 0, &k, &s) == GW_OK && k == KEM_CLASSICAL && s == SIG_CLASSICAL);
        teardown(&g);

        setup(&g, WIRE_KEM_CAP_CLASSICAL | WIRE_KEM_CAP_PQ, WIRE_SIG_CAP_CLASSICAL | WIRE_SIG_CAP_PQ, KEM_CLASSICAL, SIG_CLASSICAL);
        CHECK("PQ peer + PQ recommended -> PQ",
              negotiate_modes(&g, KEM_PQ, SIG_PQ, 1, &k, &s) == GW_OK && k == KEM_PQ && s == SIG_PQ);
        CHECK("PQ peer + classical recommended -> classical (no upgrade)",
              negotiate_modes(&g, KEM_CLASSICAL, SIG_CLASSICAL, 1, &k, &s) == GW_OK && k == KEM_CLASSICAL && s == SIG_CLASSICAL);
        teardown(&g);
    }

    puts("== peer-initiated rekey (handle_rekey_request)");
    {
        msg_rekey_request_t req = { .new_kem_mode = KEM_PQ, .new_sig_mode = SIG_PQ, .reason = 1 };

        setup(&g, WIRE_KEM_CAP_CLASSICAL, WIRE_SIG_CAP_CLASSICAL, KEM_CLASSICAL, SIG_CLASSICAL);
        CHECK("PQ requested by a classical-only peer -> refused", handle_rekey_request(&g, (uint8_t *)&req, sizeof(req)) < 0);
        CHECK("-> GW_ERR_PEER_KEM_CAP", g.hs_error == GW_ERR_PEER_KEM_CAP);
        int n = peer_recv(&type, buf, sizeof(buf));
        CHECK("-> REKEY_ACK accepted=0", n == (int)sizeof(msg_rekey_ack_t) && type == MSG_REKEY_ACK && ((msg_rekey_ack_t *)buf)->accepted == 0);
        CHECK("-> session modes unchanged", g.kem_mode == KEM_CLASSICAL && g.sess.kem_mode == KEM_CLASSICAL);
        teardown(&g);

        setup(&g, WIRE_KEM_CAP_CLASSICAL | WIRE_KEM_CAP_PQ, WIRE_SIG_CAP_CLASSICAL | WIRE_SIG_CAP_PQ, KEM_CLASSICAL, SIG_CLASSICAL);
        shutdown(fds[1], SHUT_WR);              /* the rekey stops at the key exchange; only the ack is checked */
        (void)handle_rekey_request(&g, (uint8_t *)&req, sizeof(req));
        n = peer_recv(&type, buf, sizeof(buf));
        CHECK("PQ requested by a PQ-capable peer -> REKEY_ACK accepted=1",
              n == (int)sizeof(msg_rekey_ack_t) && type == MSG_REKEY_ACK && ((msg_rekey_ack_t *)buf)->accepted == 1 && g.hs_error == 0);
        teardown(&g);
    }

    puts("== gateway-initiated rekey (request_rekey)");
    {
        setup(&g, WIRE_KEM_CAP_CLASSICAL, WIRE_SIG_CAP_CLASSICAL, KEM_CLASSICAL, SIG_CLASSICAL);
        CHECK("PQ rekey toward a classical-only peer -> refused", request_rekey(&g, KEM_PQ, SIG_PQ, 0x01) < 0);
        CHECK("-> GW_ERR_PEER_KEM_CAP", g.hs_error == GW_ERR_PEER_KEM_CAP);
        int n = peer_recv(&type, buf, sizeof(buf));
        CHECK("-> the peer gets a MSG_ERROR, not a REKEY_REQUEST", n >= 0 && type == MSG_ERROR);
        CHECK("-> session modes unchanged", g.kem_mode == KEM_CLASSICAL && g.sess.kem_mode == KEM_CLASSICAL);
        teardown(&g);
    }

    puts(fails ? "FAILED" : "ALL PASSED");
    return fails ? 1 : 0;
}
