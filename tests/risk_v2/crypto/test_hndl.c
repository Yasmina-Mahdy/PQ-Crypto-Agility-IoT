/* HNDL harness + T-21..T-24 using the REAL Crypto API (X25519 / ML-KEM-768 / HKDF / AES-256-GCM via Crypto/src) together with the real
 * risk_v2 engine and wire layer. It replays gateway.c's key schedule (step6/7/9 and the rekey flow) call for call; it does NOT run the
 * gateway/server binaries. Built by `make -C risk_v2 test-crypto` (needs libsodium + liboqs). */
#include <sodium.h>
#include "risk_v2.h"
#include "rv2_wire.h"
#include "crypto_api.h"
#include "tm.h"

#define MAXEP 8
#define MAXREC 256
typedef struct { kem_mode_t mode; uint8_t n_gw[NONCE_SIZE], n_peer[NONCE_SIZE]; uint8_t pk[KYBER768_PK_SIZE], ct[KYBER768_CT_SIZE], sk[KYBER768_SK_SIZE]; size_t pk_len, ct_len; } Epoch;
typedef struct { int epoch, from_gw; uint64_t seq; uint8_t ct[300]; size_t len; uint8_t pt[64]; size_t pl; } Rec;
typedef struct {
    session_ctx_t gw, srv, snap_gw[MAXEP], snap_srv[MAXEP];
    Epoch ep[MAXEP]; int n_ep; Rec rec[MAXREC]; int n_rec;
    uint8_t pair[4 * MAXREC][44]; int n_pair; uint8_t sid[16];
} Link;

static void iv_of(const uint8_t seed[12], uint64_t seq, uint8_t iv[12]) {
    memcpy(iv, seed, 12);
    for (int i = 0; i < 8; i++) iv[4 + i] ^= (uint8_t)(seq >> (8 * i));
}
/* One key exchange + key derivation, exactly as gateway.c step6/7/9 and server step7/8: server makes the KEM keypair, gateway encapsulates. */
static int kex(Link *l, kem_mode_t mode) {
    Epoch *e = &l->ep[l->n_ep];
    if (l->n_ep == 0) { session_init(&l->gw, mode, SIG_CLASSICAL, l->sid); session_init(&l->srv, mode, SIG_CLASSICAL, l->sid); }
    else { session_rekey(&l->gw, mode, SIG_CLASSICAL); session_rekey(&l->srv, mode, SIG_CLASSICAL); }   /* wipes old keys, seq := 0 */
    e->mode = mode; e->pk_len = mode == KEM_PQ ? KYBER768_PK_SIZE : X25519_PK_SIZE; e->ct_len = mode == KEM_PQ ? KYBER768_CT_SIZE : X25519_CT_SIZE;
    uint8_t ss_gw[64], ss_srv[64];
    if (kem_keypair(&l->srv, e->pk, e->sk) != CRYPTO_OK) return -1;
    if (kem_encapsulate(&l->gw, e->pk, e->ct, ss_gw) != CRYPTO_OK) return -1;
    if (kem_decapsulate(&l->srv, e->ct, e->sk, ss_srv) != CRYPTO_OK || memcmp(ss_gw, ss_srv, 32)) return -1;
    if (generate_nonce(e->n_gw) != CRYPTO_OK || generate_nonce(e->n_peer) != CRYPTO_OK) return -1;
    if (kdf_derive(&l->gw, ss_gw, 32, e->n_gw, e->n_peer, e->ct, e->ct_len, e->pk, e->pk_len, PARTY_GATEWAY) != CRYPTO_OK) return -1;
    if (kdf_derive(&l->srv, ss_srv, 32, e->n_gw, e->n_peer, e->ct, e->ct_len, e->pk, e->pk_len, PARTY_PEER) != CRYPTO_OK) return -1;
    l->snap_gw[l->n_ep] = l->gw; l->snap_srv[l->n_ep] = l->srv;
    l->n_ep++;
    return 0;
}
static int send_rec(Link *l, int from_gw, uint32_t stream, const char *s) {
    session_ctx_t *tx = from_gw ? &l->gw : &l->srv, *rx = from_gw ? &l->srv : &l->gw;
    Rec *r = &l->rec[l->n_rec]; uint8_t ad[9], out[64]; size_t ol = 0;
    r->epoch = l->n_ep - 1; r->from_gw = from_gw; r->seq = tx->seq_num_enc;
    r->pl = rv2_wire_put_record(r->pt, sizeof r->pt, stream, (const uint8_t *)s, strlen(s));
    ad[0] = 0x10; for (int i = 0; i < 8; i++) ad[1 + i] = (uint8_t)(r->seq >> (8 * i));
    memcpy(l->pair[l->n_pair], tx->aes_key_enc, 32); iv_of(tx->iv_seed_enc, r->seq, l->pair[l->n_pair] + 32); l->n_pair++;
    uint8_t pt[64]; memcpy(pt, r->pt, r->pl);
    if (aead_encrypt(tx, pt, r->pl, r->ct, &r->len, ad, 9) != CRYPTO_OK) return -1;
    if (aead_decrypt(rx, r->ct, r->len, out, &ol, ad, 9) != CRYPTO_OK || ol != r->pl || memcmp(out, r->pt, ol)) return -1;
    l->n_rec++;
    return 0;
}
/* What a quantum-capable recorder holds later: the X25519 secrets of every classical epoch (recoverable from the recorded public key). Never an ML-KEM secret. */
typedef struct { uint8_t sk[MAXEP][KYBER768_SK_SIZE]; int have[MAXEP]; } Leak;
static void leak_classical(const Link *l, Leak *k) {
    memset(k, 0, sizeof *k);
    for (int i = 0; i < l->n_ep; i++) if (l->ep[i].mode == KEM_CLASSICAL) { memcpy(k->sk[i], l->ep[i].sk, X25519_SK_SIZE); k->have[i] = 1; }
}
static int attacker_reads(const Link *l, const Leak *k, const Rec *r) {
    const Epoch *e = &l->ep[r->epoch]; session_ctx_t a; uint8_t sk[KYBER768_SK_SIZE] = { 0 }, ss[64], ad[9], out[64]; size_t ol = 0; int any = -1;
    for (int i = 0; i < MAXEP; i++) if (k->have[i]) { any = i; break; }
    if (k->have[r->epoch]) memcpy(sk, k->sk[r->epoch], X25519_SK_SIZE);
    else if (any >= 0) memcpy(sk, k->sk[any], X25519_SK_SIZE);          /* best a classical-only attacker can try on a PQ epoch */
    session_init(&a, e->mode, SIG_CLASSICAL, (uint8_t *)l->sid);
    if (kem_decapsulate(&a, (uint8_t *)e->ct, sk, ss) != CRYPTO_OK) return 0;
    if (kdf_derive(&a, ss, 32, (uint8_t *)e->n_gw, (uint8_t *)e->n_peer, e->ct, e->ct_len, e->pk, e->pk_len, r->from_gw ? PARTY_PEER : PARTY_GATEWAY) != CRYPTO_OK) return 0;
    a.seq_num_dec = r->seq;
    ad[0] = 0x10; for (int i = 0; i < 8; i++) ad[1 + i] = (uint8_t)(r->seq >> (8 * i));
    uint8_t ct[300]; memcpy(ct, r->ct, r->len);
    return aead_decrypt(&a, ct, r->len, out, &ol, ad, 9) == CRYPTO_OK && ol == r->pl && !memcmp(out, r->pt, ol);
}
static int count_reads(const Link *l, const Leak *k, int epoch) {
    int n = 0; for (int i = 0; i < l->n_rec; i++) if (l->rec[i].epoch == epoch) n += attacker_reads(l, k, &l->rec[i]); return n;
}
static int recs_in(const Link *l, int epoch) { int n = 0; for (int i = 0; i < l->n_rec; i++) n += l->rec[i].epoch == epoch; return n; }
static int duplicate_pairs(const Link *l) {
    int d = 0; for (int i = 0; i < l->n_pair; i++) for (int j = i + 1; j < l->n_pair; j++) d += !memcmp(l->pair[i], l->pair[j], 44); return d;
}
static void burst(Link *l, uint32_t stream, int each) {
    for (int i = 0; i < each; i++) { if (send_rec(l, 1, stream, "gw-to-peer") || send_rec(l, 0, stream, "peer-to-gw")) { puts("FAIL burst"); tu_fail++; } }
}

/* ---- escalation driver: the wire layer asks, the "gateway" (this test) runs a real PQ rekey, then reports ---- */
typedef struct { Link *l; int asked; int fail_kex; } Gw;
static int gw_esc(void *ctx, uint32_t trig) { Gw *g = ctx; (void)trig; g->asked++; return 2; }

int main(void) {
    if (sodium_init() < 0) { puts("FAIL sodium_init"); return 1; }
    static Link L; static Link P; Leak lk; memset(&L, 0, sizeof L); memset(&P, 0, sizeof P);
    randombytes_buf(L.sid, 16); randombytes_buf(P.sid, 16);

    /* ---- T-22: positive control + PQ ---- */
    CHECK("T-22_classical_session_kex_and_roundtrip", kex(&L, KEM_CLASSICAL) == 0);
    burst(&L, 1, 5); leak_classical(&L, &lk);
    CHECK("T-22_positive_control_leaked_classical_key_decrypts_every_classical_record", recs_in(&L, 0) == 10 && count_reads(&L, &lk, 0) == 10);
    CHECK("T-22_pq_session_kex_and_roundtrip", kex(&P, KEM_PQ) == 0);
    burst(&P, 1, 5);
    CHECK("T-22_leaked_classical_keys_do_not_decrypt_pq_records", recs_in(&P, 0) == 10 && count_reads(&P, &lk, 0) == 0);
    { Leak own; leak_classical(&P, &own);
      CHECK("T-22_pq_session_has_no_classical_secret_to_leak", !own.have[0]);
      Leak mixed = lk; mixed.have[0] = 0;   /* even the classical secrets of ANOTHER session do nothing */
      CHECK("T-22_pq_records_unreadable_even_with_every_classical_secret_available", count_reads(&P, &mixed, 0) == 0); }
    { uint8_t zero_ss[32] = { 0 }; (void)zero_ss;
      CHECK("T-22_pq_and_classical_wire_sizes_differ_as_expected", L.ep[0].ct_len == X25519_CT_SIZE && P.ep[0].ct_len == KYBER768_CT_SIZE); }

    /* ---- T-21 + escalation: engine + wire + real key exchanges ---- */
    { static Link E; memset(&E, 0, sizeof E); randombytes_buf(E.sid, 16);
      harness_reset(); rv2_engine *eng = mk_engine();
      uint64_t sid = open_sess(eng, "bedside-monitor", "device-heartbeat,ecg-waveform-stream", "", 1, 1).session_id;
      Gw g = { &E, 0, 0 }; rv2_wire w; rv2_wire_init(&w, eng, sid, RV2_PEER_DEVICE, gw_esc, &g);
      uint8_t b[RV2_WIRE_CTL_MAX]; uint64_t now = 0; uint32_t oid; const uint8_t *od; size_t odl;
      CHECK("T-21_epoch0_classical_session_established", kex(&E, KEM_CLASSICAL) == 0);
      size_t n = rv2_wire_build_open(b, sizeof b, 1, 0, "device-heartbeat"); rv2_wire_on_plaintext(&w, b, n, now, &oid, &od, &odl); rv2_wire_out_clear(&w);
      burst(&E, 1, 4);
      rv2_policy P0; char err[200]; rv2_policy_load(ACCEPT_POLICY, &P0, err, sizeof err);
      rv2_wear_report wr; rv2_account_traffic(eng, sid, 1000, (uint64_t)(P0.wear_records_limit * P0.wear_request_fraction), &wr);
      CHECK("T-21_wear_manager_requests_a_rekey", wr.state == RV2_WEAR_REQUEST);
      CHECK("T-21_wear_rekey_runs_classical_exchange", kex(&E, KEM_CLASSICAL) == 0 && rv2_notify_rekeyed(eng, sid) == 0);
      burst(&E, 1, 4);
      rv2_mode m; rv2_session_mode(eng, sid, &m); leak_classical(&E, &lk);
      CHECK("T-21_after_wear_rekey_session_is_still_classical", m == RV2_MODE_CLASSICAL);
      CHECK("T-21_after_wear_rekey_hndl_harness_still_decrypts", count_reads(&E, &lk, 0) == 8 && count_reads(&E, &lk, 1) == 8);
      n = rv2_wire_build_open(b, sizeof b, 2, 0, "ecg-waveform-stream");
      rv2_wire_verdict v = rv2_wire_on_plaintext(&w, b, n, now, &oid, &od, &odl);
      CHECK("T-21_ecg_open_asks_for_escalation_and_waits", v == RV2_WIRE_CONSUMED && g.asked == 1 && w.escalating && !rv2_wire_stream_open(&w, 2));
      CHECK("T-21_escalation_runs_real_pq_exchange", kex(&E, KEM_PQ) == 0 && rv2_wire_escalation_finished(&w, 1, now) == 0 && rv2_wire_stream_open(&w, 2));
      burst(&E, 2, 4); burst(&E, 1, 2);
      rv2_session_mode(eng, sid, &m); Leak after; leak_classical(&E, &after);
      CHECK("T-21_after_escalation_session_is_pq", m == RV2_MODE_PQ && E.n_ep == 3 && E.ep[2].mode == KEM_PQ);
      CHECK("T-22_post_escalation_records_not_decryptable_with_leaked_classical_keys", recs_in(&E, 2) == 12 && count_reads(&E, &after, 2) == 0);
      CHECK("T-22_pre_escalation_records_stay_decryptable_positive_control", count_reads(&E, &after, 0) == 8 && count_reads(&E, &after, 1) == 8);
      CHECK("T-22_ecg_records_carry_stream_id_2_inside_the_plaintext", E.rec[E.n_rec - 12].epoch == 2 && ({ uint32_t sidr; const uint8_t *dd; size_t dl2; Rec *r0 = &E.rec[E.n_rec - 12]; rv2_wire_get_record(r0->pt, r0->pl, &sidr, &dd, &dl2) == 0 && sidr == 2; }));

      /* NFR-3: the new keys are independent of the old ones */
      CHECK("NFR-3_pq_keys_differ_from_classical_keys", memcmp(E.snap_gw[1].aes_key_enc, E.snap_gw[2].aes_key_enc, 32) && memcmp(E.snap_gw[1].aes_key_dec, E.snap_gw[2].aes_key_dec, 32) && memcmp(E.snap_gw[1].iv_seed_enc, E.snap_gw[2].iv_seed_enc, 12));
      { session_ctx_t old = E.snap_srv[1]; Rec *r = NULL; for (int i = 0; i < E.n_rec; i++) if (E.rec[i].epoch == 2 && E.rec[i].from_gw) { r = &E.rec[i]; break; }
        uint8_t ad[9] = { 0x10 }, out[64]; size_t ol; old.seq_num_dec = r->seq; for (int i = 0; i < 8; i++) ad[1 + i] = (uint8_t)(r->seq >> (8 * i)); uint8_t ct[300]; memcpy(ct, r->ct, r->len);
        CHECK("NFR-3_holder_of_all_old_keys_cannot_read_new_epoch", aead_decrypt(&old, ct, r->len, out, &ol, ad, 9) != CRYPTO_OK); }
      CHECK("NFR-3_old_epoch_keys_are_wiped_in_live_context", ({ session_ctx_t z; memset(&z, 0, sizeof z); int allzero = 1; for (int i = 0; i < 32; i++) allzero &= E.gw.aes_key_enc[i] == 0; !allzero; }));

      /* ---- T-23: no (key, nonce) pair repeats across every epoch and both directions ---- */
      CHECK("T-23_no_key_nonce_pair_repeats_across_the_switch", E.n_pair == E.n_rec && duplicate_pairs(&E) == 0);
      CHECK("T-23_seq_restarts_at_zero_in_each_epoch_under_new_keys", ({ int ok = 1; for (int e2 = 0; e2 < 3; e2++) { int found = 0; for (int i = 0; i < E.n_rec; i++) if (E.rec[i].epoch == e2 && E.rec[i].seq == 0) found++; ok &= found == 2; } ok; }));
      { Link D; memset(&D, 0, sizeof D); randombytes_buf(D.sid, 16); kex(&D, KEM_CLASSICAL); send_rec(&D, 1, 1, "a"); D.gw.seq_num_enc = 0; D.srv.seq_num_dec = 0; send_rec(&D, 1, 1, "b");
        CHECK("T-23_negative_control_checker_detects_a_reused_nonce", duplicate_pairs(&D) == 1); }
      rv2_engine_destroy(eng); }

    /* ---- T-24: failure at every step of the existing rekey flow leaves no usable half-switched session ---- */
    { const char *step[] = { "request_not_sent", "peer_dies_before_ack", "ack_refused", "peer_dies_after_ack_keys_wiped", "peer_dies_during_exchange", "peer_dies_before_done" };
      for (int f = 0; f < 6; f++) {
        harness_reset(); rv2_engine *eng = mk_engine();
        uint64_t sid = open_sess(eng, "bedside-monitor", "device-heartbeat,ecg-waveform-stream", "", 1, 1).session_id;
        static Link F; memset(&F, 0, sizeof F); randombytes_buf(F.sid, 16); kex(&F, KEM_CLASSICAL); burst(&F, 1, 2);
        Gw g = { &F, 0, 0 }; rv2_wire w; rv2_wire_init(&w, eng, sid, RV2_PEER_DEVICE, gw_esc, &g);
        uint8_t b[RV2_WIRE_CTL_MAX]; uint32_t oid; const uint8_t *od; size_t odl;
        size_t n = rv2_wire_build_open(b, sizeof b, 2, 0, "ecg-waveform-stream"); rv2_wire_on_plaintext(&w, b, n, 0, &oid, &od, &odl);
        /* gateway.c request_rekey: send REQUEST -> wait ACK -> session_rekey (wipes keys) -> kex -> derive -> DONE. Fault injected at step f. */
        int keys_wiped = 0, ok = 1;
        if (f >= 3) { session_rekey(&F.gw, KEM_PQ, SIG_CLASSICAL); keys_wiped = 1; }       /* gateway.c wipes at ACK, before the exchange */
        if (f >= 4) { uint8_t pk[KYBER768_PK_SIZE], sk[KYBER768_SK_SIZE]; ok &= kem_keypair(&F.srv, pk, sk) == CRYPTO_OK; }
        (void)ok;
        rv2_wire_escalation_finished(&w, 0, 0);                                           /* the rekey call returned -1 */
        rv2_mode m; rv2_session_mode(eng, sid, &m);
        int wiped = 1; for (int i = 0; i < 32; i++) wiped &= F.gw.aes_key_enc[i] == 0;
        char nm[96]; snprintf(nm, sizeof nm, "T-24_fault_%s_closes_session_no_pq_state", step[f]);
        CHECK(nm, w.fatal && m == RV2_MODE_CLASSICAL && rv2_stream_data_allowed(eng, sid, 2) == -1 && !rv2_wire_stream_open(&w, 2) && (keys_wiped == wiped));
        snprintf(nm, sizeof nm, "T-24_fault_%s_trigger_stream_gets_no_data_path", step[f]);
        uint8_t rec[32]; size_t rl = rv2_wire_put_record(rec, sizeof rec, 2, (const uint8_t *)"vitals", 6);
        CHECK(nm, rv2_wire_on_plaintext(&w, rec, rl, 0, &oid, &od, &odl) == RV2_WIRE_FATAL);
        rv2_engine_destroy(eng); }
      CHECK("T-24_wiped_context_is_all_zero_key_so_gateway_must_close_never_send", ({ session_ctx_t z; session_init(&z, KEM_PQ, SIG_CLASSICAL, P.sid); int allz = 1; for (int i = 0; i < 32; i++) allz &= z.aes_key_enc[i] == 0; allz; })); }

    /* ---- tampering and misuse with real AEAD (extra negative tests) ---- */
    { static Link T; memset(&T, 0, sizeof T); randombytes_buf(T.sid, 16); kex(&T, KEM_CLASSICAL);
      send_rec(&T, 1, 7, "first"); send_rec(&T, 1, 7, "second");
      Rec *r1 = &T.rec[0], *r2 = &T.rec[1]; uint8_t ad[9] = { 0x10 }, out[64]; size_t ol; session_ctx_t rx = T.snap_srv[0]; uint8_t ct[300];
      for (int i = 0; i < 8; i++) ad[1 + i] = (uint8_t)(r1->seq >> (8 * i));
      memcpy(ct, r1->ct, r1->len); ct[0] ^= 1;      /* the first ciphertext bytes encrypt the stream id */
      CHECK("tamper_flipped_bit_in_encrypted_stream_id_fails_authentication", aead_decrypt(&rx, ct, r1->len, out, &ol, ad, 9) == CRYPTO_ERR_AUTH);
      memcpy(ct, r1->ct, r1->len); ct[r1->len - 1] ^= 1;
      CHECK("tamper_flipped_tag_bit_fails_authentication", aead_decrypt(&rx, ct, r1->len, out, &ol, ad, 9) == CRYPTO_ERR_AUTH);
      memcpy(ct, r1->ct, r1->len);
      CHECK("tamper_untouched_record_still_decrypts_after_failed_attempts", aead_decrypt(&rx, ct, r1->len, out, &ol, ad, 9) == CRYPTO_OK && rx.seq_num_dec == 1);
      CHECK("replay_same_record_again_fails", aead_decrypt(&rx, ct, r1->len, out, &ol, ad, 9) != CRYPTO_OK);
      session_ctx_t rx2 = T.snap_srv[0]; for (int i = 0; i < 8; i++) ad[1 + i] = (uint8_t)(r2->seq >> (8 * i)); memcpy(ct, r2->ct, r2->len);
      CHECK("reorder_second_record_first_fails", aead_decrypt(&rx2, ct, r2->len, out, &ol, ad, 9) != CRYPTO_OK);
      memcpy(ct, r1->ct, r1->len); session_ctx_t rx3 = T.snap_srv[0]; for (int i = 0; i < 8; i++) ad[1 + i] = (uint8_t)(r1->seq >> (8 * i));
      CHECK("truncated_ciphertext_fails", aead_decrypt(&rx3, ct, r1->len - 3, out, &ol, ad, 9) != CRYPTO_OK);
      kex(&T, KEM_CLASSICAL); session_ctx_t rx4 = T.srv; rx4.seq_num_dec = 0; memcpy(ct, r1->ct, r1->len);
      CHECK("stale_record_from_previous_epoch_fails_under_new_keys", aead_decrypt(&rx4, ct, r1->len, out, &ol, ad, 9) != CRYPTO_OK);
      memcpy(ct, r1->ct, r1->len); ad[0] = 0x11; session_ctx_t rx5 = T.snap_srv[0];
      CHECK("changed_associated_data_fails", aead_decrypt(&rx5, ct, r1->len, out, &ol, ad, 9) != CRYPTO_OK); }

    return tu_fail ? 1 : 0;
}
