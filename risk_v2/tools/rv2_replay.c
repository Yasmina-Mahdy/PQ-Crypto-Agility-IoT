/* Hospital trace replayer (T-31, NFR-8). Replays a mixed device population through the real risk_v2 engine and the REAL Crypto API
 * (X25519 / ML-KEM-768 / HKDF / AES-256-GCM) and compares v2 with an all-Classical and an all-PQ baseline.
 *
 * What is measured: CPU time of the key exchanges (gateway side and peer side, one process, no network), kex payload bytes
 * (public key + ciphertext), the 4-byte stream id per record, and latency from stream open to the first PQ-protected record
 * (engine decision + the PQ exchange + one AES-GCM record; NO network round trips). An escalated session counts TWO exchanges.
 * What is NOT measured: certificates/signatures, rekey request/ack messages, network latency. The population mix and records per
 * stream are PLACEHOLDER, not hospital data. Policy numbers are the live PLACEHOLDER policy.
 * Build: make -C risk_v2 tool-replay   Run: build/rv2_replay [--mix "Name=count,..."] [--records N] [--json]
 * Compiled with -DRV2_REPLAY_AS_LIB it exposes replay_run() for tests/risk_v2/crypto/test_hospital_trace.c. */
#include <sodium.h>
#include <time.h>
#include "risk_v2.h"
#include "crypto_api.h"
#include "rv2_json.h"
#include "tm.h"

typedef struct { const char *name; int count; } rr_mix;
typedef struct {
    long sessions, refused_sessions, escalated, started_pq, streams, refused_streams, records;
    long exchanges_classical, exchanges_pq;
    double cpu_gw_ms, cpu_peer_ms; long long kex_bytes, stream_id_bytes;
    double lat_sum_ms, lat_max_ms; long lat_n;
} rr_tot;

static double now_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e3 + t.tv_nsec / 1e6; }

/* One exchange as gateway.c does it: server makes the keypair, gateway encapsulates, both derive keys. Adds time and bytes to t. */
static int rr_kex(session_ctx_t *gw, session_ctx_t *srv, kem_mode_t mode, int first, uint8_t sid[16], rr_tot *t) {
    if (first) { session_init(gw, mode, SIG_CLASSICAL, sid); session_init(srv, mode, SIG_CLASSICAL, sid); }
    else { session_rekey(gw, mode, SIG_CLASSICAL); session_rekey(srv, mode, SIG_CLASSICAL); }
    uint8_t pk[KYBER768_PK_SIZE], sk[KYBER768_SK_SIZE], ct[KYBER768_CT_SIZE], a[64], b[64], ng[NONCE_SIZE], np[NONCE_SIZE];
    size_t pkl = mode == KEM_PQ ? KYBER768_PK_SIZE : X25519_PK_SIZE, ctl = mode == KEM_PQ ? KYBER768_CT_SIZE : X25519_CT_SIZE;
    double t0 = now_ms();
    if (kem_keypair(srv, pk, sk) != CRYPTO_OK) return -1;
    double t1 = now_ms();
    if (kem_encapsulate(gw, pk, ct, a) != CRYPTO_OK) return -1;
    if (generate_nonce(ng) != CRYPTO_OK || generate_nonce(np) != CRYPTO_OK) return -1;
    if (kdf_derive(gw, a, 32, ng, np, ct, ctl, pk, pkl, PARTY_GATEWAY) != CRYPTO_OK) return -1;
    double t2 = now_ms();
    if (kem_decapsulate(srv, ct, sk, b) != CRYPTO_OK || memcmp(a, b, 32)) return -1;
    if (kdf_derive(srv, b, 32, ng, np, ct, ctl, pk, pkl, PARTY_PEER) != CRYPTO_OK) return -1;
    double t3 = now_ms();
    t->cpu_gw_ms += t2 - t1; t->cpu_peer_ms += (t1 - t0) + (t3 - t2);
    t->kex_bytes += (long long)(pkl + ctl);
    if (mode == KEM_PQ) t->exchanges_pq++; else t->exchanges_classical++;
    return 0;
}
static double first_record_ms(session_ctx_t *gw) {
    uint8_t pt[16] = { 1, 0, 0, 0, 'd', 'a', 't', 'a' }, ct[64], ad[9] = { 0x10 }; size_t cl = 0;
    double t0 = now_ms(); aead_encrypt(gw, pt, 8, ct, &cl, ad, 9); return now_ms() - t0;
}

typedef struct { const rr_mix *mix; size_t n_mix; const char *profiles_path, *policy_path, *registry_path; int records_per_stream; } rr_cfg;
typedef enum { RR_V2, RR_ALL_CLASSICAL, RR_ALL_PQ } rr_scn;

/* Replays every instance of every profile in the mix. Returns 0 on success; err says why not. */
static int replay_run(const rr_cfg *c, rr_scn scn, rr_tot *out, char *err, size_t errlen) {
    memset(out, 0, sizeof *out);
    char *txt; char perr[200];
    if (rv2_read_file(c->profiles_path, &txt, NULL)) { snprintf(err, errlen, "cannot read %s", c->profiles_path); return -1; }
    rv2_jnode *root = rv2_json_parse(txt, perr, sizeof perr);
    if (!root) { snprintf(err, errlen, "profiles: %s", perr); return -1; }
    { static session_ctx_t wg, ws; rr_tot junk; uint8_t s0[16] = { 0 }; memset(&junk, 0, sizeof junk);   /* warm-up: first library calls are slow and must not be charged to one scenario */
      for (int i = 0; i < 20; i++) { rr_kex(&wg, &ws, i & 1 ? KEM_PQ : KEM_CLASSICAL, 1, s0, &junk); } }
    harness_reset();
    rv2_engine *eng = mk_engine_with(c->policy_path, c->registry_path, 0);
    if (!eng) { snprintf(err, errlen, "engine create failed"); return -1; }
    int rc = 0;
    for (size_t mi = 0; mi < c->n_mix && !rc; mi++) {
        const rv2_jnode *p = NULL;
        for (size_t i = 0; i < root->n; i++) { const rv2_jnode *nm = rv2_json_get(root->kids[i], "name"); if (nm && nm->t == J_STR && !strcmp(nm->str, c->mix[mi].name)) p = root->kids[i]; }
        if (!p) { snprintf(err, errlen, "profile '%s' not in %s", c->mix[mi].name, c->profiles_path); rc = -1; break; }
        const rv2_jnode *dec = rv2_json_get(p, "declared"), *steps = rv2_json_get(p, "steps"), *cl = rv2_json_get(p, "device_class");
        char types[1024] = "", declared[512] = "";
        for (size_t i = 0; i < dec->n; i++) { if (i) { strcat(declared, ","); strcat(types, ","); } strcat(declared, dec->kids[i]->str); strcat(types, dec->kids[i]->str); }
        for (size_t i = 0; i < steps->n; i++) { strcat(types, ","); strcat(types, rv2_json_get(steps->kids[i], "open")->str); }
        for (int inst = 0; inst < c->mix[mi].count && !rc; inst++) {
            static session_ctx_t gw, srv; uint8_t sid[16]; randombytes_buf(sid, 16);
            out->sessions++; out->streams += (long)(dec->n + steps->n);
            out->records += (long)(dec->n + steps->n) * c->records_per_stream;
            if (scn != RR_V2) {   /* baselines: one exchange at connect, never refused, no stream ids on the wire */
                rc = rr_kex(&gw, &srv, scn == RR_ALL_PQ ? KEM_PQ : KEM_CLASSICAL, 1, sid, out);
                if (scn == RR_ALL_PQ) out->started_pq++;
                continue;
            }
            rv2_session_result sr = open_sess(eng, cl->str, types, declared, 1, 1);
            if (sr.reason != RV2_OK) { out->refused_sessions++; continue; }
            int pq = sr.session_mode == RV2_MODE_PQ;
            if (pq) out->started_pq++;
            if (rr_kex(&gw, &srv, pq ? KEM_PQ : KEM_CLASSICAL, 1, sid, out)) { rc = -1; break; }
            out->stream_id_bytes += 4LL * (long)(dec->n + steps->n) * c->records_per_stream;
            for (size_t i = 0; i < steps->n && !rc; i++) {
                const rv2_jnode *w = rv2_json_get(steps->kids[i], "who");
                double t0 = now_ms(); rv2_open_result r;
                rv2_open_stream(eng, sr.session_id, 100 + (uint32_t)i, rv2_json_get(steps->kids[i], "open")->str,
                                w && w->t == J_STR && !strcmp(w->str, "server") ? RV2_INIT_SERVER : RV2_INIT_DEVICE, &r);
                if (r.action == RV2_ACT_REFUSE) { out->refused_streams++; continue; }
                if (r.action == RV2_ACT_ESCALATE) {
                    if (rr_kex(&gw, &srv, KEM_PQ, 0, sid, out)) { rc = -1; break; }
                    rv2_escalation_done(eng, sr.session_id, 1);
                    double lat = now_ms() - t0 + first_record_ms(&gw);
                    out->escalated++; out->lat_sum_ms += lat; out->lat_n++; if (lat > out->lat_max_ms) out->lat_max_ms = lat;
                }
            }
            rv2_close_session(eng, sr.session_id);
        }
    }
    rv2_engine_destroy(eng); rv2_json_free(root); free(txt);
    if (rc && !err[0]) snprintf(err, errlen, "key exchange failed");
    return rc;
}

#ifndef RV2_REPLAY_AS_LIB
/* PLACEHOLDER mix: illustrative proportions of one ward floor, not measured hospital data. */
static const rr_mix DEFAULT_MIX[] = { {"Room sensor", 100}, {"Asset tag", 60}, {"Fridge sensor", 10}, {"Bedside monitor", 40}, {"Infusion pump", 30},
    {"Wearable CGM", 10}, {"Imaging modality", 4}, {"Sequencer", 2}, {"Server push", 6}, {"Telehealth cart", 6} };

static void show(const char *name, const rr_tot *t, int json, int first) {
    double avg_lat = t->lat_n ? t->lat_sum_ms / (double)t->lat_n : 0;
    double share = t->sessions ? 100.0 * (double)t->escalated / (double)t->sessions : 0;
    if (json)
        printf("%s\"%s\":{\"sessions\":%ld,\"refused_sessions\":%ld,\"started_pq\":%ld,\"escalated\":%ld,\"escalated_share_pct\":%.2f,\"exchanges_classical\":%ld,\"exchanges_pq\":%ld,"
               "\"kex_bytes\":%lld,\"stream_id_bytes\":%lld,\"cpu_gateway_ms\":%.3f,\"cpu_peer_ms\":%.3f,\"latency_avg_ms\":%.3f,\"latency_max_ms\":%.3f}",
               first ? "" : ",", name, t->sessions, t->refused_sessions, t->started_pq, t->escalated, share, t->exchanges_classical, t->exchanges_pq,
               t->kex_bytes, t->stream_id_bytes, t->cpu_gw_ms, t->cpu_peer_ms, avg_lat, t->lat_max_ms);
    else
        printf("%-14s sessions %-4ld started-PQ %-4ld escalated %-4ld (%.1f%%)  kex: %ld classical + %ld PQ  kex bytes %-9lld stream-id bytes %-8lld cpu gw %.2f ms peer %.2f ms\n",
               name, t->sessions, t->started_pq, t->escalated, share, t->exchanges_classical, t->exchanges_pq, t->kex_bytes, t->stream_id_bytes, t->cpu_gw_ms, t->cpu_peer_ms);
}

int main(int argc, char **argv) {
    if (sodium_init() < 0) { fprintf(stderr, "sodium_init failed\n"); return 1; }
    rr_cfg c = { DEFAULT_MIX, sizeof DEFAULT_MIX / sizeof *DEFAULT_MIX, RV2_ROOT "/tests/risk_v2/device_profiles.json", CFG("policy.json"), CFG("registry/medical_catalogue.json"), 100 };
    rr_mix custom[32]; static char names[32][64]; int json = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--json")) json = 1;
        else if (!strcmp(argv[i], "--records") && i + 1 < argc) c.records_per_stream = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--mix") && i + 1 < argc) {
            size_t n = 0; char *sp, *s = strdup(argv[++i]);
            for (char *tok = strtok_r(s, ",", &sp); tok && n < 32; tok = strtok_r(NULL, ",", &sp)) {
                char *eq = strchr(tok, '='); if (!eq) { fprintf(stderr, "bad --mix item '%s'\n", tok); return 2; }
                *eq = 0; snprintf(names[n], sizeof names[n], "%s", tok); custom[n].name = names[n]; custom[n].count = atoi(eq + 1); n++;
            }
            c.mix = custom; c.n_mix = n;
        } else { fprintf(stderr, "usage: rv2_replay [--mix \"Name=count,...\"] [--records N] [--json]\n"); return 2; }
    }
    rr_tot v2, ac, ap; char err[200] = "";
    if (replay_run(&c, RR_V2, &v2, err, sizeof err) || replay_run(&c, RR_ALL_CLASSICAL, &ac, err, sizeof err) || replay_run(&c, RR_ALL_PQ, &ap, err, sizeof err)) { fprintf(stderr, "replay failed: %s\n", err); return 1; }
    if (json) { printf("{"); show("all_classical", &ac, 1, 1); show("risk_v2", &v2, 1, 0); show("all_pq", &ap, 1, 0); printf("}\n"); return 0; }
    printf("Hospital trace replay (T-31). Mix and records/stream (%d) are PLACEHOLDER; policy is the live PLACEHOLDER policy; crypto is real.\n", c.records_per_stream);
    show("all-Classical", &ac, 0, 0); show("risk-v2", &v2, 0, 0); show("all-PQ", &ap, 0, 0);
    printf("Escalated sessions do two exchanges. Latency stream-open -> first PQ record (CPU only, no network): avg %.3f ms, max %.3f ms over %ld escalations.\n",
           v2.lat_n ? v2.lat_sum_ms / (double)v2.lat_n : 0, v2.lat_max_ms, v2.lat_n);
    printf("v2 extra kex bytes vs all-Classical: %+lld; vs all-PQ: %+lld. v2 extra gateway CPU vs all-Classical: %+.2f ms; vs all-PQ: %+.2f ms.\n",
           v2.kex_bytes - ac.kex_bytes, v2.kex_bytes - ap.kex_bytes, v2.cpu_gw_ms - ac.cpu_gw_ms, v2.cpu_gw_ms - ap.cpu_gw_ms);
    printf("Not measured: certificates/signatures, rekey request/ack messages, network round trips. Refused sessions/streams in v2: %ld / %ld.\n", v2.refused_sessions, v2.refused_streams);
    return 0;
}
#endif
