/* The manifest verifier backed by the REAL Ed25519 sign()/verify() from Crypto/include/crypto_api.h (libsodium). */
#include <sodium.h>
#include "risk_v2.h"
#include "crypto_api.h"
#include "manifest_verify_cryptoapi.h"
#include "tm.h"

static void hex(const uint8_t *b, size_t n, char *out) { for (size_t i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", b[i]); }
static rv2_manifest signed_manifest(const char *cls, const char *types, const uint8_t sk[64], session_ctx_t *sc) {
    rv2_manifest m = mk(cls, "SN-1", types, "2027-01-01", KEY);       /* mk fills the stub signature; replace it */
    char msg[8192]; size_t n = rv2_manifest_signed_bytes(&m, msg, sizeof msg);
    uint8_t sig[64 + 16]; size_t sl = 0;
    sign(sc, (uint8_t *)msg, n, (uint8_t *)sk, sig, &sl);
    hex(sig, sl, m.signature);
    return m;
}

int main(void) {
    if (sodium_init() < 0) return 1;
    session_ctx_t sc; uint8_t sid[16] = { 0 }; session_init(&sc, KEM_CLASSICAL, SIG_CLASSICAL, sid);
    uint8_t pk[32], sk[64], pk2[32], sk2[64];
    CHECK("manifest_ed25519_keygen", sig_keygen(&sc, pk, sk) == CRYPTO_OK && sig_keygen(&sc, pk2, sk2) == CRYPTO_OK);
    static rv2_cryptoapi_verifier_ctx vc; memcpy(vc.issuer_pk, pk, 32);
    rv2_manifest_verifier V = { rv2_cryptoapi_verify, &vc };
    double today; rv2_date_to_days("2026-10-29", &today); int alert;

    rv2_manifest m = signed_manifest("bedside-monitor", "device-heartbeat,ecg-waveform-stream", sk, &sc);
    CHECK("manifest_ed25519_valid_signature_accepted", rv2_manifest_check(&m, &V, "SN-1", today, &alert) == RV2_OK);
    rv2_manifest t = m; strcpy(t.stream_types[t.n_types++], "genomic-sequence-upload");
    CHECK("manifest_ed25519_added_stream_type_breaks_signature", rv2_manifest_check(&t, &V, "SN-1", today, &alert) == RV2_REJ_MANIFEST_INVALID);
    t = m; strcpy(t.device_class, "ventilator");
    CHECK("manifest_ed25519_changed_device_class_breaks_signature", rv2_manifest_check(&t, &V, "SN-1", today, &alert) == RV2_REJ_MANIFEST_INVALID);
    t = m; t.signature[10] = t.signature[10] == '0' ? '1' : '0';
    CHECK("manifest_ed25519_flipped_signature_hex_rejected", rv2_manifest_check(&t, &V, "SN-1", today, &alert) == RV2_REJ_MANIFEST_INVALID);
    t = m; t.signature[5] = 'z';
    CHECK("manifest_ed25519_non_hex_signature_rejected", rv2_manifest_check(&t, &V, "SN-1", today, &alert) == RV2_REJ_MANIFEST_INVALID);
    t = m; t.signature[100] = 0;
    CHECK("manifest_ed25519_short_signature_rejected", rv2_manifest_check(&t, &V, "SN-1", today, &alert) == RV2_REJ_MANIFEST_INVALID);
    rv2_manifest other = signed_manifest("bedside-monitor", "device-heartbeat", sk2, &sc);
    CHECK("manifest_ed25519_signed_by_another_key_rejected", rv2_manifest_check(&other, &V, "SN-1", today, &alert) == RV2_REJ_MANIFEST_INVALID);
    CHECK("manifest_ed25519_other_certificate_serial_rejected", rv2_manifest_check(&m, &V, "SN-2", today, &alert) == RV2_REJ_MANIFEST_INVALID);
    double late; rv2_date_to_days("2027-01-02", &late);
    CHECK("manifest_ed25519_expired_rejected", rv2_manifest_check(&m, &V, "SN-1", late, &alert) == RV2_REJ_MANIFEST_EXPIRED);

    /* engine-level: session open with the real verifier */
    { harness_reset(); rv2_engine_cfg c; memset(&c, 0, sizeof c); c.policy_path = ACCEPT_POLICY; c.registry_path = CATALOGUE; c.clock = rv2_clock_fixed(&g_days);
      c.verifier = V; char err[200]; rv2_engine *e = rv2_engine_create(&c, err, sizeof err);
      rv2_session_req rq; memset(&rq, 0, sizeof rq); rq.manifest = &m; rq.presented_cert_serial = "SN-1"; rq.device_pq = rq.upstream_pq = 1; rv2_session_result sr;
      CHECK("manifest_ed25519_engine_opens_session_with_real_verifier", rv2_open_session(e, &rq, &sr) == 0 && sr.reason == RV2_OK && sr.session_id);
      rq.manifest = &t; rv2_open_session(e, &rq, &sr);
      CHECK("manifest_ed25519_engine_refuses_bad_signature", sr.reason == RV2_REJ_MANIFEST_INVALID && sr.session_id == 0 && rv2_alert_count(e) >= 1);
      rv2_engine_destroy(e); }

    /* parse from JSON text the way the gateway reads the file */
    { char js[9000], hx[200]; (void)hx;
      snprintf(js, sizeof js, "{\"device_id\":\"dev-1\",\"device_class\":\"bedside-monitor\",\"certificate_serial\":\"SN-1\",\"stream_types\":[\"device-heartbeat\",\"ecg-waveform-stream\"],"
               "\"registry_version\":\"%s\",\"issued_by\":\"test-ca\",\"issued_on\":\"2026-10-01\",\"expires_on\":\"2027-01-01\",\"signature\":\"%s\"}", m.registry_version, m.signature);
      rv2_manifest p; char err[200];
      CHECK("manifest_ed25519_json_file_roundtrip_verifies", rv2_manifest_parse(js, &p, err, sizeof err) == 0 && rv2_manifest_check(&p, &V, "SN-1", today, &alert) == RV2_OK); }
    return tu_fail ? 1 : 0;
}
