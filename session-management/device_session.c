/*
 * device_session.c -- see device_session.h. The step numbers are those of server.c.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/sha256.h>

#include "Crypto/include/crypto_api.h"
#include "session-management/protocol.h"
#include "session-management/device_session.h"
#include "trust/include/cert_verify.h"
#include "trust/include/trust_anchor.h"

#define DEV_ERR_IO     (-1)
#define DEV_ERR_PROTO  (-2)
#define DEV_ERR_CRYPTO (-3)
#define DEV_ERR_CERT   (-4)
#define DEV_ERR_CV     (-5)
#define DEV_ERR_FIN    (-6)
#define DEV_ERR_MODE   (-7)     /* the gateway proposed a mode this build did not offer */

/* Time spent in each cryptographic step of the handshake (microseconds), logged once at HANDSHAKE
 * COMPLETE as one "timing:" line, so the cost can be split by step on the device (stats-l2-esp32) and in
 * the PC device. The device runs the handshake in one task, so this is the CPU time of each step plus any
 * preemption by other tasks (Wi-Fi), which is small. */
#if defined(ESP_PLATFORM)
#include "esp_timer.h"
static int64_t dev_now_us(void) { return esp_timer_get_time(); }
#else
#include <time.h>
static int64_t dev_now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}
#endif
typedef struct {
    int64_t identity, kem_keygen, kem_decap, kdf, cert_verify, sign, verify, finished, start;
} dev_timing_t;
#define TIMED(d, field, expr) do { int64_t t0_ = dev_now_us(); expr; (d)->tm.field += dev_now_us() - t0_; } while (0)

/* The KEM modes this build offers: always X25519; ML-KEM-768 only when built with the PQ option
 * (CONFIG_DEVICE_PQ_KEM in the ESP-IDF project, -DDEVICE_PQ_KEM on the PC; default off). It must match
 * wolfcrypt_min/user_settings.h, which compiles ML-KEM in under the same option. */
#if defined(CONFIG_DEVICE_PQ_KEM) || defined(DEVICE_PQ_KEM)
#ifndef WOLFSSL_HAVE_MLKEM
#error "DEVICE_PQ_KEM needs ML-KEM compiled in (wolfcrypt_min/user_settings.h)"
#endif
#define DEV_KEM_CAPS (WIRE_KEM_CAP_CLASSICAL | WIRE_KEM_CAP_PQ)
#else
#define DEV_KEM_CAPS WIRE_KEM_CAP_CLASSICAL
#endif

/* The signature modes this build offers: always Ed25519; ML-DSA-65 when built with the PQ-signature option
 * (CONFIG_DEVICE_PQ_SIG / -DDEVICE_PQ_SIG; default off). The ML-DSA code itself is part of every wolfcrypt_min
 * build already; the option only decides whether the device advertises and accepts it. */
#if defined(CONFIG_DEVICE_PQ_SIG) || defined(DEVICE_PQ_SIG)
#define DEV_SIG_CAPS (WIRE_SIG_CAP_CLASSICAL | WIRE_SIG_CAP_PQ)
#else
#define DEV_SIG_CAPS WIRE_SIG_CAP_CLASSICAL
#endif


struct dev_session {
    dev_io_t        io;
    session_ctx_t   sess;
    kem_mode_t      kem_mode;
    sig_mode_t      sig_mode;
    uint8_t         local_pk[STUB_PK_SIZE];
    uint8_t         local_sk[STUB_SK_SIZE];
    uint8_t         shared[STUB_SHARED_SIZE];
    uint8_t         id_pk[STUB_SIG_PK_SIZE];
    uint8_t         id_sk[STUB_SIG_SK_SIZE];
    uint8_t         peer_pk[STUB_SIG_PK_SIZE];
    size_t          peer_pk_len;
    uint8_t         nonce_gw[NONCE_SIZE];
    uint8_t         nonce_peer[NONCE_SIZE];
    wc_Sha256       transcript;
    uint8_t        *buf;                    /* one frame payload, heap (too big for the stack) */
    int             established;
    int             streams;                /* dev_enable_streams: offer and speak the risk-v2 stream layer */
    rv2_wire_peer   peer;                   /* which of our streams the gateway answered */
    uint32_t        last_stream;            /* stream of the last data record dev_recv returned */
    uint8_t         l2_tx[32], l2_rx[32];   /* layer-2 frame keys of the first key exchange (a rekey keeps them) */
    int             l2_keys_given;          /* they were taken (and handed to io.l2_keys) */
    dev_timing_t    tm;                     /* time per handshake step, see TIMED */
};

#define BUF_SIZE (CERT_MSG_HEADER_SIZE + MAX_CERT_DER_SIZE)

static void logf_(dev_session_t *d, const char *msg) { if (d->io.log) d->io.log(d->io.io, msg); }

/* Our long-term identity for the signature mode in use: the secret key, checked against the CA key and the
 * certificate we hold for that mode. */
static int load_identity(dev_session_t *d, sig_mode_t mode)
{
    int bad;
    TIMED(d, identity, bad = trust_load_node_identity(mode, d->id_pk, d->id_sk));
    if (bad != 0) {
        logf_(d, mode == SIG_PQ ? "no usable ML-DSA-65 identity (enroll this device first)"
                                : "no usable identity (enroll this device first)");
        return DEV_ERR_CRYPTO;
    }
    return 0;
}

dev_session_t *dev_new(const dev_io_t *io)
{
    dev_session_t *d = calloc(1, sizeof(*d));
    if (!d) return NULL;
    d->buf = malloc(BUF_SIZE);
    if (!d->buf) { free(d); return NULL; }
    d->io = *io;
    return d;
}

void dev_free(dev_session_t *d)
{
    if (!d) return;
    session_destroy(&d->sess);
    memset(d->local_sk, 0, sizeof(d->local_sk));
    memset(d->id_sk, 0, sizeof(d->id_sk));
    memset(d->shared, 0, sizeof(d->shared));
    memset(d->l2_tx, 0, sizeof(d->l2_tx));
    memset(d->l2_rx, 0, sizeof(d->l2_rx));
    free(d->buf);
    free(d);
}

/* ── frames: [type:1][len:4 LE][payload] ─────────────────────────────────── */

static int send_frame(dev_session_t *d, msg_type_t type, const void *payload, size_t len)
{
    uint8_t h[FRAME_HEADER_SIZE] = { (uint8_t)type, (uint8_t)len, (uint8_t)(len >> 8),
                                     (uint8_t)(len >> 16), (uint8_t)(len >> 24) };
    if (d->io.write(d->io.io, h, sizeof(h)) != 0) return DEV_ERR_IO;
    if (len && d->io.write(d->io.io, payload, len) != 0) return DEV_ERR_IO;
    return 0;
}

static int recv_frame(dev_session_t *d, msg_type_t *type, void *out, size_t cap, size_t *len)
{
    uint8_t h[FRAME_HEADER_SIZE];
    if (d->io.read(d->io.io, h, sizeof(h)) != 0) return DEV_ERR_IO;
    size_t n = (size_t)h[1] | ((size_t)h[2] << 8) | ((size_t)h[3] << 16) | ((size_t)h[4] << 24);
    if (n > MAX_PAYLOAD_SIZE || n > cap) return DEV_ERR_PROTO;
    if (n && d->io.read(d->io.io, out, n) != 0) return DEV_ERR_IO;
    *type = (msg_type_t)h[0];
    *len = n;
    return 0;
}

static int recv_expect(dev_session_t *d, msg_type_t want, void *out, size_t cap, size_t *len)
{
    msg_type_t got;
    size_t n;
    int rc = recv_frame(d, &got, out, cap, &n);
    if (rc) return rc;
    if (got != want) return DEV_ERR_PROTO;
    if (len) *len = n;
    return 0;
}

/* ── transcript (same bytes as server.c's transcript_update) ─────────────── */

static void tr_update(dev_session_t *d, msg_type_t type, const void *p, size_t len)
{
    uint8_t t = (uint8_t)type;
    uint8_t l[4] = { (uint8_t)len, (uint8_t)(len >> 8), (uint8_t)(len >> 16), (uint8_t)(len >> 24) };
    wc_Sha256Update(&d->transcript, &t, 1);
    wc_Sha256Update(&d->transcript, l, 4);
    wc_Sha256Update(&d->transcript, p, (word32)len);
}

static void tr_hash(dev_session_t *d, uint8_t out[32])
{
    wc_Sha256GetHash(&d->transcript, out);      /* does not disturb the running state */
}

/* ── the handshake ───────────────────────────────────────────────────────── */

/* Steps 6-13c: KEM exchange, session keys, certificates both ways, CertVerify both ways. Shared by the
 * handshake and by a rekey (which keeps the transcript and the hello nonces, like gateway.c / server.c). */
static int dev_kex_auth(dev_session_t *d)
{
    int rc;
    size_t n = 0;
    /* 6. KeyExchange: our public key */
    msg_key_exchange_t *kx = (msg_key_exchange_t *)d->buf;
    /* the KeyExchange message is a fixed-size struct on the wire; what changes with the mode is how much of
     * public_key / ciphertext is meaningful (X25519: 32 B each, ML-KEM-768: 1184 B pk, 1088 B ciphertext) */
    const size_t kem_pk_len = (d->kem_mode == KEM_PQ) ? KYBER768_PK_SIZE : X25519_PK_SIZE;
    const size_t kem_ct_len = (d->kem_mode == KEM_PQ) ? KYBER768_CT_SIZE : X25519_CT_SIZE;
    int cr;
    TIMED(d, kem_keygen, cr = kem_keypair(&d->sess, d->local_pk, d->local_sk));
    if (cr != CRYPTO_OK) return DEV_ERR_CRYPTO;
    memset(kx, 0, sizeof(*kx));
    memcpy(kx->public_key, d->local_pk, kem_pk_len);
    if ((rc = send_frame(d, MSG_KEY_EXCHANGE, kx, sizeof(*kx)))) return rc;
    tr_update(d, MSG_KEY_EXCHANGE, kx, sizeof(*kx));

    /* 7. KeyExchange: the gateway's ephemeral key -> shared secret */
    if ((rc = recv_expect(d, MSG_KEY_EXCHANGE, kx, sizeof(*kx), &n))) return rc;
    if (n != sizeof(*kx)) return DEV_ERR_PROTO;
    TIMED(d, kem_decap, cr = kem_decapsulate(&d->sess, kx->ciphertext, d->local_sk, d->shared));
    if (cr != CRYPTO_OK) return DEV_ERR_CRYPTO;
    tr_update(d, MSG_KEY_EXCHANGE, kx, sizeof(*kx));

    /* 8. HKDF */
    /* pk_gateway = the gateway's kem_ct (X25519 ephemeral pk, or the ML-KEM ciphertext), pk_peer = our own
     * KEM pk (what the gateway encapsulated to): gateway-first, as gateway.c / server.c. */
    TIMED(d, kdf, cr = kdf_derive(&d->sess, d->shared, STUB_SHARED_SIZE, d->nonce_gw, d->nonce_peer,
                                  kx->ciphertext, kem_ct_len, d->local_pk, kem_pk_len, PARTY_PEER));
    if (cr != CRYPTO_OK) return DEV_ERR_CRYPTO;
    memset(d->local_sk, 0, sizeof(d->local_sk));
    memset(d->shared, 0, sizeof(d->shared));
    logf_(d, "step 8: session keys derived");

    /* Layer-2 frame keys: once per session, before anything else goes out (see dev_io_t.l2_keys).
     * A rekey runs this function again but keeps the first ones. */
    if (!d->l2_keys_given) {
        memcpy(d->l2_tx, d->sess.l2_key_enc, sizeof(d->l2_tx));
        memcpy(d->l2_rx, d->sess.l2_key_dec, sizeof(d->l2_rx));
        d->l2_keys_given = 1;
        if (d->io.l2_keys) {
            d->io.l2_keys(d->io.io, d->l2_tx, d->l2_rx);
            logf_(d, "step 8: layer-2 frame authentication on");
        }
    }

    /* 10. our certificate */
    msg_signed_certificate_t *cm_ = (msg_signed_certificate_t *)d->buf;
    size_t clen = 0;
    const uint8_t *der = trust_node_cert(d->sig_mode, &clen);
    if (!der || !clen || clen > MAX_CERT_DER_SIZE) { logf_(d, "no certificate installed"); return DEV_ERR_CERT; }
    memcpy(cm_->cert_der, der, clen);
    cm_->cert_len = (uint32_t)clen;
    size_t wire = CERT_MSG_HEADER_SIZE + clen;
    if ((rc = send_frame(d, MSG_SIGNED_CERTIFICATE, cm_, wire))) return rc;
    tr_update(d, MSG_SIGNED_CERTIFICATE, cm_, wire);

    /* 12-13. the gateway's certificate, verified against the baked-in CA key */
    if ((rc = recv_expect(d, MSG_SIGNED_CERTIFICATE, cm_, BUF_SIZE, &n))) return rc;
    if (n < CERT_MSG_HEADER_SIZE || cm_->cert_len == 0 || cm_->cert_len > MAX_CERT_DER_SIZE ||
        n != CERT_MSG_HEADER_SIZE + cm_->cert_len)
        return DEV_ERR_PROTO;
    tr_update(d, MSG_SIGNED_CERTIFICATE, cm_, n);
    TIMED(d, cert_verify, cr = trust_verify_peer_cert(d->sig_mode, cm_->cert_der, cm_->cert_len, TRUST_ROLE_GATEWAY,
                                                     d->peer_pk, sizeof(d->peer_pk), &d->peer_pk_len));
    if (cr < 0) {
        logf_(d, "gateway certificate REJECTED");
        return DEV_ERR_CERT;
    }
    logf_(d, "step 13: gateway certificate verified against the baked-in CA key");

    /* 13b. our CertVerify */
    uint8_t th[32];
    msg_cert_verify_t *cv = (msg_cert_verify_t *)d->buf;
    tr_hash(d, th);
    TIMED(d, sign, cr = cert_verify_make(&d->sess, CERT_VERIFY_LABEL_SERVER, th, d->id_sk, cv));
    if (cr < 0) return DEV_ERR_CV;
    wire = CERT_VERIFY_MSG_HEADER_SIZE + cv->sig_len;
    if ((rc = send_frame(d, MSG_CERT_VERIFY, cv, wire))) return rc;
    tr_update(d, MSG_CERT_VERIFY, cv, wire);

    /* 13c. the gateway's CertVerify */
    if ((rc = recv_expect(d, MSG_CERT_VERIFY, cv, BUF_SIZE, &n))) return rc;
    if (n < CERT_VERIFY_MSG_HEADER_SIZE || cv->sig_len == 0 || cv->sig_len > DILITHIUM_SIG_SIZE ||
        n != CERT_VERIFY_MSG_HEADER_SIZE + cv->sig_len)
        return DEV_ERR_PROTO;
    tr_hash(d, th);
    TIMED(d, verify, cr = cert_verify_check(&d->sess, CERT_VERIFY_LABEL_GATEWAY, th, d->peer_pk, cv));
    if (cr < 0) {
        logf_(d, "gateway CertVerify FAILED");
        return DEV_ERR_CV;
    }
    tr_update(d, MSG_CERT_VERIFY, cv, n);
    logf_(d, "step 13c: gateway proved possession of its certificate's key");
    return 0;
}

/* 1 if this build offered the KEM / signature mode (DEV_KEM_CAPS / DEV_SIG_CAPS). */
static int dev_offers(int kem, int sig)
{
    uint8_t k = kem == KEM_PQ ? WIRE_KEM_CAP_PQ : kem == KEM_CLASSICAL ? WIRE_KEM_CAP_CLASSICAL : 0;
    uint8_t g = sig == SIG_PQ ? WIRE_SIG_CAP_PQ : sig == SIG_CLASSICAL ? WIRE_SIG_CAP_CLASSICAL : 0;
    return (DEV_KEM_CAPS & k) && (DEV_SIG_CAPS & g);
}

int dev_handshake(dev_session_t *d)
{
    int rc;
    memset(&d->tm, 0, sizeof(d->tm));
    d->tm.start = dev_now_us();
    wc_InitSha256(&d->transcript);

    /* The KEM and signature modes are chosen by the gateway's proposal (step 3), from the sets we advertise.
     * A build that offers only Ed25519 loads its identity up front, as before; a build that also offers
     * ML-DSA-65 loads the identity of whichever mode is proposed. */
    d->kem_mode = KEM_CLASSICAL;
    d->sig_mode = SIG_CLASSICAL;
#if !(defined(CONFIG_DEVICE_PQ_SIG) || defined(DEVICE_PQ_SIG))
    if ((rc = load_identity(d, SIG_CLASSICAL))) return rc;
#endif

    /* 1. GatewayHello (we advertise DEV_KEM_CAPS and DEV_SIG_CAPS) */
    msg_gateway_hello_t hello;
    memset(&hello, 0, sizeof(hello));
    hello.version = PROTO_VERSION;
    hello.supported_kem = DEV_KEM_CAPS | (d->streams ? WIRE_CAP_STREAMS : 0);
    hello.supported_sig = DEV_SIG_CAPS;
    if (generate_nonce(d->nonce_peer) != CRYPTO_OK) return DEV_ERR_CRYPTO;
    memcpy(hello.nonce, d->nonce_peer, NONCE_SIZE);
    if ((rc = send_frame(d, MSG_GATEWAY_HELLO, &hello, sizeof(hello)))) return rc;
    tr_update(d, MSG_GATEWAY_HELLO, &hello, sizeof(hello));
    logf_(d, "step 1: GatewayHello sent");

    /* 3. ServerHello */
    msg_server_hello_t sh;
    size_t n = 0;
    if ((rc = recv_expect(d, MSG_SERVER_HELLO, &sh, sizeof(sh), &n))) return rc;
    if (n != sizeof(sh)) return DEV_ERR_PROTO;
    /* accept the proposed modes only if we offered them */
    {
        uint8_t need = (sh.proposed_kem == KEM_PQ) ? WIRE_KEM_CAP_PQ
                     : (sh.proposed_kem == KEM_CLASSICAL) ? WIRE_KEM_CAP_CLASSICAL : 0;
        if (!(DEV_KEM_CAPS & need)) {
            logf_(d, "gateway proposed a KEM mode we did not offer - aborting");
            return DEV_ERR_MODE;
        }
        uint8_t need_sig = (sh.proposed_sig == SIG_PQ) ? WIRE_SIG_CAP_PQ
                         : (sh.proposed_sig == SIG_CLASSICAL) ? WIRE_SIG_CAP_CLASSICAL : 0;
        if (!(DEV_SIG_CAPS & need_sig)) {
            logf_(d, "gateway proposed a signature mode we did not offer - aborting");
            return DEV_ERR_MODE;
        }
    }
    d->kem_mode = (kem_mode_t)sh.proposed_kem;
    d->sig_mode = (sig_mode_t)sh.proposed_sig;
    memcpy(d->nonce_gw, sh.nonce, NONCE_SIZE);
    tr_update(d, MSG_SERVER_HELLO, &sh, sizeof(sh));
    if (session_init(&d->sess, d->kem_mode, d->sig_mode, sh.session_id) != CRYPTO_OK) return DEV_ERR_CRYPTO;
    logf_(d, d->kem_mode == KEM_PQ ? "step 3: ServerHello received (KEM: ML-KEM-768)"
                                   : "step 3: ServerHello received (KEM: X25519)");
    logf_(d, d->sig_mode == SIG_PQ ? "step 3: signatures: ML-DSA-65" : "step 3: signatures: Ed25519");
#if defined(CONFIG_DEVICE_PQ_SIG) || defined(DEVICE_PQ_SIG)
    if ((rc = load_identity(d, d->sig_mode))) return rc;
#endif

    /* 4. ConfirmMode: echo exactly what was proposed */
    msg_confirm_mode_t cm = { .kem_mode = d->kem_mode, .sig_mode = d->sig_mode };
    if ((rc = send_frame(d, MSG_CONFIRM_MODE, &cm, sizeof(cm)))) return rc;
    tr_update(d, MSG_CONFIRM_MODE, &cm, sizeof(cm));

    if ((rc = dev_kex_auth(d))) return rc;

    /* 14. Finished: ours, then theirs */
    uint8_t th[32];
    msg_finished_t fin;
    tr_hash(d, th);
    int cr;
    TIMED(d, finished, cr = hmac_sha256(d->sess.aes_key_enc, 32, th, 32, fin.hmac));
    if (cr != CRYPTO_OK) return DEV_ERR_CRYPTO;
    if ((rc = send_frame(d, MSG_FINISHED, &fin, sizeof(fin)))) return rc;

    msg_finished_t theirs;
    uint8_t expect[STUB_HMAC_SIZE];
    if ((rc = recv_expect(d, MSG_FINISHED, &theirs, sizeof(theirs), &n))) return rc;
    if (n != sizeof(theirs)) return DEV_ERR_PROTO;
    TIMED(d, finished, cr = hmac_sha256(d->sess.aes_key_dec, 32, th, 32, expect));
    if (cr != CRYPTO_OK) return DEV_ERR_CRYPTO;
    {   /* constant-time compare */
        uint8_t diff = 0;
        for (int i = 0; i < STUB_HMAC_SIZE; i++) diff |= expect[i] ^ theirs.hmac[i];
        if (diff) { logf_(d, "gateway Finished MAC FAILED"); return DEV_ERR_FIN; }
    }
    d->sess.seq_num_enc = 0;
    d->sess.seq_num_dec = 0;
    d->established = 1;
    logf_(d, "HANDSHAKE COMPLETE");
    {   /* time per step, us (see TIMED); "other" = waiting for the gateway and the link, framing, hashing */
        const dev_timing_t *t = &d->tm;
        int64_t total = dev_now_us() - t->start;
        int64_t crypto = t->identity + t->kem_keygen + t->kem_decap + t->kdf + t->cert_verify + t->sign +
                         t->verify + t->finished;
        char m[256];
        snprintf(m, sizeof m, "timing: identity %lld kem_keygen %lld kem_decap %lld kdf %lld cert_verify %lld "
                 "sign %lld verify %lld finished %lld crypto %lld other %lld total %lld us",
                 (long long)t->identity, (long long)t->kem_keygen, (long long)t->kem_decap, (long long)t->kdf,
                 (long long)t->cert_verify, (long long)t->sign, (long long)t->verify, (long long)t->finished,
                 (long long)crypto, (long long)(total - crypto), (long long)total);
        logf_(d, m);
    }
    return 0;
}

/* ── rekey, asked for by the gateway (opt 7.*) ────────────────────────────── */

/* The gateway's REKEY_REQUEST: ACK, then the KEM exchange and both authentications again in the new modes
 * (transcript and hello nonces carry on, as in gateway.c / server.c), then REKEY_DONE. Both record counters
 * restart at 0 under the new keys. A mode this build did not offer is refused (ACK accepted=0) and the
 * session carries on unchanged. 0 = carried on (rekeyed or refused), else an error: the session is over. */
static int dev_rekey(dev_session_t *d, const msg_rekey_request_t *req)
{
    if (!dev_offers(req->new_kem_mode, req->new_sig_mode)) {
        msg_rekey_ack_t no = { .accepted = 0 };
        logf_(d, "rekey refused: the gateway asked for a mode this device does not offer");
        return send_frame(d, MSG_REKEY_ACK, &no, sizeof(no)) ? -1 : 0;
    }
    msg_rekey_ack_t ack = { .accepted = 1 };
    if (send_frame(d, MSG_REKEY_ACK, &ack, sizeof(ack))) return -1;
    if (session_rekey(&d->sess, (kem_mode_t)req->new_kem_mode, (sig_mode_t)req->new_sig_mode) != CRYPTO_OK) return -1;
    d->established = 0;
    d->kem_mode = (kem_mode_t)req->new_kem_mode;
#if defined(CONFIG_DEVICE_PQ_SIG) || defined(DEVICE_PQ_SIG)
    if ((sig_mode_t)req->new_sig_mode != d->sig_mode && load_identity(d, (sig_mode_t)req->new_sig_mode)) return -1;
#endif
    d->sig_mode = (sig_mode_t)req->new_sig_mode;
    if (dev_kex_auth(d)) { logf_(d, "rekey FAILED"); return -1; }
    msg_rekey_done_t done = { .active = 1 };
    if (send_frame(d, MSG_REKEY_DONE, &done, sizeof(done))) return -1;
    d->sess.seq_num_enc = 0;
    d->sess.seq_num_dec = 0;
    d->established = 1;
    logf_(d, d->kem_mode == KEM_PQ ? (d->sig_mode == SIG_PQ ? "REKEYED: KEM=PQ SIG=PQ" : "REKEYED: KEM=PQ SIG=classical")
                                   : (d->sig_mode == SIG_PQ ? "REKEYED: KEM=classical SIG=PQ" : "REKEYED: KEM=classical SIG=classical"));
    return 0;
}

/* ── records (same layout as data_channel.h) ─────────────────────────────── */

static void put64(uint8_t *p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static uint64_t get64(const uint8_t *p) { uint64_t v = 0; for (int i = 0; i < 8; i++) v |= (uint64_t)p[i] << (8 * i); return v; }
static void put32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static uint32_t get32(const uint8_t *p) { uint32_t v = 0; for (int i = 0; i < 4; i++) v |= (uint32_t)p[i] << (8 * i); return v; }

#define REC_HDR 12
#define REC_MAX_PT 1500

int dev_send(dev_session_t *d, const uint8_t *pt, size_t len)
{
    if (!d->established || len > REC_MAX_PT) return -1;
    uint8_t in[REC_MAX_PT];
    uint8_t rec[REC_HDR + REC_MAX_PT + STUB_TAG_SIZE];
    uint8_t ad[9];
    uint64_t seq = d->sess.seq_num_enc;
    size_t ct = 0;
    if (len) memcpy(in, pt, len);
    ad[0] = MSG_ENCRYPTED_PAYLOAD;
    put64(ad + 1, seq);
    if (aead_encrypt(&d->sess, in, len, rec + REC_HDR, &ct, ad, sizeof(ad)) != CRYPTO_OK) return -1;
    put64(rec, seq);
    put32(rec + 8, (uint32_t)ct);
    return send_frame(d, MSG_ENCRYPTED_PAYLOAD, rec, REC_HDR + ct) == 0 ? 0 : -1;
}

int dev_recv(dev_session_t *d, uint8_t *pt, size_t cap)
{
    if (!d->established) return -1;
    for (;;) {
        msg_type_t type;
        size_t n;
        if (recv_frame(d, &type, d->buf, BUF_SIZE, &n) != 0) return -1;
        if (type == MSG_ENCRYPTED_PAYLOAD) {
            if (n < REC_HDR + STUB_TAG_SIZE) { logf_(d, "malformed record"); return -1; }
            uint64_t seq = get64(d->buf);
            uint32_t ct = get32(d->buf + 8);
            if ((size_t)ct + REC_HDR != n || ct < STUB_TAG_SIZE || ct - STUB_TAG_SIZE > cap) { logf_(d, "malformed record"); return -1; }
            if (seq != d->sess.seq_num_dec) { logf_(d, "record out of order (replay?)"); return -1; }
            uint8_t ad[9];
            ad[0] = MSG_ENCRYPTED_PAYLOAD;
            put64(ad + 1, seq);
            size_t out = 0;
            if (aead_decrypt(&d->sess, d->buf + REC_HDR, ct, pt, &out, ad, sizeof(ad)) != CRYPTO_OK) {
                logf_(d, "record failed to decrypt (forged, or keys out of step)");
                return -1;
            }
            if (!d->streams) return (int)out;
            {   /* stream layer: [stream_id][payload] */
                uint32_t id; const uint8_t *data; size_t dl;
                if (rv2_wire_get_record(pt, out, &id, &data, &dl) < 0) { logf_(d, "record shorter than a stream id"); return -1; }
                if (id != 0) { memmove(pt, data, dl); d->last_stream = id; return (int)dl; }
                {   /* control stream: ACCEPT / REFUSE answer our OPENs */
                    rv2_wire_ctl c;
                    int op = rv2_wire_peer_on_ctl(&d->peer, data, dl, &c);
                    if (op < 0) { logf_(d, "malformed or unsolicited control message"); return -1; }
                    if (op == RV2_OP_ACCEPT || op == RV2_OP_REFUSE) {
                        char m[96];
                        if (op == RV2_OP_ACCEPT) snprintf(m, sizeof m, "STREAM_ACCEPT id=%u", c.id);
                        else snprintf(m, sizeof m, "STREAM_REFUSE id=%u reason=%s", c.id, rv2_wire_reason_name(c.reason));
                        logf_(d, m);
                    }
                    return 0;
                }
            }
        }
        if (type == MSG_REKEY_REQUEST) {
            if (n != sizeof(msg_rekey_request_t)) { logf_(d, "malformed rekey request"); return -1; }
            msg_rekey_request_t req;
            memcpy(&req, d->buf, sizeof(req));
            if (dev_rekey(d, &req) != 0) return -1;     /* keys may be half switched: the session is over */
            return 0;                                   /* back to the caller: it may have records to send */
        }
        /* HELLO_REQUEST, errors, anything else: ignored */
        return 0;
    }
}

void dev_enable_streams(dev_session_t *d) { if (d) d->streams = 1; }

static int ctl_send(dev_session_t *d, uint32_t id, const uint8_t *rec, size_t n)
{
    if (!d || !d->established || !d->streams || !n || id < 1 || id > 8) return -1;
    if (dev_send(d, rec, n) != 0) return -1;
    rv2_wire_peer_note_request(&d->peer, id);
    return 0;
}

int dev_stream_open(dev_session_t *d, uint32_t id, const char *type)
{
    uint8_t rec[RV2_WIRE_CTL_MAX];
    return ctl_send(d, id, rec, rv2_wire_build_open(rec, sizeof rec, id, 0, type));
}

int dev_stream_open_undefined(dev_session_t *d, uint32_t id, const char *proposed_name, const rv2_wire_desc *desc)
{
    uint8_t rec[RV2_WIRE_CTL_MAX];
    return ctl_send(d, id, rec, rv2_wire_build_open_undefined(rec, sizeof rec, id, proposed_name, desc));
}

int dev_stream_state(const dev_session_t *d, uint32_t id)
{
    if (!d) return 0;
    for (size_t i = 0; i < d->peer.n; i++) if (d->peer.id[i] == id) return d->peer.st[i] == 2 ? 1 : d->peer.st[i] == 3 ? 2 : 0;
    return 0;
}

uint32_t dev_stream_first_accepted(const dev_session_t *d) { return d ? rv2_wire_peer_first_accepted(&d->peer) : 0; }
uint32_t dev_last_stream(const dev_session_t *d) { return d ? d->last_stream : 0; }

int dev_stream_send(dev_session_t *d, uint32_t id, const uint8_t *data, size_t len)
{
    uint8_t rec[REC_MAX_PT];
    if (!d || !d->established || !d->streams || !rv2_wire_peer_accepted(&d->peer, id)) return -1;
    size_t n = rv2_wire_put_record(rec, sizeof rec, id, data, len);
    return n ? dev_send(d, rec, n) : -1;
}

void dev_modes(const dev_session_t *d, int *kem, int *sig)
{
    if (kem) *kem = (int)d->kem_mode;
    if (sig) *sig = (int)d->sig_mode;
}

int dev_l2_keys(const dev_session_t *d, uint8_t tx[32], uint8_t rx[32])
{
    if (!d || !d->established) return -1;
    memcpy(tx, d->l2_tx, 32);
    memcpy(rx, d->l2_rx, 32);
    return 0;
}

const char *dev_strerror(int code)
{
    switch (code) {
    case 0: return "ok";
    case DEV_ERR_IO: return "i/o error or timeout";
    case DEV_ERR_PROTO: return "protocol error";
    case DEV_ERR_CRYPTO: return "crypto error";
    case DEV_ERR_CERT: return "peer certificate rejected";
    case DEV_ERR_CV: return "CertVerify failed";
    case DEV_ERR_FIN: return "Finished MAC failed";
    case DEV_ERR_MODE: return "gateway proposed a mode this build did not offer";
    default: return "unknown";
    }
}
