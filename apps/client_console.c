/*
 * client_console.c — portable command loop of the client. See client_console.h.
 * Plain C11 + stdio; no OS or filesystem. Where a secret key lives (if the
 * device has one) is the platform port's business (trust_port.h).
 *
 * Memory: the buffers below are static (not stack) so a constrained device
 * can run this from a small task; ~34 KB of RAM in total.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "client_console.h"
#include "session-management/session_ctx.h"
#include "trust/include/trust_anchor.h"
#include "trust/include/trust_port.h"
#include "trust/include/der_min.h"
#include "trust/include/csr.h"
#include "trust/include/codec.h"
#include "trust/include/enroll_proto.h"

#define MAX_CERT_DER   8192               /* MAX_CERT_DER_SIZE of the protocol */
#define MAX_PASTE      (MAX_CERT_DER * 2 + 64)   /* room for hex (2 chars/byte); PEM is smaller */
#define LINE_MAX_CHARS 160

static uint8_t g_der[MAX_CERT_DER];   /* a pasted cert, a built CSR, or a signature (never two at once) */
static char    g_paste[MAX_PASTE];
/* scratch for keys — static so they never sit on a small task stack */
static uint8_t g_pk[1952];
static uint8_t g_sk[4032];
static uint8_t g_pk2[1952];           /* a second public key to compare with */
static uint8_t g_pkc[32], g_skc[64];  /* the Ed25519 pair (the ML-DSA one is g_pk / g_sk) */

/* ── input helpers ────────────────────────────────────────────────────── */

/* Reads one line (without the line ending) into buf; longer lines are
 * truncated but fully consumed. A line ends at CR, LF or CRLF (serial monitors
 * send CR on Enter). Returns its length, or -1 at end of input. With `echo`,
 * typed characters are echoed and backspace edits the line. */
static int read_line(const client_io_t *io, char *buf, size_t cap, int echo)
{
    static int prev_cr;   /* the previous line ended with CR: swallow a directly following LF */
    size_t n = 0;
    int c;
    for (;;) {
        c = io->getch();
        if (c < 0) return n ? (buf[n] = '\0', (int)n) : -1;
        if (c == '\n' && prev_cr && n == 0) { prev_cr = 0; continue; }
        prev_cr = 0;
        if (c == '\r') { prev_cr = 1; break; }
        if (c == '\n') break;
        if (echo && (c == 0x08 || c == 0x7f)) {           /* backspace / delete */
            if (n > 0) { n--; fputs("\b \b", stdout); fflush(stdout); }
            continue;
        }
        if (echo) { putchar(c); fflush(stdout); }
        if (n + 1 < cap) buf[n++] = (char)c;
    }
    if (echo) { fputs("\r\n", stdout); fflush(stdout); }
    buf[n] = '\0';
    return (int)n;
}

/* Reads the pasted certificate (PEM or hex) up to an empty line / END marker
 * and decodes it into g_der. Returns the DER length, or -1 (message printed). */
static long read_certificate(const client_io_t *io)
{
    size_t used = 0;
    int is_pem = 0, got_any = 0;

    printf("paste the certificate (PEM, or one line of hex), then an empty line:\n");
    fflush(stdout);
    for (;;) {
        /* Lines go straight into the big buffer: a hex certificate is a single
         * line of up to 2 * MAX_CERT_DER characters. */
        size_t room = sizeof(g_paste) - used;
        if (room < 2) { printf("input too long (limit %d bytes of DER)\n", MAX_CERT_DER); return -1; }
        int n = read_line(io, g_paste + used, room, 0);
        if (n < 0) break;
        if (n == 0) { if (got_any) break; else continue; }
        if ((size_t)n >= room - 1) { printf("input too long (limit %d bytes of DER)\n", MAX_CERT_DER); return -1; }
        got_any = 1;
        if (strstr(g_paste + used, "-----BEGIN")) { is_pem = 1; continue; }   /* marker: overwritten by the next line */
        if (strstr(g_paste + used, "-----END"))   break;
        used += (size_t)n;
    }
    if (used == 0) { printf("nothing received\n"); return -1; }

    long len = is_pem ? trust_b64_decode(g_paste, used, g_der, sizeof(g_der))
                      : trust_hex_decode(g_paste, used, g_der, sizeof(g_der));
    if (len <= 0) { printf("could not decode the input as %s\n", is_pem ? "PEM/base64" : "hex"); return -1; }
    return len;
}

/* ── commands ─────────────────────────────────────────────────────────── */

static const char *mode_name(sig_mode_t m) { return trust_mode_name(m); }

static void cmd_help(void)
{
    printf("commands:\n"
           "  info [full]                          trust and key state: CA public key, this device's certs and keys\n"
           "  selftest                             check the certs, the secret keys and (if present) a sign/verify round trip\n"
           "  verify <classical|pq> [expected_cn]  then paste a certificate (PEM or hex), end with an empty line\n"
           "  keygen [force]                       generate this device's own keys (Ed25519 + ML-DSA-65); the secret\n"
           "                                       keys stay on the device and are never printed\n"
           "  csr                                  print the certificate request for the CA operator (PEM)\n"
           "  enroll [nowait]                      send the certificate request, then wait for approval and install the certs\n"
           "  enroll-fetch                         fetch and install the issued certificates once (manual alternative)\n"
           "  install-cert <classical|pq>          then paste the certificate the CA issued, end with an empty line\n"
           "  wipe yes                             erase this device's keys and certificates\n"
           "  quit                                 leave (host builds)\n");
}

static const char *at_rest_note(void)
{
    switch (trust_port_keys_encrypted()) {
    case 1:  return "encrypted at rest";
    case 0:  return "NOT encrypted at rest — anyone who can read this device's storage can read them (development use only)";
    default: return "n/a";
    }
}

static void cmd_info(int full)
{
    int prev = trust_dump_enabled();
    trust_set_dump(full);
    printf("device '%s' (expected CN %s)\n", trust_node_name(), trust_node_cn());
    for (int m = SIG_CLASSICAL; m <= SIG_PQ; m++) {
        size_t ca_len, cert_len;
        const uint8_t *ca = trust_ca_pk((sig_mode_t)m, &ca_len);
        const uint8_t *cert = trust_node_cert((sig_mode_t)m, &cert_len);
        char fp[65];
        trust_fingerprint_hex(ca, ca_len, fp);
        printf("\n[%s]\n  baked-in CA public key: %zu bytes, SHA-256 %s\n", mode_name((sig_mode_t)m), ca_len, fp);
        if (full) trust_print_hex_block(stdout, "    ", ca, ca_len);
        if (cert) {
            printf("  this device's certificate:\n");
            trust_print_cert_info(stdout, "    ", cert, cert_len);
        } else {
            printf("  this device's certificate: none installed yet\n");
        }

        int rc = trust_port_load_identity((sig_mode_t)m, trust_node_name(), g_pk, g_sk);
        memset(g_sk, 0, sizeof(g_sk));
        if (rc == 0) {
            trust_fingerprint_hex(g_pk, trust_sig_pk_len((sig_mode_t)m), fp);
            printf("  secret key: stored on this device (public key SHA-256 %s)\n", fp);
        } else if (rc == TRUST_PORT_NO_KEYSTORE) {
            printf("  secret key: none (verify-only device)\n");
        } else if (rc == TRUST_PORT_NO_KEY) {
            printf("  secret key: none yet — run keygen\n");
        } else {
            printf("  secret key: unreadable\n");
        }
    }
    printf("\nsecret keys: %s\n", at_rest_note());
    trust_set_dump(prev);
}

/* Signs a fresh random challenge with sk and checks it under pk: proves the stored
 * secret key really is the private half of the certified public key. Uses g_der
 * as scratch for the signature. Returns 0 on success. */
static int sign_roundtrip(sig_mode_t m, const uint8_t *pk, const uint8_t *sk)
{
    static const char tag[] = "PQIOT-SELFTEST";
    uint8_t msg[sizeof(tag) + 32];
    size_t sig_len = 0;
    memcpy(msg, tag, sizeof(tag));
    if (trust_port_random(msg + sizeof(tag), 32) != 0) return -1;
    if (trust_backend_sign(m, sk, msg, sizeof(msg), g_der, &sig_len) != 0) return -1;
    return trust_backend_verify(m, pk, trust_sig_pk_len(m), msg, sizeof(msg), g_der, sig_len);
}

static void cmd_selftest(void)
{
    int failed = 0;
    printf("self-test of device '%s' (CN %s)\n", trust_node_name(), trust_node_cn());
    for (int m = SIG_CLASSICAL; m <= SIG_PQ; m++) {
        size_t cert_len;
        if (!trust_node_cert((sig_mode_t)m, &cert_len)) {
            printf("  %-9s : no certificate installed yet\n", mode_name((sig_mode_t)m));
        } else {
            int rc = trust_check_baked_cert((sig_mode_t)m);
            printf("  %-9s : cert %s\n", mode_name((sig_mode_t)m),
                   rc == 0 ? "OK — verifies under the baked-in CA public key" : "FAILED");
            if (rc != 0) { failed = 1; continue; }
        }

        /* If this device keeps a secret key, also check it belongs to the cert and works. */
        int rc = trust_load_node_identity((sig_mode_t)m, g_pk, g_sk);
        if (rc == TRUST_PORT_NO_KEYSTORE) {
            printf("            no secret key on this device (verify-only) — key check skipped\n");
        } else if (rc == TRUST_PORT_NO_KEY) {
            printf("            no secret key yet (run keygen)\n");
            failed = 1;
        } else if (rc == 0) {
            printf("            secret key present and matches the cert\n");
            if (sign_roundtrip((sig_mode_t)m, g_pk, g_sk) == 0) {
                printf("            sign/verify round trip: OK — the key can sign for this cert\n");
            } else {
                printf("            sign/verify round trip: FAILED\n");
                failed = 1;
            }
        } else {
            printf("            secret key check FAILED\n");
            failed = 1;
        }
        memset(g_sk, 0, sizeof(g_sk));
    }
    printf("self-test: %s\n", failed ? "FAILED" : "PASSED");
}

static void print_key_fingerprint(sig_mode_t m, const uint8_t *pk)
{
    char fp[65];
    trust_fingerprint_hex(pk, trust_sig_pk_len(m), fp);
    printf("  %-9s public key SHA-256: %s\n", mode_name(m), fp);
}

/* keygen / csr / install-cert / wipe only make sense when the device's certificate is not compiled in:
 * new keys would not match a baked-in cert. */
static int can_provision(void)
{
#ifdef TRUST_NODE_CERT_STORE
    return 1;
#else
    printf("this build has its certificate compiled in, so it cannot make new keys — provisioning needs a\n"
           "self-provisioning build (-DTRUST_NODE_CERT_STORE, see README)\n");
    return 0;
#endif
}

static void cmd_keygen(const char *args)
{
    if (!can_provision()) return;
    int force = strcmp(args, "force") == 0;
    if (*args && !force) { printf("usage: keygen [force]\n"); return; }

    int have = 0;
    for (int m = SIG_CLASSICAL; m <= SIG_PQ; m++) {
        int rc = trust_port_load_identity((sig_mode_t)m, trust_node_name(), g_pk, g_sk);
        memset(g_sk, 0, sizeof(g_sk));
        if (rc == TRUST_PORT_NO_KEYSTORE) { printf("this device has nowhere to keep a secret key\n"); return; }
        if (rc == 0) have = 1;
    }
    if (have && !force) {
        printf("this device already has a key. `keygen force` replaces it, which invalidates its certificates.\n");
        return;
    }

    printf("generating keys for '%s' ...\n", trust_node_name());
    fflush(stdout);
    if (trust_backend_keygen(SIG_CLASSICAL, g_pkc, g_skc) != 0 || trust_backend_keygen(SIG_PQ, g_pk, g_sk) != 0) {
        printf("key generation FAILED (no random source?) — nothing was stored\n");
        goto done;
    }
    if (trust_port_store_identity(SIG_CLASSICAL, trust_node_name(), g_pkc, g_skc) != 0 ||
        trust_port_store_identity(SIG_PQ, trust_node_name(), g_pk, g_sk) != 0) {
        printf("could not store the keys — keygen FAILED\n");
        goto done;
    }
    printf("keys generated and stored; the secret keys never leave this device.\n");
    print_key_fingerprint(SIG_CLASSICAL, g_pkc);
    print_key_fingerprint(SIG_PQ, g_pk);
    printf("  The CA operator must see these fingerprints when signing.\n");
    printf("  Secret keys are %s.\n", at_rest_note());
    printf("next: csr   (then have the CA sign it, then install-cert for each algorithm)\n");
done:
    memset(g_sk, 0, sizeof(g_sk));
    memset(g_skc, 0, sizeof(g_skc));
}

/* Builds this device's certificate request into g_der. 0 = ok (*len set), -1 = no keys / failure. */
static int build_csr(size_t *len)
{
    int rc = -1;
    if (trust_port_load_identity(SIG_CLASSICAL, trust_node_name(), g_pkc, g_skc) != 0 ||
        trust_port_load_identity(SIG_PQ, trust_node_name(), g_pk, g_sk) != 0) {
        printf("no keys on this device yet — run keygen first\n");
        goto done;
    }
    static const sig_mode_t modes[2] = { SIG_CLASSICAL, SIG_PQ };
    const uint8_t *pks[2] = { g_pkc, g_pk }, *sks[2] = { g_skc, g_sk };
    printf("building the certificate request (signing the proof of possession) ...\n");
    fflush(stdout);
    if (trust_csr_build(trust_node_name(), trust_node_cn(), 2, modes, pks, sks, g_der, sizeof(g_der), len) != 0) {
        printf("could not build the request\n");
        goto done;
    }
    rc = 0;
done:
    memset(g_sk, 0, sizeof(g_sk));
    memset(g_skc, 0, sizeof(g_skc));
    return rc;
}

static void cmd_csr(void)
{
    if (!can_provision()) return;
    size_t len = 0;
    if (build_csr(&len) != 0) return;
    printf("certificate request for '%s' (CN %s), %zu bytes. Give the CA operator this:\n",
           trust_node_name(), trust_node_cn(), len);
    print_key_fingerprint(SIG_CLASSICAL, g_pkc);
    print_key_fingerprint(SIG_PQ, g_pk);
    trust_print_pem(stdout, "", "PQIOT CERTIFICATE REQUEST", g_der, len);
    printf("save it as %s.csr on the CA machine, run `ca_tool sign`, then install-cert each issued cert here\n",
           trust_node_name());
}

static int g_install_quiet;   /* set while polling: don't repeat the same refusal every few seconds */

/* Checks the certificate in g_der[0..len) against the baked-in CA and this device's own key,
 * stores it, reads it back. Returns 0 when installed. */
static int install_der(sig_mode_t mode, size_t len)
{
    int rc = trust_port_load_identity(mode, trust_node_name(), g_pk2, g_sk);
    memset(g_sk, 0, sizeof(g_sk));
    if (rc == TRUST_PORT_NO_KEYSTORE) { printf("this device has nowhere to store a certificate\n"); return -1; }
    if (rc != 0) { printf("no %s key on this device yet — run keygen first\n", mode_name(mode)); return -1; }

    size_t pk_len = 0;
    if (trust_verify_peer_cert(mode, g_der, len, trust_node_cn(), g_pk, sizeof(g_pk), &pk_len) < 0) {
        if (!g_install_quiet) printf("REJECTED  (not issued by the baked-in CA, or not for this device's CN)\n");
        return -1;
    }
    if (pk_len != trust_sig_pk_len(mode) || memcmp(g_pk, g_pk2, pk_len) != 0) {
        if (!g_install_quiet) printf("REJECTED  (this certificate is for a different key than the one generated here)\n");
        return -1;
    }
    if (trust_port_store_cert(mode, trust_node_name(), g_der, len) != 0) {
        printf("could not store the certificate\n");
        return -1;
    }
    if (trust_check_baked_cert(mode) != 0) { printf("stored, but reading it back FAILED\n"); return -1; }
    printf("INSTALLED  %s certificate for '%s'\n", mode_name(mode), trust_node_name());
    return 0;
}

static void cmd_install_cert(const client_io_t *io, char *args)
{
    if (!can_provision()) return;
    char *mode_s = strtok(args, " \t");
    sig_mode_t mode;
    if (mode_s && strcmp(mode_s, "classical") == 0)      mode = SIG_CLASSICAL;
    else if (mode_s && strcmp(mode_s, "pq") == 0)        mode = SIG_PQ;
    else { printf("usage: install-cert <classical|pq>\n"); return; }

    int rc = trust_port_load_identity(mode, trust_node_name(), g_pk2, g_sk);
    memset(g_sk, 0, sizeof(g_sk));
    if (rc == TRUST_PORT_NO_KEYSTORE) { printf("this device has nowhere to store a certificate\n"); return; }
    if (rc != 0) { printf("no %s key on this device yet — run keygen first\n", mode_name(mode)); return; }

    long len = read_certificate(io);
    if (len < 0) return;
    printf("received %ld bytes of DER\n", len);
    (void)install_der(mode, (size_t)len);
}

/* ── network enrollment ──────────────────────────────────────────────── */

static int have_any_key(void)
{
    int have = 0;
    for (int m = SIG_CLASSICAL; m <= SIG_PQ; m++) {
        int rc = trust_port_load_identity((sig_mode_t)m, trust_node_name(), g_pk, g_sk);
        memset(g_sk, 0, sizeof(g_sk));
        if (rc == 0) have = 1;
    }
    return have;
}

static const char *enroll_status_text(int status)
{
    switch (status) {
    case ENROLL_OK:        return "accepted";
    case ENROLL_NOT_READY: return "not approved yet";
    case ENROLL_REJECTED:  return "rejected as malformed";
    case ENROLL_BUSY:      return "service busy or rate-limited — try again later";
    default:               return "unknown reply";
    }
}

static int net_ready(const client_io_t *io)
{
    if (!can_provision()) return 0;
    if (!io->net_exchange) {
        printf("this build has no network transport — use `csr` and `install-cert` instead\n");
        return 0;
    }
    return 1;
}

/* One FETCH + install attempt for each mode not yet in `*have` (bit per sig_mode_t).
 * Returns 0 normally, -1 if the service could not be reached. `verbose`: also report "not approved yet". */
static int fetch_missing(const client_io_t *io, unsigned *have, int verbose)
{
    for (int m = SIG_CLASSICAL; m <= SIG_PQ; m++) {
        if (*have & (1u << m)) continue;
        sig_mode_t mode = (sig_mode_t)m;
        memcpy(g_paste, ENROLL_MAGIC, ENROLL_MAGIC_LEN);
        g_paste[ENROLL_MAGIC_LEN] = ENROLL_OP_FETCH;
        memset(g_paste + ENROLL_MAGIC_LEN + 1, 0, CSR_NODE_LEN);
        strncpy(g_paste + ENROLL_MAGIC_LEN + 1, trust_node_name(), CSR_NODE_LEN - 1);
        g_paste[ENROLL_MAGIC_LEN + 1 + CSR_NODE_LEN] = (char)m;

        size_t rlen = 0;
        if (io->net_exchange((const uint8_t *)g_paste, ENROLL_MAGIC_LEN + 1 + CSR_NODE_LEN + 1,
                             g_der, sizeof(g_der), &rlen) != 0) {
            printf("could not reach the enrollment service\n");
            return -1;
        }
        if (rlen < 1) {
            printf("the enrollment service closed the connection without answering (see its log)\n");
            return -1;
        }
        if (g_der[0] != ENROLL_OK) {
            if (verbose) printf("%s certificate: %s\n", mode_name(mode), enroll_status_text(g_der[0]));
            continue;
        }
        if (rlen < 5) { if (verbose) printf("%s certificate: malformed reply\n", mode_name(mode)); continue; }
        size_t clen = (size_t)g_der[1] | (size_t)g_der[2] << 8 | (size_t)g_der[3] << 16 | (size_t)g_der[4] << 24;
        if (clen == 0 || clen > MAX_CERT_DER || clen != rlen - 5) { if (verbose) printf("%s certificate: malformed reply\n", mode_name(mode)); continue; }
        memmove(g_der, g_der + 5, clen);
        if (!g_install_quiet) printf("received a %s certificate (%zu bytes)\n", mode_name(mode), clen);
        if (install_der(mode, clen) == 0) *have |= 1u << m;
    }
    return 0;
}

#define POLL_MS          3000u
#define POLL_MAX_MS      (10u * 60u * 1000u)   /* give up waiting after ten minutes */
#define POLL_MAX_ERRORS  5

static void cmd_enroll_fetch(const client_io_t *io)
{
    if (!net_ready(io)) return;
    unsigned have = 0;
    g_install_quiet = 0;
    if (fetch_missing(io, &have, 1) != 0) return;
    if (have == 3u) printf("enrollment complete — run `selftest` to check\n");
    else if (have == 0) printf("nothing installed yet — ask the CA operator whether the request was approved\n");
}

static void cmd_enroll(const client_io_t *io, const char *args)
{
    int wait = 1;
    if (*args) {
        if (strcmp(args, "nowait") != 0) { printf("usage: enroll [nowait]\n"); return; }
        wait = 0;
    }
    if (!net_ready(io)) return;
    if (!have_any_key()) cmd_keygen("");
    if (!have_any_key()) return;

    size_t len = 0;
    if (build_csr(&len) != 0) return;
    if (ENROLL_HDR_SUBMIT + len > sizeof(g_paste)) { printf("request too large\n"); return; }

    memcpy(g_paste, ENROLL_MAGIC, ENROLL_MAGIC_LEN);
    g_paste[ENROLL_MAGIC_LEN] = ENROLL_OP_SUBMIT;
    for (int i = 0; i < 4; i++) g_paste[ENROLL_MAGIC_LEN + 1 + i] = (char)((len >> (8 * i)) & 0xff);
    memcpy(g_paste + ENROLL_HDR_SUBMIT, g_der, len);

    printf("sending the certificate request for '%s' (%zu bytes) ...\n", trust_node_name(), len);
    fflush(stdout);
    size_t rlen = 0;
    if (io->net_exchange((const uint8_t *)g_paste, ENROLL_HDR_SUBMIT + len, g_der, sizeof(g_der), &rlen) != 0) {
        printf("could not reach the enrollment service\n");
        return;
    }
    if (rlen < 1) {
        printf("the enrollment service closed the connection without answering (see its log)\n");
        return;
    }
    printf("enrollment service: %s\n", enroll_status_text(g_der[0]));
    if (g_der[0] != ENROLL_OK) return;
    printf("The CA operator must now approve it and compare these fingerprints with what ca_tool shows:\n");
    print_key_fingerprint(SIG_CLASSICAL, g_pkc);
    print_key_fingerprint(SIG_PQ, g_pk);

    if (!wait || !io->wait_ms) {
        printf("next (after approval): enroll-fetch\n");
        return;
    }
    printf("waiting for the approval — the certificates will be installed automatically (press any key to stop) ...\n");
    fflush(stdout);
    unsigned have = 0, waited = 0;
    int errors = 0;
    g_install_quiet = 0;
    while (have != 3u && waited < POLL_MAX_MS) {
        if (io->wait_ms(POLL_MS)) { printf("stopped waiting — run `enroll-fetch` later\n"); break; }
        waited += POLL_MS;
        unsigned before = have;
        if (fetch_missing(io, &have, 0) != 0) {
            if (++errors >= POLL_MAX_ERRORS) { printf("giving up — run `enroll-fetch` when the network is back\n"); break; }
        } else {
            errors = 0;
        }
        if (have != before) g_install_quiet = 0; else g_install_quiet = 1;
    }
    g_install_quiet = 0;
    if (have == 3u) printf("enrollment complete — run `selftest` to check\n");
    else if (waited >= POLL_MAX_MS) printf("no approval after %u minutes — run `enroll-fetch` later\n", POLL_MAX_MS / 60000u);
}

static void cmd_wipe(const char *args)
{
    if (!can_provision()) return;
    if (strcmp(args, "yes") != 0) { printf("this erases this device's keys and certificates. Type: wipe yes\n"); return; }
    int rc = trust_port_erase_all(trust_node_name());
    if (rc == TRUST_PORT_NO_KEYSTORE) printf("this device keeps no keys\n");
    else printf(rc == 0 ? "erased: all keys and certificates of this device are gone\n" : "erase FAILED\n");
}

static void cmd_verify(const client_io_t *io, char *args)
{
    char *mode_s = strtok(args, " \t");
    char *cn = strtok(NULL, " \t");
    sig_mode_t mode;
    if (mode_s && strcmp(mode_s, "classical") == 0)      mode = SIG_CLASSICAL;
    else if (mode_s && strcmp(mode_s, "pq") == 0)        mode = SIG_PQ;
    else { printf("usage: verify <classical|pq> [expected_cn]\n"); return; }

    long len = read_certificate(io);
    if (len < 0) return;
    printf("received %ld bytes of DER\n", len);

    size_t pk_len = 0;
    if (trust_verify_peer_cert(mode, g_der, (size_t)len, cn, g_pk, sizeof(g_pk), &pk_len) < 0) {
        printf("REJECTED  (not issued by the baked-in CA, or wrong identity)\n");
        return;
    }
    char subject[64] = "?", fp[65];
    der_cert_subject_cn(g_der, (size_t)len, subject, sizeof(subject));
    trust_fingerprint_hex(g_pk, pk_len, fp);
    printf("ACCEPTED\n  algorithm  : %s\n  subject CN : %s\n  public key : %zu bytes, SHA-256 %s\n",
           mode_name(mode), subject, pk_len, fp);
}

int client_console_run(const client_io_t *io)
{
    char line[LINE_MAX_CHARS];

    printf("\nPQ-IoT client — device '%s'. Type 'help'.\n", trust_node_name());
    for (;;) {
        printf("> ");
        fflush(stdout);
        int n = read_line(io, line, sizeof(line), io->echo);
        if (n < 0) return 0;
        if (n == 0) continue;

        char *cmd = strtok(line, " \t");
        char *rest = strtok(NULL, "");
        char empty[1] = "";
        if (!rest) rest = empty;

        if      (strcmp(cmd, "help") == 0)     cmd_help();
        else if (strcmp(cmd, "info") == 0)     cmd_info(strcmp(rest, "full") == 0);
        else if (strcmp(cmd, "selftest") == 0) cmd_selftest();
        else if (strcmp(cmd, "verify") == 0)   cmd_verify(io, rest);
        else if (strcmp(cmd, "keygen") == 0)   cmd_keygen(rest);
        else if (strcmp(cmd, "csr") == 0)      cmd_csr();
        else if (strcmp(cmd, "enroll") == 0)       cmd_enroll(io, rest);
        else if (strcmp(cmd, "enroll-fetch") == 0) cmd_enroll_fetch(io);
        else if (strcmp(cmd, "install-cert") == 0) cmd_install_cert(io, rest);
        else if (strcmp(cmd, "wipe") == 0)     cmd_wipe(rest);
        else if (strcmp(cmd, "quit") == 0)     return 0;
        else printf("unknown command '%s' — type 'help'\n", cmd);
    }
}
