/*
 * ca_tool.c — CA administration and node enrollment (human-approved).
 *
 * This is where trust is CREATED. Nothing is signed without an operator
 * approving it here, on the CA machine; the running gateway/server never
 * touch the CA secret key and never issue certs.
 *
 *   ca_tool init    [--force] [--no-passphrase]
 *       Generate the CA keypair (Ed25519 + ML-DSA-65) into
 *       <pki>/ca_identity_{classical,pq}.key (secret, 0600), encrypted with a
 *       passphrase you choose (Argon2id + XSalsa20-Poly1305; `sign` asks for it).
 *       --no-passphrase stores it unencrypted (demo/tests ONLY). Writes the
 *       public halves to <pki>/ca_pk_{classical,pq}.bin (distributable). Also
 *       writes a self-signed <pki>/ca_root_*.der for inspection with openssl —
 *       it is NOT baked in or sent on the wire.
 *
 *   ca_tool protect
 *       Encrypts an existing plaintext CA key with a passphrase you choose, in place — the CA
 *       identity does not change, so every embedded CA public key and issued cert stays valid.
 *       On an already-encrypted key it changes the passphrase (asks for the old one first).
 *
 *   ca_tool keygen  --node NAME [--cn CN] [--force]
 *       Run ON THE NODE. Generates the node's own keypairs into
 *       <pki>/NAME_identity_{classical,pq}.key (secret, 0600 — never leaves
 *       the node) and a certificate request <pki>/NAME.csr, self-signed with
 *       those keys as proof of possession. Prints each key's fingerprint:
 *       compare it with what the CA operator sees.
 *
 *   ca_tool sign    <NAME.csr> [--assume-yes]
 *       (the request may be the binary file or its PEM armour, as a device that
 *       generated its own keys prints it.) Run on the CA machine by a human. Verifies the request's proof of
 *       possession, shows node / CN / algorithm / key fingerprint, and only
 *       issues the cert if the operator types the first 8 hex characters of
 *       the fingerprint. Writes <pki>/NAME_{classical,pq}.crt.der and appends
 *       to <pki>/issued.log. --assume-yes skips the prompt (demo/tests ONLY).
 *
 *   ca_tool embed   --node NAME [--cn CN] [--ca-only]
 *       Verifies the node's certs under the CA public key and writes the
 *       build-time trust headers: <gen>/ca_pk.h (CA public keys),
 *       <gen>/NAME/node_id.h (its name and CN) and <gen>/NAME/node_cert.h
 *       (this node's certs). --ca-only writes just the first two: for a device
 *       that generates its own keys and receives its cert after the build — see
 *       trust/include/trust_anchor.h. Needs only the public files, so it can
 *       run on the node's build machine.
 *
 *   ca_tool verify  <classical|pq> <cert.der> [expected_cn]
 *       Checks a cert under <pki>/ca_pk_*.bin.
 *
 * Options (all commands): --pki-dir D (default $PQ_PKI_DIR or "pki"),
 * --gen-dir G (embed; default trust/generated).
 *
 * CSR file (little-endian):
 *   "PQIOTCSR" | version=1 | node[16] | cn[32] | count
 *   count x { mode(1) | pk_len(2) | pk | sig_len(2) | sig }
 * sig = sign("PQIOT-CSR-v1\0" | node[16] | cn[32] | mode | pk) under the
 * node's own key for that mode.
 */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE   /* POSIX file APIs / strncasecmp under -std=c11 */
#endif

#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <strings.h>
#include <stdint.h>
#include <errno.h>
#include <ctype.h>
#include <time.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <termios.h>
#include <sodium.h>

#include "session-management/session_ctx.h"
#include "Crypto/include/crypto_api.h"
#include "ca/include/ca.h"
#include "trust/include/der_min.h"
#include "trust/include/trust_anchor.h"
#include "trust/include/csr.h"
#include "trust/include/codec.h"

#define CSR_MAX       16384
#define SIG_MAX       DILITHIUM_SIG_SIZE
#define KEYFILE_MAX   (1952 + 4032)

/* Passphrase-protected CA key file:
 *   "PQCAK1" | salt[16] | ops(u32 LE) | mem_KiB(u32 LE) | nonce[24] | secretbox(pk||sk)
 * The key is Argon2id(passphrase, salt, ops, mem); the CA key itself is random and does not
 * depend on the passphrase, so the passphrase can change without changing the CA identity. */
#define CAK_MAGIC       "PQCAK1"
#define CAK_MAGIC_LEN   6
#define CAK_HDR_LEN     (CAK_MAGIC_LEN + crypto_pwhash_SALTBYTES + 4 + 4 + crypto_secretbox_NONCEBYTES)
#define CAK_FILE_MAX    (CAK_HDR_LEN + KEYFILE_MAX + crypto_secretbox_MACBYTES)
#define PASS_MIN_LEN    12
#define PASS_MAX_LEN    256

static const sig_mode_t MODES[2] = { SIG_CLASSICAL, SIG_PQ };

static const char *mode_tag(sig_mode_t m)  { return m == SIG_PQ ? "pq" : "classical"; }
static const char *mode_name(sig_mode_t m) { return m == SIG_PQ ? "ML-DSA-65" : "Ed25519"; }

/* ── options ──────────────────────────────────────────────────────────── */
typedef struct {
    const char *pki_dir;
    const char *gen_dir;
    const char *node;
    const char *cn;
    int force;
    int assume_yes;
    int ca_only;
    int no_passphrase;   /* init: store the CA key unencrypted (demo/tests ONLY) */
} opts_t;

/* ── small file / string helpers ──────────────────────────────────────── */
static int die(const char *msg)
{
    fprintf(stderr, "ca_tool: %s\n", msg);
    return 1;
}

static int path_join(char *out, size_t cap, const char *dir, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));
static int path_join(char *out, size_t cap, const char *dir, const char *fmt, ...)
{
    char name[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(name, sizeof(name), fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof(name)) return -1;
    n = snprintf(out, cap, "%s/%s", dir, name);
    return (n < 0 || (size_t)n >= cap) ? -1 : 0;
}

static int mkdir_p(const char *dir)
{
    char tmp[512];
    if (snprintf(tmp, sizeof(tmp), "%s", dir) >= (int)sizeof(tmp)) return -1;
    for (char *p = tmp + 1; *p; p++) {
        if (*p != '/') continue;
        *p = '\0';
        if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
        *p = '/';
    }
    return (mkdir(tmp, 0755) != 0 && errno != EEXIST) ? -1 : 0;
}

/* mode 0600 for secrets. Without `overwrite`, refuses to clobber an existing file. */
static int write_file(const char *path, const uint8_t *buf, size_t len, mode_t mode, int overwrite)
{
    int fd = open(path, O_WRONLY | O_CREAT | (overwrite ? O_TRUNC : O_EXCL), mode);
    if (fd < 0) {
        if (errno == EEXIST) fprintf(stderr, "ca_tool: %s already exists (use --force to replace)\n", path);
        else                 perror(path);
        return -1;
    }
    size_t done = 0;
    while (done < len) {
        ssize_t w = write(fd, buf + done, len - done);
        if (w < 0) { if (errno == EINTR) continue; perror(path); close(fd); return -1; }
        done += (size_t)w;
    }
    if (close(fd) != 0) { perror(path); return -1; }
    return 0;
}

static int file_exists(const char *path) { return access(path, F_OK) == 0; }

/* Reads a whole file into buf (cap bytes max). Returns length, or -1. */
static long read_file(const char *path, uint8_t *buf, size_t cap)
{
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); return -1; }
    size_t n = fread(buf, 1, cap, f);
    int more = (fgetc(f) != EOF);
    fclose(f);
    if (more) { fprintf(stderr, "ca_tool: %s is larger than %zu bytes\n", path, cap); return -1; }
    return (long)n;
}

static void fingerprint(const uint8_t *pk, size_t len, char out[65])
{
    uint8_t h[crypto_hash_sha256_BYTES];
    crypto_hash_sha256(h, pk, len);
    for (int i = 0; i < 32; i++) sprintf(out + 2 * i, "%02x", h[i]);
    out[64] = '\0';
}

static void print_fingerprint(const char *indent, const char fp[65])
{
    printf("%s", indent);
    for (int i = 0; i < 64; i += 8) printf("%.8s%s", fp + i, i < 56 ? " " : "\n");
}

static int valid_node_name(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n >= CSR_NODE_LEN) return 0;
    for (size_t i = 0; i < n; i++)
        if (!(islower((unsigned char)s[i]) || isdigit((unsigned char)s[i]) || s[i] == '-' || s[i] == '_'))
            return 0;
    return 1;
}

static int valid_cn(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n >= CSR_CN_LEN) return 0;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)s[i] < 0x20 || (unsigned char)s[i] > 0x7E) return 0;
    return strcmp(s, TRUST_CN_CA) != 0;   /* nobody else may claim to be the CA */
}

/* Default CN for the demo topology's node names. */
static const char *default_cn(const char *node)
{
    if (strcmp(node, "server") == 0)  return TRUST_CN_SERVER;
    if (strcmp(node, "gateway") == 0) return TRUST_CN_GATEWAY;
    if (strcmp(node, "client") == 0)  return TRUST_CN_CLIENT;
    return NULL;
}

/* ── CA key passphrase ────────────────────────────────────────────────── */
static char g_pass[PASS_MAX_LEN + 1];   /* asked for once per run, wiped at exit */
static int  g_have_pass;
static int  g_ca_key_encrypted;         /* set when the CA key was read from / written to an encrypted file */

static void wipe_passphrase(void) { sodium_memzero(g_pass, sizeof(g_pass)); g_have_pass = 0; }

/* Reads one line without echo when stdin is a terminal; from a pipe otherwise
 * (so scripts can feed it — never from argv or the environment, which leak). */
static int read_secret_line(const char *prompt, char *out, size_t cap)
{
    struct termios old, quiet;
    int tty = isatty(STDIN_FILENO), restore = 0;
    fputs(prompt, stderr);
    fflush(stderr);
    if (tty && tcgetattr(STDIN_FILENO, &old) == 0) {
        quiet = old;
        quiet.c_lflag &= ~(tcflag_t)ECHO;
        if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet) == 0) restore = 1;
    }
    char *r = fgets(out, (int)cap, stdin);
    if (restore) { tcsetattr(STDIN_FILENO, TCSAFLUSH, &old); fputc('\n', stderr); }
    if (!r) return -1;
    out[strcspn(out, "\r\n")] = '\0';
    return 0;
}

/* Fills g_pass. `creating`: ask twice and enforce a minimum length. */
static int get_passphrase(int creating)
{
    if (g_have_pass) return 0;
    if (read_secret_line(creating ? "New CA passphrase: " : "CA passphrase: ", g_pass, sizeof(g_pass)) < 0)
        return die("could not read the passphrase");
    if (creating) {
        char again[PASS_MAX_LEN + 1];
        if (strlen(g_pass) < PASS_MIN_LEN) {
            wipe_passphrase();
            fprintf(stderr, "ca_tool: passphrase must be at least %d characters\n", PASS_MIN_LEN);
            return 1;
        }
        if (read_secret_line("Repeat passphrase: ", again, sizeof(again)) < 0 || strcmp(again, g_pass) != 0) {
            sodium_memzero(again, sizeof(again));
            wipe_passphrase();
            return die("passphrases do not match");
        }
        sodium_memzero(again, sizeof(again));
    } else if (g_pass[0] == '\0') {
        return die("empty passphrase");
    }
    g_have_pass = 1;
    return 0;
}

static void put_u32(uint8_t *p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i)); }
static uint32_t get_u32(const uint8_t *p)   { uint32_t v = 0; for (int i = 0; i < 4; i++) v |= (uint32_t)p[i] << (8 * i); return v; }

/* pk||sk (len bytes) -> encrypted key file image. Returns its length, or -1. */
static long cak_seal(const uint8_t *plain, size_t len, uint8_t *out, size_t cap)
{
    const unsigned long long ops = crypto_pwhash_OPSLIMIT_MODERATE;
    const size_t mem = crypto_pwhash_MEMLIMIT_MODERATE;
    if (CAK_HDR_LEN + len + crypto_secretbox_MACBYTES > cap) return -1;
    uint8_t *salt = out + CAK_MAGIC_LEN, *nonce = out + CAK_MAGIC_LEN + crypto_pwhash_SALTBYTES + 8;
    memcpy(out, CAK_MAGIC, CAK_MAGIC_LEN);
    randombytes_buf(salt, crypto_pwhash_SALTBYTES);
    put_u32(salt + crypto_pwhash_SALTBYTES, (uint32_t)ops);
    put_u32(salt + crypto_pwhash_SALTBYTES + 4, (uint32_t)(mem / 1024));
    randombytes_buf(nonce, crypto_secretbox_NONCEBYTES);

    uint8_t key[crypto_secretbox_KEYBYTES];
    if (crypto_pwhash(key, sizeof(key), g_pass, strlen(g_pass), salt, ops, mem,
                      crypto_pwhash_ALG_ARGON2ID13) != 0) {
        fprintf(stderr, "ca_tool: out of memory deriving the passphrase key\n");
        return -1;
    }
    crypto_secretbox_easy(out + CAK_HDR_LEN, plain, len, nonce, key);
    sodium_memzero(key, sizeof(key));
    return (long)(CAK_HDR_LEN + len + crypto_secretbox_MACBYTES);
}

/* Encrypted key file image -> pk||sk. Returns plaintext length, or -1 (wrong passphrase / damaged). */
static long cak_open(const uint8_t *in, size_t in_len, uint8_t *plain, size_t cap)
{
    if (in_len < CAK_HDR_LEN + crypto_secretbox_MACBYTES) return -1;
    size_t len = in_len - CAK_HDR_LEN - crypto_secretbox_MACBYTES;
    if (len > cap) return -1;
    const uint8_t *salt = in + CAK_MAGIC_LEN, *nonce = in + CAK_MAGIC_LEN + crypto_pwhash_SALTBYTES + 8;
    unsigned long long ops = get_u32(salt + crypto_pwhash_SALTBYTES);
    size_t mem = (size_t)get_u32(salt + crypto_pwhash_SALTBYTES + 4) * 1024;
    if (ops < crypto_pwhash_OPSLIMIT_MIN || mem < crypto_pwhash_MEMLIMIT_MIN) return -1;   /* no downgraded files */

    uint8_t key[crypto_secretbox_KEYBYTES];
    if (crypto_pwhash(key, sizeof(key), g_pass, strlen(g_pass), salt, ops, mem,
                      crypto_pwhash_ALG_ARGON2ID13) != 0) return -1;
    int rc = crypto_secretbox_open_easy(plain, in + CAK_HDR_LEN, in_len - CAK_HDR_LEN, nonce, key);
    sodium_memzero(key, sizeof(key));
    return rc == 0 ? (long)len : -1;
}

/* Loads <dir>/<name>_identity_<mode>.key (pk||sk), decrypting it first if it is passphrase-protected. */
static int load_identity(const char *dir, const char *name, sig_mode_t m, uint8_t *pk, uint8_t *sk)
{
    char path[512];
    uint8_t buf[CAK_FILE_MAX + 1];
    size_t pk_len = trust_sig_pk_len(m), sk_len = trust_sig_sk_len(m);
    if (path_join(path, sizeof(path), dir, "%s_identity_%s.key", name, mode_tag(m)) < 0) return -1;
    long n = read_file(path, buf, sizeof(buf));
    if (n < 0) return -1;
    if (n >= CAK_MAGIC_LEN && memcmp(buf, CAK_MAGIC, CAK_MAGIC_LEN) == 0) {
        uint8_t plain[KEYFILE_MAX];
        if (get_passphrase(0) != 0) return -1;
        long pn = cak_open(buf, (size_t)n, plain, sizeof(plain));
        if (pn < 0) {
            sleep(1);   /* slow down guessing */
            fprintf(stderr, "ca_tool: could not unlock %s — wrong passphrase or damaged file\n", path);
            return -1;
        }
        memcpy(buf, plain, (size_t)pn);
        sodium_memzero(plain, sizeof(plain));
        n = pn;
        if (strcmp(name, "ca") == 0) g_ca_key_encrypted = 1;
    }
    if ((size_t)n != pk_len + sk_len) {
        fprintf(stderr, "ca_tool: %s has the wrong size (%ld, want %zu)\n", path, n, pk_len + sk_len);
        return -1;
    }
    memcpy(pk, buf, pk_len);
    memcpy(sk, buf + pk_len, sk_len);
    return 0;
}

/* Generates a keypair for mode m and writes <dir>/<name>_identity_<m>.key. */
static int generate_identity(const opts_t *o, const char *name, sig_mode_t m, uint8_t *pk, uint8_t *sk)
{
    session_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.sig_mode = m;
    if (sig_keygen(&ctx, pk, sk) != CRYPTO_OK) {
        fprintf(stderr, "ca_tool: sig_keygen failed for %s\n", mode_name(m));
        return -1;
    }
    size_t pk_len = trust_sig_pk_len(m), sk_len = trust_sig_sk_len(m);
    uint8_t buf[KEYFILE_MAX];
    memcpy(buf, pk, pk_len);
    memcpy(buf + pk_len, sk, sk_len);

    char path[512];
    if (path_join(path, sizeof(path), o->pki_dir, "%s_identity_%s.key", name, mode_tag(m)) < 0) return -1;
    int rc;
    if (strcmp(name, "ca") == 0 && !o->no_passphrase) {
        uint8_t sealed[CAK_FILE_MAX];
        if (get_passphrase(1) != 0) { sodium_memzero(buf, sizeof(buf)); return -1; }
        long sn = cak_seal(buf, pk_len + sk_len, sealed, sizeof(sealed));
        rc = sn < 0 ? -1 : write_file(path, sealed, (size_t)sn, 0600, o->force);
        sodium_memzero(sealed, sizeof(sealed));
        if (rc == 0) printf("  wrote %s (secret, mode 0600, encrypted with your passphrase)\n", path);
    } else {
        rc = write_file(path, buf, pk_len + sk_len, 0600, o->force);
        if (rc == 0) printf("  wrote %s (secret, mode 0600)\n", path);
    }
    sodium_memzero(buf, sizeof(buf));
    return rc;
}

static int key_files_exist(const opts_t *o, const char *name)
{
    char path[512];
    for (int i = 0; i < 2; i++) {
        if (path_join(path, sizeof(path), o->pki_dir, "%s_identity_%s.key", name, mode_tag(MODES[i])) < 0) return 1;
        if (file_exists(path)) {
            fprintf(stderr, "ca_tool: %s already exists (use --force to replace)\n", path);
            return 1;
        }
    }
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * init
 * ══════════════════════════════════════════════════════════════════════ */
static int cmd_init(const opts_t *o)
{
    if (mkdir_p(o->pki_dir) != 0) { perror(o->pki_dir); return 1; }
    if (!o->force && key_files_exist(o, "ca")) return 1;
    if (ca_global_init() != CRYPTO_OK) return die("ca_global_init failed");

    if (o->no_passphrase)
        printf("WARNING: --no-passphrase — the CA secret key is stored UNENCRYPTED. Demo/tests ONLY.\n\n");
    else
        printf("The CA secret key will be encrypted with a passphrase (min %d characters).\n"
               "If you lose it the CA is lost: every node would need a new CA and new certs.\n\n", PASS_MIN_LEN);
    int rc = 0;
    for (int i = 0; i < 2 && rc == 0; i++) {
        sig_mode_t m = MODES[i];
        uint8_t pk[1952], sk[4032];
        printf("CA %s keypair:\n", mode_name(m));
        if (generate_identity(o, "ca", m, pk, sk) < 0) { rc = 1; break; }

        char path[512];
        if (path_join(path, sizeof(path), o->pki_dir, "ca_pk_%s.bin", mode_tag(m)) < 0 ||
            write_file(path, pk, trust_sig_pk_len(m), 0644, 1) < 0) { rc = 1; break; }
        printf("  wrote %s (public)\n", path);

        /* Self-signed root, for `openssl x509 -inform der -text` only. */
        session_ctx_t ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.sig_mode = m;
        ca_identity_t *id = NULL;
        uint8_t der[MAX_CERT_DER_SIZE];
        size_t der_len = 0;
        if (ca_import_identity(&ctx, m, pk, trust_sig_pk_len(m), sk, trust_sig_sk_len(m), &id) != CRYPTO_OK ||
            ca_issue_cert(&ctx, id, ca_identity_pkey(id), TRUST_CN_CA, TRUST_CN_CA,
                          der, sizeof(der), &der_len) != CRYPTO_OK) {
            fprintf(stderr, "ca_tool: could not build the CA root cert for %s "
                            "(PQ needs oqsprovider — is OPENSSL_MODULES set?)\n", mode_name(m));
            ca_free_identity(id);
            rc = 1;
            break;
        }
        ca_free_identity(id);
        if (path_join(path, sizeof(path), o->pki_dir, "ca_root_%s.der", mode_tag(m)) < 0 ||
            write_file(path, der, der_len, 0644, 1) < 0) { rc = 1; break; }
        printf("  wrote %s (for inspection only)\n", path);

        char fp[65];
        fingerprint(pk, trust_sig_pk_len(m), fp);
        printf("  CA public key fingerprint (SHA-256):\n");
        print_fingerprint("    ", fp);
        sodium_memzero(sk, sizeof(sk));
    }
    ca_global_cleanup();
    return rc;
}

/* ══════════════════════════════════════════════════════════════════════
 * protect — passphrase-encrypt (or re-key) the CA secret key files in place
 * ══════════════════════════════════════════════════════════════════════ */
static int cmd_protect(const opts_t *o)
{
    uint8_t plain[2][KEYFILE_MAX];
    char path[2][512];
    long plen[2] = { 0, 0 };
    int was_encrypted = 0, rc = 1;

    for (int i = 0; i < 2; i++) {
        sig_mode_t m = MODES[i];
        uint8_t buf[CAK_FILE_MAX + 1];
        if (path_join(path[i], sizeof(path[i]), o->pki_dir, "ca_identity_%s.key", mode_tag(m)) < 0) goto out;
        long n = read_file(path[i], buf, sizeof(buf));
        if (n < 0) goto out;
        if (n >= CAK_MAGIC_LEN && memcmp(buf, CAK_MAGIC, CAK_MAGIC_LEN) == 0) {
            was_encrypted = 1;
            if (get_passphrase(0) != 0) goto out;
            plen[i] = cak_open(buf, (size_t)n, plain[i], sizeof(plain[i]));
            if (plen[i] < 0) { sleep(1); fprintf(stderr, "ca_tool: could not unlock %s — wrong passphrase or damaged file\n", path[i]); goto out; }
        } else if ((size_t)n == trust_sig_pk_len(m) + trust_sig_sk_len(m)) {
            memcpy(plain[i], buf, (size_t)n);
            plen[i] = n;
        } else {
            fprintf(stderr, "ca_tool: %s has an unexpected size (%ld)\n", path[i], n);
            goto out;
        }
        sodium_memzero(buf, sizeof(buf));
    }
    wipe_passphrase();   /* the old one is done with */

    printf(was_encrypted ? "Changing the CA key passphrase.\n"
                         : "The CA key is stored UNENCRYPTED; it will be encrypted with a passphrase.\n");
    printf("If you lose the passphrase the CA is lost: every node would need a new CA and new certs.\n\n");
    if (get_passphrase(1) != 0) goto out;

    uint8_t sealed[2][CAK_FILE_MAX];
    long slen[2];
    for (int i = 0; i < 2; i++) {      /* seal and check both before replacing either file */
        uint8_t back[KEYFILE_MAX];
        slen[i] = cak_seal(plain[i], (size_t)plen[i], sealed[i], sizeof(sealed[i]));
        long bn = slen[i] < 0 ? -1 : cak_open(sealed[i], (size_t)slen[i], back, sizeof(back));
        int good = bn == plen[i] && sodium_memcmp(back, plain[i], (size_t)bn) == 0;
        sodium_memzero(back, sizeof(back));
        if (!good) { fprintf(stderr, "ca_tool: could not encrypt %s — nothing changed\n", path[i]); goto out; }
    }
    for (int i = 0; i < 2; i++) {
        char tmp[520];
        snprintf(tmp, sizeof(tmp), "%s.new", path[i]);
        if (write_file(tmp, sealed[i], (size_t)slen[i], 0600, 1) < 0 || rename(tmp, path[i]) != 0) {
            perror(path[i]);
            goto out;
        }
        printf("  encrypted %s\n", path[i]);
    }
    printf("\nDone. `ca_tool sign` now asks for the passphrase. The CA public keys are unchanged.\n"
           "Note: the old plaintext key may still exist in unused disk blocks; to be rid of it, copy the\n"
           "PKI to a fresh disk or secure-erase this one.\n");
    rc = 0;
out:
    sodium_memzero(plain, sizeof(plain));
    wipe_passphrase();
    return rc;
}

/* ══════════════════════════════════════════════════════════════════════
 * keygen  (runs on the node)
 * ══════════════════════════════════════════════════════════════════════ */
static int cmd_keygen(const opts_t *o)
{
    if (!o->node || !valid_node_name(o->node))
        return die("keygen needs --node NAME (lowercase letters, digits, - or _; max 15 chars)");
    const char *cn = o->cn ? o->cn : default_cn(o->node);
    if (!cn) return die("unknown node name — pass --cn COMMON_NAME");
    if (!valid_cn(cn)) return die("invalid CN (printable ASCII, < 32 chars, and not the CA's own name)");
    if (mkdir_p(o->pki_dir) != 0) { perror(o->pki_dir); return 1; }
    if (!o->force && key_files_exist(o, o->node)) return 1;

    printf("Enrolling node '%s' (CN=%s)\n", o->node, cn);
    static uint8_t pks[2][1952], sks[2][4032];
    const uint8_t *pkp[2], *skp[2];
    for (int i = 0; i < 2; i++) {
        sig_mode_t m = MODES[i];
        size_t pk_len = trust_sig_pk_len(m);
        printf("%s keypair:\n", mode_name(m));
        if (generate_identity(o, o->node, m, pks[i], sks[i]) < 0) return 1;
        pkp[i] = pks[i];
        skp[i] = sks[i];

        char fp[65];
        fingerprint(pks[i], pk_len, fp);
        printf("  public key fingerprint (SHA-256) — the CA operator must see the same:\n");
        print_fingerprint("    ", fp);
    }

    uint8_t csr[CSR_MAX];
    size_t csr_len = 0;
    int ok = trust_csr_build(o->node, cn, 2, MODES, pkp, skp, csr, sizeof(csr), &csr_len) == 0;
    sodium_memzero(sks, sizeof(sks));
    if (!ok) return die("signing the request failed");

    char path[512];
    if (path_join(path, sizeof(path), o->pki_dir, "%s.csr", o->node) < 0 ||
        write_file(path, csr, csr_len, 0644, 1) < 0) return 1;
    printf("\nwrote %s — send it to the CA operator, then run `ca_tool sign` there.\n", path);
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * sign  (runs on the CA machine, with a human)
 * ══════════════════════════════════════════════════════════════════════ */
typedef struct {
    sig_mode_t mode;
    uint8_t    pk[1952];
    size_t     pk_len;
    char       fp[65];
} csr_rec_t;

static int parse_csr(const uint8_t *b, size_t len, char node[CSR_NODE_LEN], char cn[CSR_CN_LEN],
                     csr_rec_t recs[2], int *count)
{
    size_t off = 0;
    if (len < CSR_MAGIC_LEN + 1 + CSR_NODE_LEN + CSR_CN_LEN + 1 ||
        memcmp(b, CSR_MAGIC, CSR_MAGIC_LEN) != 0 || b[CSR_MAGIC_LEN] != CSR_VERSION)
        return -1;
    off = CSR_MAGIC_LEN + 1;
    memcpy(node, b + off, CSR_NODE_LEN); off += CSR_NODE_LEN;
    memcpy(cn, b + off, CSR_CN_LEN);     off += CSR_CN_LEN;
    if (memchr(node, 0, CSR_NODE_LEN) == NULL || memchr(cn, 0, CSR_CN_LEN) == NULL) return -1;
    if (!valid_node_name(node) || !valid_cn(cn)) return -1;

    int n = b[off++];
    if (n < 1 || n > 2) return -1;
    int seen = 0;
    for (int i = 0; i < n; i++) {
        if (off + 3 > len) return -1;
        unsigned m = b[off++];
        size_t pk_len = (size_t)b[off] | ((size_t)b[off + 1] << 8); off += 2;
        if (m > SIG_PQ || (seen & (1 << m))) return -1;
        seen |= 1 << m;
        if (pk_len != trust_sig_pk_len((sig_mode_t)m) || off + pk_len + 2 > len) return -1;
        csr_rec_t *r = &recs[i];
        r->mode = (sig_mode_t)m;
        r->pk_len = pk_len;
        memcpy(r->pk, b + off, pk_len); off += pk_len;
        size_t sig_len = (size_t)b[off] | ((size_t)b[off + 1] << 8); off += 2;
        if (sig_len == 0 || sig_len > SIG_MAX || off + sig_len > len) return -1;

        uint8_t msg[CSR_POP_MAX];
        size_t msg_len = trust_csr_pop_message(msg, node, cn, r->mode, r->pk, pk_len);
        if (trust_backend_verify(r->mode, r->pk, pk_len, msg, msg_len, b + off, sig_len) != 0) {
            fprintf(stderr, "ca_tool: proof-of-possession FAILED for the %s key — "
                            "request is forged or corrupted\n", mode_name(r->mode));
            return -1;
        }
        off += sig_len;
        fingerprint(r->pk, pk_len, r->fp);
    }
    *count = n;
    return off == len ? 0 : -1;
}

static int confirm(const csr_rec_t *r, const char *node, const char *cn, int assume_yes)
{
    printf("\n──────────────────────────────────────────────────────────────\n");
    printf(" Certificate request\n");
    printf("   node      : %s\n", node);
    printf("   subject CN: %s\n", cn);
    printf("   algorithm : %s\n", mode_name(r->mode));
    printf("   key fingerprint (SHA-256):\n");
    print_fingerprint("     ", r->fp);
    printf("   proof of possession: verified\n");
    printf("──────────────────────────────────────────────────────────────\n");
    if (assume_yes) {
        printf(" --assume-yes: approving without a human check (demo/tests only)\n");
        return 1;
    }
    printf(" Compare this fingerprint with the one the node printed at keygen.\n");
    printf(" Type its first 8 hex characters to APPROVE, anything else rejects: ");
    fflush(stdout);
    char line[128];
    if (!fgets(line, sizeof(line), stdin)) return 0;
    line[strcspn(line, "\r\n")] = '\0';
    return strlen(line) == 8 && strncasecmp(line, r->fp, 8) == 0;
}

static void log_issue(const opts_t *o, const char *node, const char *cn, const csr_rec_t *r,
                      const uint8_t *der, size_t der_len)
{
    char path[512], cert_fp[65];
    if (path_join(path, sizeof(path), o->pki_dir, "issued.log") < 0) return;
    fingerprint(der, der_len, cert_fp);
    FILE *f = fopen(path, "a");
    if (!f) { perror(path); return; }
    time_t now = time(NULL);
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", gmtime(&now));
    const char *who = getenv("USER");
    fprintf(f, "%s node=%s cn=%s alg=%s key_fp=%s cert_fp=%s approved_by=%s%s ca_key=%s\n",
            ts, node, cn, mode_name(r->mode), r->fp, cert_fp, who ? who : "unknown",
            o->assume_yes ? " (assume-yes)" : "", g_ca_key_encrypted ? "passphrase" : "plaintext");
    fclose(f);
}

static int cmd_sign(const opts_t *o, const char *csr_path)
{
    uint8_t buf[CSR_MAX + 1];
    long n = read_file(csr_path, buf, CSR_MAX);
    if (n < 0) return 1;
    if (n > 0 && buf[0] == '-') {   /* PEM armour, as a device prints it: decode in place */
        uint8_t bin[CSR_MAX];
        char *txt = (char *)buf;
        buf[n] = '\0';
        char *body = strchr(txt, '\n');
        char *end = strstr(txt, "-----END");
        if (!body || !end || end < body) return die("malformed PEM certificate request");
        long m = trust_b64_decode(body, (size_t)(end - body), bin, sizeof(bin));
        if (m <= 0) return die("malformed PEM certificate request");
        memcpy(buf, bin, (size_t)m);
        n = m;
    }

    char node[CSR_NODE_LEN], cn[CSR_CN_LEN];
    csr_rec_t recs[2];
    int count = 0;
    if (parse_csr(buf, (size_t)n, node, cn, recs, &count) < 0)
        return die("malformed or unauthentic certificate request — nothing issued");

    /* Unlock the CA key first: whoever approves must be able to use it (passphrase). */
    static uint8_t ca_pks[2][1952], ca_sks[2][4032];
    for (int i = 0; i < count; i++) {
        if (load_identity(o->pki_dir, "ca", recs[i].mode, ca_pks[i], ca_sks[i]) < 0) {
            sodium_memzero(ca_sks, sizeof(ca_sks));
            wipe_passphrase();
            return 1;
        }
    }

    if (!g_ca_key_encrypted)
        fprintf(stderr, "ca_tool: WARNING — the CA secret key is NOT passphrase-protected. Run `ca_tool protect`.\n");

    /* Approve everything first, issue only if the human accepted all of it. */
    for (int i = 0; i < count; i++) {
        if (!confirm(&recs[i], node, cn, o->assume_yes)) {
            fprintf(stderr, "\nca_tool: request NOT approved — nothing issued.\n");
            sodium_memzero(ca_sks, sizeof(ca_sks));
            wipe_passphrase();
            return 1;
        }
    }

    if (ca_global_init() != CRYPTO_OK) { sodium_memzero(ca_sks, sizeof(ca_sks)); wipe_passphrase(); return die("ca_global_init failed"); }
    int rc = 0;
    for (int i = 0; i < count && rc == 0; i++) {
        const csr_rec_t *r = &recs[i];
        uint8_t *ca_pk = ca_pks[i], *ca_sk = ca_sks[i], der[MAX_CERT_DER_SIZE], got_pk[1952];
        size_t der_len = 0, got_len = 0;
        session_ctx_t ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.sig_mode = r->mode;
        ca_identity_t *ca_id = NULL;

        if (ca_import_identity(&ctx, r->mode, ca_pk, trust_sig_pk_len(r->mode),
                               ca_sk, trust_sig_sk_len(r->mode), &ca_id) != CRYPTO_OK ||
            ca_import_and_issue_cert(&ctx, ca_id, r->mode, r->pk, r->pk_len, TRUST_CN_CA, cn,
                                     der, sizeof(der), &der_len) != CRYPTO_OK) {
            fprintf(stderr, "ca_tool: issuing the %s cert failed "
                            "(PQ needs oqsprovider — is OPENSSL_MODULES set?)\n", mode_name(r->mode));
            rc = 1;
        }
        ca_free_identity(ca_id);
        sodium_memzero(ca_sk, trust_sig_sk_len(r->mode));
        if (rc) break;

        /* Never hand out a cert the nodes couldn't verify: check it exactly
         * the way they will (this also proves the SPKI holds the raw key). */
        if (trust_verify_cert_with_pk(r->mode, ca_pk, trust_sig_pk_len(r->mode), der, der_len, cn,
                                      got_pk, sizeof(got_pk), &got_len) < 0 ||
            got_len != r->pk_len || memcmp(got_pk, r->pk, r->pk_len) != 0) {
            fprintf(stderr, "ca_tool: freshly issued %s cert failed self-check — not written\n",
                    mode_name(r->mode));
            rc = 1;
            break;
        }

        char path[512];
        if (path_join(path, sizeof(path), o->pki_dir, "%s_%s.crt.der", node, mode_tag(r->mode)) < 0 ||
            write_file(path, der, der_len, 0644, 1) < 0) { rc = 1; break; }
        log_issue(o, node, cn, r, der, der_len);
        printf("issued %s (%zu bytes)\n", path, der_len);
    }
    ca_global_cleanup();
    sodium_memzero(ca_sks, sizeof(ca_sks));
    wipe_passphrase();
    if (rc == 0) printf("\nnext: ca_tool embed --node %s   (then rebuild that node)\n", node);
    return rc;
}

/* ══════════════════════════════════════════════════════════════════════
 * embed
 * ══════════════════════════════════════════════════════════════════════ */
static void emit_array(FILE *f, const char *name, const uint8_t *b, size_t len)
{
    fprintf(f, "static const uint8_t %s[] = {", name);
    for (size_t i = 0; i < len; i++) {
        if (i % 12 == 0) fprintf(f, "\n   ");
        fprintf(f, " 0x%02x,", b[i]);
    }
    fprintf(f, "\n};\n");
}

static int load_ca_pk(const opts_t *o, sig_mode_t m, uint8_t *pk)
{
    char path[512];
    if (path_join(path, sizeof(path), o->pki_dir, "ca_pk_%s.bin", mode_tag(m)) < 0) return -1;
    long n = read_file(path, pk, 1952);
    if (n < 0) return -1;
    if ((size_t)n != trust_sig_pk_len(m)) {
        fprintf(stderr, "ca_tool: %s has the wrong size for %s\n", path, mode_name(m));
        return -1;
    }
    return 0;
}

static int cmd_embed(const opts_t *o)
{
    if (!o->node || !valid_node_name(o->node)) return die("embed needs --node NAME");
    const char *cn = o->cn ? o->cn : default_cn(o->node);
    if (!cn) return die("unknown node name — pass --cn COMMON_NAME");

    uint8_t ca_pk[2][1952], cert[2][MAX_CERT_DER_SIZE];
    size_t cert_len[2] = {0, 0};
    for (int i = 0; i < 2; i++) {
        sig_mode_t m = MODES[i];
        if (load_ca_pk(o, m, ca_pk[i]) < 0) return 1;
        if (o->ca_only) continue;   /* a self-provisioning device has no cert yet */

        char path[512];
        if (path_join(path, sizeof(path), o->pki_dir, "%s_%s.crt.der", o->node, mode_tag(m)) < 0) return 1;
        long n = read_file(path, cert[i], sizeof(cert[i]));
        if (n <= 0) { fprintf(stderr, "ca_tool: no %s cert for '%s' — run `ca_tool sign` first\n",
                              mode_name(m), o->node); return 1; }
        cert_len[i] = (size_t)n;

        uint8_t pk[1952];
        size_t pk_len = 0;
        if (trust_verify_cert_with_pk(m, ca_pk[i], trust_sig_pk_len(m), cert[i], cert_len[i], cn,
                                      pk, sizeof(pk), &pk_len) < 0) {
            fprintf(stderr, "ca_tool: %s does not verify under the CA public key\n", path);
            return 1;
        }

        /* If the node's secret key is on this machine, make sure it is the
         * key the cert binds. (Otherwise the node would embed a cert it can
         * never use.) */
        uint8_t nk_pk[1952], nk_sk[4032];
        char keypath[512];
        if (path_join(keypath, sizeof(keypath), o->pki_dir, "%s_identity_%s.key", o->node, mode_tag(m)) == 0 &&
            file_exists(keypath)) {
            if (load_identity(o->pki_dir, o->node, m, nk_pk, nk_sk) < 0) return 1;
            sodium_memzero(nk_sk, sizeof(nk_sk));
            if (memcmp(nk_pk, pk, pk_len) != 0) {
                fprintf(stderr, "ca_tool: %s does not match the %s cert's public key — "
                                "stale cert or re-generated key\n", keypath, mode_name(m));
                return 1;
            }
        }
    }

    char dir[512], path[512];
    if (mkdir_p(o->gen_dir) != 0) { perror(o->gen_dir); return 1; }

    /* shared: CA public keys */
    if (path_join(path, sizeof(path), o->gen_dir, "ca_pk.h") < 0) return 1;
    FILE *f = fopen(path, "w");
    if (!f) { perror(path); return 1; }
    fprintf(f, "/* GENERATED by ca_tool embed — do not edit, do not commit. CA public keys. */\n"
               "#include <stdint.h>\n");
    emit_array(f, "TRUST_CA_PK_CLASSICAL", ca_pk[0], trust_sig_pk_len(SIG_CLASSICAL));
    emit_array(f, "TRUST_CA_PK_PQ",        ca_pk[1], trust_sig_pk_len(SIG_PQ));
    if (fclose(f) != 0) { perror(path); return 1; }
    printf("wrote %s\n", path);

    /* per node: its name and CN (node_id.h)... */
    if (path_join(dir, sizeof(dir), o->gen_dir, "%s", o->node) < 0 || mkdir_p(dir) != 0) { perror(dir); return 1; }
    if (path_join(path, sizeof(path), dir, "node_id.h") < 0) return 1;
    f = fopen(path, "w");
    if (!f) { perror(path); return 1; }
    fprintf(f, "/* GENERATED by ca_tool embed — do not edit, do not commit. Identity of node '%s'. */\n"
               "#define TRUST_NODE_NAME \"%s\"\n"
               "#define TRUST_NODE_CN   \"%s\"\n",
            o->node, o->node, cn);
    if (fclose(f) != 0) { perror(path); return 1; }
    printf("wrote %s\n", path);
    if (o->ca_only) return 0;

    /* ...and its own certs */
    if (path_join(path, sizeof(path), dir, "node_cert.h") < 0) return 1;
    f = fopen(path, "w");
    if (!f) { perror(path); return 1; }
    fprintf(f, "/* GENERATED by ca_tool embed — do not edit, do not commit. Certs for node '%s'. */\n"
               "#include <stdint.h>\n"
               "#include \"node_id.h\"   /* TRUST_NODE_NAME, TRUST_NODE_CN */\n",
            o->node);
    emit_array(f, "TRUST_NODE_CERT_CLASSICAL", cert[0], cert_len[0]);
    emit_array(f, "TRUST_NODE_CERT_PQ",        cert[1], cert_len[1]);
    if (fclose(f) != 0) { perror(path); return 1; }
    printf("wrote %s\n", path);
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * verify
 * ══════════════════════════════════════════════════════════════════════ */
static int cmd_verify(const opts_t *o, const char *mode_arg, const char *cert_path, const char *expected_cn)
{
    sig_mode_t m;
    if      (strcmp(mode_arg, "classical") == 0) m = SIG_CLASSICAL;
    else if (strcmp(mode_arg, "pq") == 0)        m = SIG_PQ;
    else return die("mode must be 'classical' or 'pq'");

    uint8_t ca_pk[1952], cert[MAX_CERT_DER_SIZE], pk[1952];
    size_t pk_len = 0;
    if (load_ca_pk(o, m, ca_pk) < 0) return 1;
    long n = read_file(cert_path, cert, sizeof(cert));
    if (n <= 0) return 1;

    if (trust_verify_cert_with_pk(m, ca_pk, trust_sig_pk_len(m), cert, (size_t)n, expected_cn,
                                  pk, sizeof(pk), &pk_len) < 0) {
        printf("REJECTED  %s\n", cert_path);
        return 1;
    }
    char cn[64] = "?", fp[65];
    der_cert_subject_cn(cert, (size_t)n, cn, sizeof(cn));
    fingerprint(pk, pk_len, fp);
    printf("ACCEPTED  %s  (%s, CN=%s)\n  key fingerprint:\n", cert_path, mode_name(m), cn);
    print_fingerprint("    ", fp);
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════ */
static int usage(const char *argv0)
{
    fprintf(stderr,
        "usage:\n"
        "  %s init    [--force] [--no-passphrase]\n"
        "  %s protect\n"
        "  %s keygen  --node NAME [--cn CN] [--force]\n"
        "  %s sign    <NAME.csr> [--assume-yes]\n"
        "  %s embed   --node NAME [--cn CN] [--ca-only]\n"
        "  %s verify  <classical|pq> <cert.der> [expected_cn]\n"
        "options: --pki-dir D (default $%s or \"%s\"), --gen-dir G (default trust/generated)\n",
        argv0, argv0, argv0, argv0, argv0, argv0, TRUST_KEY_DIR_ENV, TRUST_DEFAULT_KEY_DIR);
    return 2;
}

int main(int argc, char *argv[])
{
    if (argc < 2) return usage(argv[0]);
    if (sodium_init() < 0) return die("sodium_init failed");

    opts_t o = { .pki_dir = getenv(TRUST_KEY_DIR_ENV), .gen_dir = "trust/generated" };
    if (!o.pki_dir || !*o.pki_dir) o.pki_dir = TRUST_DEFAULT_KEY_DIR;

    const char *cmd = argv[1];
    const char *pos[3] = { NULL, NULL, NULL };
    int npos = 0;
    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        if      (strcmp(a, "--force") == 0)      o.force = 1;
        else if (strcmp(a, "--assume-yes") == 0) o.assume_yes = 1;
        else if (strcmp(a, "--ca-only") == 0)    o.ca_only = 1;
        else if (strcmp(a, "--no-passphrase") == 0) o.no_passphrase = 1;
        else if ((strcmp(a, "--pki-dir") == 0 || strcmp(a, "--gen-dir") == 0 ||
                  strcmp(a, "--node") == 0    || strcmp(a, "--cn") == 0) && i + 1 < argc) {
            const char *v = argv[++i];
            if      (strcmp(a, "--pki-dir") == 0) o.pki_dir = v;
            else if (strcmp(a, "--gen-dir") == 0) o.gen_dir = v;
            else if (strcmp(a, "--node") == 0)    o.node = v;
            else                                  o.cn = v;
        }
        else if (a[0] == '-' && a[1] == '-') return usage(argv[0]);
        else if (npos < 3) pos[npos++] = a;
        else return usage(argv[0]);
    }

    if (strcmp(cmd, "init") == 0   && npos == 0) return cmd_init(&o);
    if (strcmp(cmd, "protect") == 0 && npos == 0) return cmd_protect(&o);
    if (strcmp(cmd, "keygen") == 0 && npos == 0) return cmd_keygen(&o);
    if (strcmp(cmd, "sign") == 0   && npos == 1) return cmd_sign(&o, pos[0]);
    if (strcmp(cmd, "embed") == 0  && npos == 0) return cmd_embed(&o);
    if (strcmp(cmd, "verify") == 0 && npos >= 2) return cmd_verify(&o, pos[0], pos[1], pos[2]);
    return usage(argv[0]);
}
