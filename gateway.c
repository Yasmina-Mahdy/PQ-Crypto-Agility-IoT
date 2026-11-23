/*
 * gateway.c — Gateway / Local-CA node
 *
 * Implements the Gateway side of the Gateway ↔ Server handshake.
 * Trust is fixed at build time (trust/include/trust_anchor.h): the CA's PUBLIC
 * key and the Gateway's OWN CA-issued certificate are compiled in (written by
 * `ca_tool embed --node gateway`). Certs are issued at enrollment, after a
 * human approves the request on the CA machine (ca/tools/ca_tool.c) — the
 * running Gateway no longer touches the CA secret key, runs no CA and issues
 * nothing. Its own secret key is a 0600 file that never leaves this machine.
 *
 * Connection setup: the Gateway is the TCP CLIENT — it dials out to the
 * Server's address. This is deliberate: the Gateway typically sits behind
 * NAT/CGNAT (home, campus, mobile, or eventually an embedded board) with no
 * way to be reached inbound, whereas the Server has a routable public IP
 * (e.g. a cloud VM). Only the TCP connect/accept roles are swapped from what
 * you might expect from the "Gateway ↔ Server" naming — the PROTOCOL roles
 * below (who sends which message) are unaffected; the Gateway still waits to
 * receive GatewayHello first, same as always.
 *
 * Sequence diagram reference (images 7 & 8):
 *
 *  Step  1  : [Server → GW]  GatewayHello
 *  Step  2  : [GW internal]  Evaluate gateway identity & risk
 *  Step  3  : [GW → Server]  ServerHello
 *  Step  4  : [Server → GW]  Confirm mode selection
 *  Step  5  : [GW → Server]  Acknowledge mode locked
 *  Step  6  : [Server → GW]  Key exchange  (server sends its PK)
 *  Step  7  : [GW → Server]  Key exchange  (gateway sends its PK + ciphertext)
 *  Step  8  : [Server]       Derive session keys via HKDF
 *  Step  9  : [GW internal]  Derive session keys via HKDF
 *  Step 10  : [Server → GW]  Certificate (Server's own baked-in, CA-issued cert)
 *  Step 11  : [GW internal]  Verify the Server's cert against the baked-in CA public key
 *  Step 12  : [GW → Server]  Certificate (Gateway's own baked-in, CA-issued cert)
 *  Step 13  : [Server]       Verifies the Gateway's cert the same way
 *  Step 13b : [Server → GW]  CertVerify (signature over the transcript)
 *  Step 13c : [GW → Server]  CertVerify (signature over the transcript)
 *  Step 14  : [Server → GW]  Finished with HMAC proof
 *  Step 15  : [GW → Server]  Finished with HMAC proof
 *  Loop     :                Encrypted payload with AES (bidirectional)
 *  Opt 7.*  :                Risk escalation → rekey
 *
 * Build: `make gateway` (needs the generated trust headers — see README).
 *
 * Data phase: one full-duplex session. After the handshake either side may send
 * at any time (session-management/data_channel.h); only the Gateway starts
 * rekeys, because only it runs the risk engine. The TCP roles can be swapped at
 * startup (--listen) and a dropped session can be re-established (--reconnect).
 *
 * Risk (risk_v2/, the hybrid model): the registry and rho decide every data stream's mode, the session
 * runs at the highest mode of its streams and the mode only goes up; JEV only labels a stream the device
 * opened as the reserved type "undefined" (see risk_v2/include/rv2_wire.h). Peers that speak the stream
 * layer (WIRE_CAP_STREAMS in their hello: server.c) open streams that are decided one by one; for peers
 * that do not (device firmware) the mode is the highest over the stream types in their signed manifest.
 * Both need the peer's manifest (--manifest FILE or --manifest-dir DIR) signed by --manifest-issuer-pk;
 * without one the session is refused (fail closed). See docs/risk_v2/GATEWAY_INTEGRATION.md.
 *
 * Usage:
 *   ./gateway <server_ip> [port] [stream_type ...]
 *   ./gateway --listen <port> [stream_type ...]
 *   (stream_type: declared at connect so the session starts at their mode; optional)
 *   risk:    --manifest FILE | --manifest-dir DIR, --manifest-issuer-pk FILE, [--policy FILE] [--registry FILE]
 *            [--jev-script PATH] [--jev-python EXE] [--jev-work DIR] [--jev-timeout S] [--jev-retry S] [--label-timeout S]
 *            [--jev-down queue|pq|hold]   (JEV down: refuse + queue the job | PQ for now + queue | hold the stream)
 *   options: --reconnect (re-dial / re-accept after a session ends),
 *            --console   (send each stdin line to the server as a record;
 *                         "/renegotiate" instead sends a HelloRequest and runs a new handshake;
 *                         "/rekey [pq|classical]" starts the short rekey)
 *   hardware: [--aes-hw] [--fpga-swap] [--fpga-loaded aes|keccak|combined] [--fpga-cmd PATH]  (as in router mode)
 *   ./gateway --router --l2 <iface | unix:OWN> --servers FILE [--console] [...]
 *            many devices (layer 2) and many servers (TCP) at once, messages relayed hop by
 *            hop by name -- see "Router mode" below and `./gateway --router` for the options
 *   e.g.  ./gateway 34.201.xx.xx 9000                                    (AWS server)
 *         ./gateway 127.0.0.1 9000                                       (same-machine testing)
 *         ./gateway 127.0.0.1 9000 ecg-waveform-stream                   (declared: the session starts PQ)
 * Reads its secret key from $PQ_PKI_DIR (default ./pki)/gateway_identity_*.key.
 */

/* Must precede every include: usleep()/SIGRTMIN etc. are hidden under -std=c11
 * otherwise (newer compilers reject the implicit declaration outright). */
#ifndef _DEFAULT_SOURCE
#  define _DEFAULT_SOURCE
#endif
#ifndef _BSD_SOURCE
#  define _BSD_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>
#include <time.h>
#include <signal.h>
#include <poll.h>
#include <sodium.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>

#include "session-management/session_ctx.h"
#include "session-management/protocol.h"
#include "Crypto/include/crypto_api.h"
#ifdef USE_KECCAK_HW
#include "hal_keccak/oqs_sha3_hw.h"
#include "hal_keccak/hal_keccak.h"
#endif
#include "hal/hal.h"
#include "hal/fpga_state.h"
#include "hal/fpga_personality.h"
#include "hal/fpga_setup.h"
#include "ca/include/ca.h"
#include "session-management/net_utils.h"
#include "session-management/data_channel.h"
#include "session-management/conn_utils.h"
#include "session-management/l2_link.h"
#include "session-management/gateway_negotiate.h"
#include "session-management/route.h"
#include "session-management/idle_timeout.h"
#include "session-management/l2_discover.h"
#include "session-management/outbox.h"
#include "trust/include/trust_anchor.h"
#include "trust/include/cert_verify.h"
#include "trust/include/der_min.h"
#include "risk_v2/include/risk_v2.h"
#include "risk_v2/include/rv2_wire.h"
#include "risk_v2/include/rv2_label.h"
#include "risk_v2/optional/manifest_verify_cryptoapi.h"
#include <sys/stat.h>

/* ── Anomaly simulation flags ─────────────────────────────────────────── */
/* SIGUSR1  / SIGUSR2    → high TX rate on/off  (50 pps vs 1 pps)         */
/* SIGRTMIN / SIGRTMIN+1 → large packet mode on/off (1400 B vs 64 B)      */
#define MAX_PAYLOAD 1500

static volatile int g_fast_mode  = 0;
static volatile int g_large_mode = 0;
static int          g_console    = 0;   /* --console: send stdin lines as records */
static const char  *g_peer_cn    = TRUST_ROLE_SERVER; /* names the peer's cert may carry; --l2 peers are devices (TRUST_ROLE_DEVICE) */
static l2_link_t   *g_l2_link    = NULL;  /* --l2: the layer-2 link (both modes), for l2_set_frame_keys() */

static void handle_sigusr1(int sig)    { (void)sig; g_fast_mode  = 1; }
static void handle_sigusr2(int sig)    { (void)sig; g_fast_mode  = 0; }
static void handle_sigrtmin(int sig)   { (void)sig; g_large_mode = 1; }
static void handle_sigrtmin1(int sig)  { (void)sig; g_large_mode = 0; }

/* ── Configuration ───────────────────────────────────────────────────── */
#define DEFAULT_PORT    9000
#define DEFAULT_HOST    "127.0.0.1"

/* ── Internal state machine ─────────────────────────────────────────── */
typedef enum {
    GW_STATE_WAIT_GATEWAY_HELLO,
    GW_STATE_SEND_SERVER_HELLO,
    GW_STATE_WAIT_CONFIRM_MODE,
    GW_STATE_SEND_ACK_MODE,
    GW_STATE_WAIT_KEY_EXCHANGE,
    GW_STATE_SEND_KEY_EXCHANGE,
    GW_STATE_DERIVE_KEYS,
    GW_STATE_WAIT_CERT,
    GW_STATE_SEND_CERT,
    GW_STATE_WAIT_FINISHED,
    GW_STATE_SEND_FINISHED,
    GW_STATE_SESSION_ACTIVE,
    GW_STATE_REKEY,
    GW_STATE_DONE,
    GW_STATE_ERROR,
} gw_state_t;

/* ── Gateway context ─────────────────────────────────────────────────── */
typedef struct {
    session_ctx_t   sess;

    /* Local ephemeral KEM keys */
    uint8_t         local_pk[STUB_PK_SIZE];
    uint8_t         local_sk[STUB_SK_SIZE];

    /* Shared secret from KEM */
    uint8_t         shared_secret[STUB_SHARED_SIZE];

    /* KEM ciphertext produced during encapsulation */
    uint8_t         kem_ct[STUB_CT_SIZE];

    /* Server's KEM public key as received (bound into the KDF) */
    uint8_t         peer_kem_pk[STUB_PK_SIZE];

    /* Session creation timestamp (UTC epoch seconds) */
    time_t          session_created;

    /* Who the peer is, for log lines */
    char            device_id[64];
    char            device_ip[INET_ADDRSTRLEN];

    /* Stream types declared at connect (CLI): the session starts at the highest of their modes.
     * Empty string = not declared. */
    char            decl_types[2][64];

    /* Negotiated modes (locked after step 5) */
    wire_kem_mode_t kem_mode;
    wire_sig_mode_t sig_mode;

    /* What the peer offered in its GatewayHello (WIRE_KEM_CAP_* / WIRE_SIG_CAP_* bits).
     * Kept for the whole session; refreshed by each (re)negotiation's hello. */
    uint8_t         peer_kem_caps;
    uint8_t         peer_sig_caps;

    /* The modes we put in our ServerHello; the peer's ConfirmMode must repeat them exactly */
    wire_kem_mode_t proposed_kem;
    wire_sig_mode_t proposed_sig;

    /* Last handshake error (gw_err_t), 0 if none; set where a specific reason is known */
    int             hs_error;

    /* Public key extracted from the Server's cert once it verified against the
     * baked-in CA public key (step 11). Used to check its CertVerify. (The
     * Gateway's own keys are process-lifetime, see g_identity[] below.) */
    uint8_t         peer_pk[STUB_SIG_PK_SIZE];
    size_t          peer_pk_len;

    /*
     * Separate TX / RX sequence counters.
     *
     * sess.seq_num is used exclusively for TX (outgoing encryption).
     * rx_seq tracks the last received seq so we can set it correctly
     * in the session context during decryption, then restore tx state.
     */
    uint64_t        rx_seq;
    /* Handshake nonces (gateway and peer) */
    uint8_t         nonce_gw[NONCE_SIZE];
    uint8_t         nonce_peer[NONCE_SIZE];

    /* Handshake transcript hash state */
    crypto_hash_sha256_state transcript;
    int             transcript_initialized;

    int             conn_fd;
    gw_state_t      state;

    /* Risk v2 (risk_v2/): the engine session and, for peers that speak it, the stream layer */
    uint64_t        rv2_sid;            /* engine session; 0 = none (yet) */
    int             rv2_bound;          /* the manifest was checked against the authenticated certificate */
    int             rv2_planned_pq;     /* the decision at connect needed PQ (completed once the handshake is done) */
    int             rv2_esc_wait;       /* an engine escalation waits for the next successful PQ rekey */
    int             rv2_decided;        /* this session's decision: KEM_CLASSICAL / KEM_PQ; -1 none */
    int             rv2_hint;           /* router: the last decision for this device's address; -1 unknown */
    int             rv2_wear_rekey;     /* the key wore out (policy limits): rekey before sending more */
    rv2_wire        rv2w;               /* stream layer (rv2_on) */
    int             rv2_on, rv2_esc_pending, rv2_in_rekey;
    uint32_t        rv2_trigger;

    /* Router mode (--router) sets these per session; zero / NULL keeps the single-peer behaviour. */
    const char     *peer_cn;            /* names the peer's cert may carry (NULL: g_peer_cn) */
    int             force_modes;        /* 1: use force_kem / force_sig instead of the risk engine's pick */
    wire_kem_mode_t force_kem;
    wire_sig_mode_t force_sig;
    int             random_sid;         /* 1: a random session id (many sessions at once) */
    char            peer_name[64];      /* the peer's certificate name, once verified */
    void           *router_peer;        /* router mode: the rt_peer_t this session belongs to */
    int             router_dev;         /* router mode, a DEVICE hop: it may run the stream layer (P1-1) */
    uint32_t        lab_serial;         /* labelling tickets of this session carry it, so one JEV queue serves many sessions */
    int             l2_auth_logged;     /* --l2: "layer-2 frames authenticated" was logged for this session */
    int             l2_keyed;           /* --l2: frame keys installed (once, at the first key exchange) */
} gw_ctx_t;

static int rt_route_record(void *peer, const uint8_t *pt, size_t len);   /* router mode, below */

/* ══════════════════════════════════════════════════════════════════════
 * Risk engine v2 (hybrid): configuration and engine-wide state
 *
 * One engine for the process (thread-safe). "PQ" for a session means the ML-KEM-768
 * key exchange; the signature follows it when the peer offers PQ signatures.
 * ══════════════════════════════════════════════════════════════════════ */
static const char *g_rv2_policy       = "risk_v2/config/policy.json";
static const char *g_rv2_registry     = "risk_v2/config/registry/medical_catalogue.json";
static double      g_now_days;                /* --now YYYY-MM-DD: a fixed engine clock (tests, demos); 0 = the system clock */
static int         g_now_fixed;
static char        g_now_str[16];
static volatile sig_atomic_t g_hup;           /* SIGHUP: reload the policy file (P1-5) */
static size_t      g_max_pending;             /* --max-pending N (0 = the compiled maximum) */
static int         g_bg_slots = 8;            /* --bg-slots N: queued labelling jobs kept while JEV is down (1..RV2_BG_MAX) */
static int         g_rv2_registry_explicit;   /* --registry was given: it wins over an enrolled registry in --jev-work */
static char        g_rv2_registry_run[600];   /* the registry the engine really runs (P0-2) */
static const char *g_rv2_manifest     = NULL;   /* --manifest FILE: the single peer's signed manifest */
static const char *g_rv2_manifest_dir = NULL;   /* --manifest-dir DIR: <peer certificate name>.json */
static const char *g_rv2_issuer_pk    = NULL;   /* --manifest-issuer-pk FILE: 64 hex chars (Ed25519) */
static const char *g_jev_script       = "tools/risk_v2/jev/enroll_type.py";
static const char *g_jev_python       = "python3";
static const char *g_jev_work         = "/tmp/rv2-labels";
static uint64_t     g_jev_timeout_ms  = 120000; /* one labelling job */
static uint64_t     g_jev_retry_ms    = 10000;  /* JEV down: ask again after this long */
static uint64_t     g_label_timeout_ms = RV2_WIRE_LABEL_TIMEOUT_MS;   /* 0: an "undefined" stream waits for JEV */
/* JEV down or unavailable (--jev-down): refuse the stream and queue the labelling job (default), PQ for now (stream
 * PQ-required until JEV is back, job queued), or hold (stream parked, no data, until JEV answers). */
enum { JEV_DOWN_QUEUE, JEV_DOWN_PQ, JEV_DOWN_HOLD };
static int          g_jev_down = JEV_DOWN_QUEUE;
/* Labelling jobs that outlive their stream (refused or PQ for now): when JEV is back the type enters the registry. */
#define RV2_BG_TICKET 0x100000000ull
#define RV2_BG_MAX    8
static struct { int used, submitted; uint64_t retry_at; char type[RV2_WIRE_MAX_TYPE + 1]; rv2_wire_desc desc; char device_class[41]; } g_rv2_bg[RV2_BG_MAX];
/* One JEV queue serves every session. Tickets: bit 32 = a queued (background) job; bits 40+ = the owning session's lab_serial; low 32 bits = stream id.
 * A finished stream job is parked in g_lab_res until its own session's thread collects it (the wire state belongs to that thread). */
#define LAB_SERIAL_SHIFT 40
typedef struct { uint64_t ticket; rv2_label_done d; int applied; } lab_res_t;
#define LAB_RES_MAX 64
static pthread_mutex_t g_lab_mu = PTHREAD_MUTEX_INITIALIZER;
static lab_res_t g_lab_res[LAB_RES_MAX]; static size_t g_lab_nres;
static uint32_t g_lab_next_serial = 1;
static rv2_engine  *g_rv2_eng;
static rv2_label   *g_rv2_label;                /* NULL: labelling off ("undefined" streams wait) */
static int          g_rv2_have_issuer;
static rv2_cryptoapi_verifier_ctx g_rv2_vctx;

#define RV2_DECL_BASE 0x7FFF0000u               /* engine ids of declared (not opened) stream types */


/* ══════════════════════════════════════════════════════════════════════
 * Gateway's own long-term identity (process-lifetime)
 *
 * One keypair per sig_mode (indexed by sig_mode_t), loaded once in main()
 * before any connection from the 0600 key files by trust_load_node_identity(),
 * which also checks that each key is exactly the one bound by the baked-in
 * cert of that mode (and that the cert verifies under the baked-in CA key).
 * ══════════════════════════════════════════════════════════════════════ */
static void log_err(const char *msg); /* defined below, in Logging helpers */

typedef struct {
    uint8_t pk[STUB_SIG_PK_SIZE];
    uint8_t sk[STUB_SIG_SK_SIZE];
} gw_identity_t;

static gw_identity_t g_identity[2];

static int gw_load_all_identities(void) {
    for (int m = SIG_CLASSICAL; m <= SIG_PQ; m++) {
        if (trust_load_node_identity((sig_mode_t)m, g_identity[m].pk, g_identity[m].sk) < 0) {
            log_err("could not load the Gateway identity — see the messages above / README");
            return -1;
        }
    }
    printf("  [GW]  Loaded Gateway identity (Classical + PQ); baked-in CA trust anchor ✓\n");
    return 0;
}

/* ── Logging helpers ─────────────────────────────────────────────────── */
static void log_step(int step, const char *desc) {
    printf("\n══════════════════════════════════════\n");
    printf("  GATEWAY  Step %-3d : %s\n", step, desc);
    printf("══════════════════════════════════════\n");
}
static void log_info(const char *msg) { printf("  [GW]  %s\n", msg); }
static void log_err(const char *msg)  { fprintf(stderr, "  [GW ERROR]  %s\n", msg); }

/* ── Risk v2: engine, manifests, decisions (no network I/O here) ────────── */
static void rv2_gw_log(void *ctx, const char *line) { (void)ctx; printf("  [RV2] %s\n", line); }

static int rv2_load_issuer_pk(const char *path) {
    char hex[80] = {0};
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    size_t n = fread(hex, 1, sizeof(hex) - 1, f);
    fclose(f);
    if (n < 64) return -1;
    for (int i = 0; i < 32; i++) {
        unsigned v;
        char b[3] = { hex[2 * i], hex[2 * i + 1], 0 };
        if (sscanf(b, "%2x", &v) != 1) return -1;
        g_rv2_vctx.issuer_pk[i] = (uint8_t)v;
    }
    return 0;
}

/* Risk options (single-peer and router). Returns 1 if `a` is one (its value `v` is consumed). */
static int rv2_cli_option(const char *a, const char *v) {
    if (!v) return 0;
    if      (!strcmp(a, "--policy"))             g_rv2_policy = v;
    else if (!strcmp(a, "--max-pending"))        g_max_pending = (size_t)atoi(v);
    else if (!strcmp(a, "--bg-slots"))           { g_bg_slots = atoi(v); if (g_bg_slots < 1) g_bg_slots = 1; if (g_bg_slots > 8) g_bg_slots = 8; }
    else if (!strcmp(a, "--now")) {
        if (strlen(v) != 10 || rv2_date_to_days(v, &g_now_days) != 0) { fprintf(stderr, "--now wants YYYY-MM-DD, got '%s'" "\n", v); exit(2); }
        snprintf(g_now_str, sizeof g_now_str, "%s", v); g_now_fixed = 1;
    }
    else if (!strcmp(a, "--registry"))         { g_rv2_registry = v; g_rv2_registry_explicit = 1; }
    else if (!strcmp(a, "--manifest"))           g_rv2_manifest = v;
    else if (!strcmp(a, "--manifest-dir"))       g_rv2_manifest_dir = v;
    else if (!strcmp(a, "--manifest-issuer-pk")) g_rv2_issuer_pk = v;
    else if (!strcmp(a, "--jev-script"))         g_jev_script = v;
    else if (!strcmp(a, "--jev-python"))         g_jev_python = v;
    else if (!strcmp(a, "--jev-work"))           g_jev_work = v;
    else if (!strcmp(a, "--jev-timeout"))        g_jev_timeout_ms = (uint64_t)(atof(v) * 1000.0);
    else if (!strcmp(a, "--jev-retry"))          g_jev_retry_ms = (uint64_t)(atof(v) * 1000.0);
    else if (!strcmp(a, "--label-timeout"))      g_label_timeout_ms = (uint64_t)(atof(v) * 1000.0);
    else if (!strcmp(a, "--jev-down"))           g_jev_down = !strcmp(v, "pq") ? JEV_DOWN_PQ : !strcmp(v, "hold") ? JEV_DOWN_HOLD : JEV_DOWN_QUEUE;
    else return 0;
    return 1;
}

/* P1-3: where the enrolled_for list lives: next to the registry file it came with ("registry-N.json" -> "registry-N.enrolled_for.json"); for the
 * base catalogue (read-only config) it goes in the work directory as "registry-0.enrolled_for.json". Each file holds the whole list. */
static char g_ef_cur[700];   /* the enrolled_for file in use: the sidecar of the newest registry-N.json applied (or loaded) */
static void rv2_gw_ef_path(const char *registry_path, char *out, size_t cap) {
    const char *b = strrchr(registry_path, '/'); b = b ? b + 1 : registry_path;
    size_t bl = strlen(b);
    if (!strncmp(b, "registry-", 9) && bl > 5 && !strcmp(b + bl - 5, ".json") && strchr(g_jev_work, '/') != NULL) {
        snprintf(out, cap, "%.*s.enrolled_for.json", (int)(strlen(registry_path) - 5), registry_path);
    } else snprintf(out, cap, "%s/registry-0.enrolled_for.json", g_jev_work);
}

static void rv2_gw_on_hup(int sig) { (void)sig; g_hup = 1; }

/* Calendar re-evaluation period: the policy's calendar_tick_hours, but never longer than the 60 s the loops poll at (P1-5: the field is used,
 * and a short value in the policy makes re-evaluation faster, which the demos use). */
static uint64_t rv2_tick_period_ms(void) {
    double h = g_rv2_eng ? rv2_engine_tick_hours(g_rv2_eng) : 0;
    double ms = h > 0 ? h * 3600000.0 : 60000.0;
    return ms < 60000.0 ? (uint64_t)(ms < 1000.0 ? 1000.0 : ms) : 60000u;
}

/* Reload from files: a registry and/or policy path (NULL = keep). Returns the event count (>= 0), or -1 with err filled. */
static int rv2_gw_reload_paths(const char *pol, const char *reg, rv2_event *ev, size_t cap, char *err, size_t errlen) {
    if (!g_rv2_eng) { snprintf(err, errlen, "no risk engine"); return -1; }
    return rv2_reload(g_rv2_eng, pol, reg, ev, cap, err, errlen);
}

/* Once per process: the engine (policy + registry) and the JEV labeller. Only a missing engine is fatal. */
static int rv2_gw_start(void) {
    if (g_rv2_issuer_pk) {
        if (rv2_load_issuer_pk(g_rv2_issuer_pk) < 0) { log_err("risk: cannot read --manifest-issuer-pk (64 hex chars)"); return -1; }
        g_rv2_have_issuer = 1;
    }
    /* P0-2: types JEV enrolled survive a restart. Without --registry, run the newest valid registry-N.json in --jev-work (it must still
     * contain every base entry unchanged); with --registry, that file wins. Either way the label adapter numbers new files after the old ones. */
    if (g_now_fixed) printf("  [GW]  *** --now %s: the risk engine clock is FIXED at this date (tests/demos only) ***\n", g_now_str);
    mkdir(g_jev_work, 0700);
    snprintf(g_rv2_registry_run, sizeof g_rv2_registry_run, "%s", g_rv2_registry);
    if (!g_rv2_registry_explicit) {
        char why[600];
        if (rv2_label_pick_registry(g_jev_work, g_rv2_registry, 0, g_now_fixed ? g_now_days : (double)time(NULL) / 86400.0, g_rv2_registry_run, sizeof g_rv2_registry_run, why, sizeof why) < 0) {
            char line[700]; snprintf(line, sizeof line, "risk: %s", why); log_err(line); return -1;
        }
        printf("  [GW]  registry: %s\n", why);
    } else printf("  [GW]  registry: --registry %s given, it wins over any enrolled registry in %s\n", g_rv2_registry, g_jev_work);
    rv2_engine_cfg c;
    memset(&c, 0, sizeof(c));
    c.policy_path = g_rv2_policy; c.registry_path = g_rv2_registry_run;
    c.verifier.verify = rv2_cryptoapi_verify; c.verifier.ctx = &g_rv2_vctx;
    c.log = rv2_gw_log;
    if (g_now_fixed) c.clock = rv2_clock_fixed(&g_now_days);
    c.max_pending = g_max_pending;
    { struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_handler = rv2_gw_on_hup; sigemptyset(&sa.sa_mask); sigaction(SIGHUP, &sa, NULL); }
    char err[256] = "";
    g_rv2_eng = rv2_engine_create(&c, err, sizeof(err));
    if (!g_rv2_eng) { log_err("risk: engine create failed"); return -1; }
    if (!rv2_engine_decidable(g_rv2_eng)) {
        char line[400];
        snprintf(line, sizeof(line), "risk: policy/registry unusable (%s) — every stream is treated as PQ-required", err);
        log_err(line);
    }
    printf("  [GW]  Risk engine v2 %s: policy %s, registry %s\n", rv2_version(), g_rv2_policy, g_rv2_registry_run);
    {   /* P1-3: the (device, type) pairs enrolled so far, saved next to the registry in use */
        char efp[700], eerr[200] = ""; rv2_gw_ef_path(g_rv2_registry_run, efp, sizeof efp);
        snprintf(g_ef_cur, sizeof g_ef_cur, "%s", efp);
        int lr = rv2_enrolled_for_load(g_rv2_eng, efp, eerr, sizeof eerr);
        if (lr == 0) printf("  [GW]  enrolled_for: %zu (device, type) pair(s) loaded from %s\n", rv2_enrolled_for_count(g_rv2_eng), efp);
        else if (lr < 0) { char line[400]; snprintf(line, sizeof line, "risk: %s is unusable (%s) \u2014 refusing to start", efp, eerr); log_err(line); return -1; }
    }

    mkdir(g_jev_work, 0700);
    rv2_label_cfg lc;
    memset(&lc, 0, sizeof(lc));
    lc.python = g_jev_python; lc.script = g_jev_script; lc.policy_path = g_rv2_policy; lc.registry_path = g_rv2_registry_run;
    lc.work_dir = g_jev_work; lc.today = g_now_fixed ? g_now_str : NULL; lc.timeout_ms = g_jev_timeout_ms;
    char cache[600];
    snprintf(cache, sizeof(cache), "%s/cache", g_jev_work);
    lc.cache_dir = cache;
    g_rv2_label = access(g_jev_script, R_OK) == 0 ? rv2_label_create(&lc) : NULL;
    if (g_rv2_label) printf("  [GW]  JEV labelling on: %s (JEV_URL=%s), work dir %s\n", g_jev_script,
                            getenv("JEV_URL") ? getenv("JEV_URL") : "default", g_jev_work);
    else             log_err("risk: JEV labelling is off (--jev-script not readable) — \"undefined\" streams stay parked");
    return 0;
}

static void rv2_gw_stop(void) {
    if (g_rv2_label) rv2_label_destroy(g_rv2_label);
    if (g_rv2_eng) rv2_engine_destroy(g_rv2_eng);
    g_rv2_label = NULL; g_rv2_eng = NULL;
}

/* The peer's manifest: --manifest, else --manifest-dir/<certificate name>.json (only once the name is
 * known and is a safe file name). 0 ok, 1 no manifest configured for it, -1 unreadable / invalid. */
static int rv2_gw_load_manifest(const gw_ctx_t *g, rv2_manifest *m) {
    char path[600], err[256];
    if (g_rv2_manifest) snprintf(path, sizeof(path), "%s", g_rv2_manifest);
    else if (g_rv2_manifest_dir && g->peer_name[0]) {
        for (const char *c = g->peer_name; *c; c++)
            if (!((*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || (*c >= '0' && *c <= '9') || *c == '-' || *c == '_' || *c == '.'))
                return 1;
        if (g->peer_name[0] == '.') return 1;
        snprintf(path, sizeof(path), "%s/%s.json", g_rv2_manifest_dir, g->peer_name);
    } else return 1;
    char *txt;
    if (rv2_read_file(path, &txt, NULL) < 0) {
        char line[700]; snprintf(line, sizeof(line), "risk: no manifest at %s", path); log_err(line);
        return g_rv2_manifest ? -1 : 1;
    }
    int rc = rv2_manifest_parse(txt, m, err, sizeof(err));
    free(txt);
    if (rc < 0) { char line[900]; snprintf(line, sizeof(line), "risk: manifest %s: %s", path, err); log_err(line); return -1; }
    return 0;
}

/* A router DEVICE hop runs the stream layer when the device offers it (P1-1): records are [stream_id][route label][payload]. A router
 * SERVER hop (peer_cn = the server role) never does: the server side is per connection, see the notes at rt_up. */
static int rv2_peer_speaks_streams(const gw_ctx_t *g) { return (!g->peer_cn || g->router_dev) && (g->peer_kem_caps & WIRE_CAP_STREAMS) != 0; }
static int rv2_peer_can_pq(const gw_ctx_t *g)          { return (g->peer_kem_caps & WIRE_KEM_CAP_PQ) != 0; }
static wire_sig_mode_t rv2_sig_for(const gw_ctx_t *g, wire_kem_mode_t kem) {
    return kem == KEM_PQ && (g->peer_sig_caps & WIRE_SIG_CAP_PQ) ? SIG_PQ : SIG_CLASSICAL;
}

/* Declare one stream type on the engine session (no data flows on it): device-initiated, else server-initiated. */
static void rv2_gw_declare(gw_ctx_t *g, uint32_t n, const char *type, rv2_open_result *r) {
    rv2_open_stream(g_rv2_eng, g->rv2_sid, RV2_DECL_BASE + n, type, RV2_INIT_DEVICE, r);
    if (r->action == RV2_ACT_REFUSE && r->reason == RV2_REJ_WRONG_INITIATOR)
        rv2_open_stream(g_rv2_eng, g->rv2_sid, RV2_STREAM_SERVER_BIT | (RV2_DECL_BASE + n), type, RV2_INIT_SERVER, r);
}

/*
 * Open the engine session for this peer and declare what is known in advance: the CLI stream types and,
 * for a peer without the stream layer, every type in its manifest (it may send any of them, and nothing
 * tells us which, so the session must protect the most sensitive one). start_pq: the keys already are PQ.
 * Returns the mode the session needs (KEM_CLASSICAL / KEM_PQ), -1 = refuse the session,
 * -2 = refuse: it needs PQ and the peer did not offer it.
 */
static int rv2_gw_open(gw_ctx_t *g, const rv2_manifest *m, int start_pq) {
    rv2_session_req rq;
    memset(&rq, 0, sizeof(rq));
    rq.manifest = m; rq.presented_cert_serial = m->certificate_serial;   /* bound to the certificate by name: rv2_gw_bind */
    rq.device_pq = rq.upstream_pq = rv2_peer_can_pq(g);
    rq.start_pq = start_pq;
    rv2_session_result res;
    if (rv2_open_session(g_rv2_eng, &rq, &res) < 0 || res.reason != RV2_OK) {
        char line[200]; snprintf(line, sizeof(line), "risk: manifest of '%s' rejected (%s)", m->device_id, rv2_reason_name(res.reason));
        log_err(line);
        return -1;
    }
    g->rv2_sid = res.session_id;
    /* The decision comes from the streams only. start_pq (a connection already running PQ because the peer was
     * not known yet) keeps THIS engine session PQ, but is not recorded as the device's decision: its next
     * connection starts in the mode its manifest needs. */
    int need_pq = 0;
    uint32_t n = 1;
    for (int i = 0; i < 2; i++) {
        if (!g->decl_types[i][0]) continue;
        rv2_open_result r;
        rv2_gw_declare(g, n++, g->decl_types[i], &r);
        if (r.action == RV2_ACT_ESCALATE) g->rv2_esc_wait = 1;   /* the engine waits for the PQ keys */
        if (r.action != RV2_ACT_REFUSE && r.stream_mode == RV2_MODE_PQ) need_pq = 1;
        printf("  [GW]  declared stream %-28s -> %s%s\n", g->decl_types[i], r.action == RV2_ACT_REFUSE ? "refused: " : rv2_mode_name(r.stream_mode),
               r.action == RV2_ACT_REFUSE ? rv2_reason_name(r.reason) : "");
        if (r.action == RV2_ACT_REFUSE && r.reason == RV2_REJ_PEER_CANNOT_PQ) return -2;
    }
    if (!rv2_peer_speaks_streams(g))
        for (size_t i = 0; i < m->n_types; i++) {
            rv2_open_result r;
            rv2_gw_declare(g, n++, m->stream_types[i], &r);
            if (r.action == RV2_ACT_ESCALATE) g->rv2_esc_wait = 1;   /* the engine waits for the PQ keys */
        if (r.action != RV2_ACT_REFUSE && r.stream_mode == RV2_MODE_PQ) need_pq = 1;
            printf("  [GW]  manifest stream %-28s -> %s%s\n", m->stream_types[i],
                   r.action == RV2_ACT_REFUSE ? "refused: " : rv2_mode_name(r.stream_mode), r.action == RV2_ACT_REFUSE ? rv2_reason_name(r.reason) : "");
            if (r.action == RV2_ACT_REFUSE && r.reason == RV2_REJ_PEER_CANNOT_PQ) {
                log_err("risk: this peer cannot do PQ but may send data that needs it — refusing the session");
                return -2;
            }
        }
    return need_pq ? KEM_PQ : KEM_CLASSICAL;
}

/* The manifest is bound to the authenticated certificate by name: its device_id must be the name the
 * CA-issued certificate proved (step 11). */
static int rv2_gw_bind(gw_ctx_t *g, const rv2_manifest *m) {
    if (!g->peer_name[0] || strcmp(m->device_id, g->peer_name) != 0) {
        char line[200];
        snprintf(line, sizeof(line), "risk: manifest is for '%s' but the certificate proved '%s' — refusing", m->device_id, g->peer_name);
        log_err(line);
        return -1;
    }
    g->rv2_bound = 1;
    return 0;
}

static void rv2_gw_end(gw_ctx_t *g) {
    if (g->lab_serial) {                                      /* drop labelling results nobody will collect */
        pthread_mutex_lock(&g_lab_mu);
        size_t k = 0;
        for (size_t i = 0; i < g_lab_nres; i++) if ((g_lab_res[i].ticket >> LAB_SERIAL_SHIFT) != g->lab_serial) g_lab_res[k++] = g_lab_res[i];
        g_lab_nres = k;
        pthread_mutex_unlock(&g_lab_mu);
    }
    if (g->rv2_on) { rv2_wire_close(&g->rv2w); g->rv2_on = 0; g->rv2_sid = 0; }
    if (g->rv2_sid && g_rv2_eng) rv2_close_session(g_rv2_eng, g->rv2_sid);
    g->rv2_sid = 0;
}

/* Keys were replaced (rekey / renegotiation): reset the wear counters; finish an engine escalation if PQ now. */
static void rv2_gw_rekeyed(gw_ctx_t *g) {
    g->rv2_wear_rekey = 0;
    if (!g->rv2_sid || !g_rv2_eng) return;
    rv2_notify_rekeyed(g_rv2_eng, g->rv2_sid);
    if (g->rv2_esc_wait && g->kem_mode == KEM_PQ) { g->rv2_esc_wait = 0; rv2_escalation_done(g_rv2_eng, g->rv2_sid, 1); }
}

/* Count traffic against the key's wear limits (policy). Never changes the mode. */
static void rv2_gw_wear(gw_ctx_t *g, size_t bytes) {
    rv2_wear_report w;
    if (!g->rv2_sid || !g_rv2_eng || rv2_account_traffic(g_rv2_eng, g->rv2_sid, bytes, 1, &w) < 0) return;
    if (w.state == RV2_WEAR_REQUEST || w.state == RV2_WEAR_AT_LIMIT) g->rv2_wear_rekey = 1;
}

/* ── Handshake transcript helpers ───────────────────────────────────── */
static void transcript_init(gw_ctx_t *g) {
    crypto_hash_sha256_init(&g->transcript);
    g->transcript_initialized = 1;
}

static void transcript_update(gw_ctx_t *g, msg_type_t type, const void *payload, size_t len) {
    if (!g->transcript_initialized) {
        transcript_init(g);
    }
    uint8_t t = (uint8_t)type;
    uint8_t len_le[4] = {
        (uint8_t)(len & 0xFF),
        (uint8_t)((len >> 8) & 0xFF),
        (uint8_t)((len >> 16) & 0xFF),
        (uint8_t)((len >> 24) & 0xFF)
    };
    crypto_hash_sha256_update(&g->transcript, &t, sizeof(t));
    crypto_hash_sha256_update(&g->transcript, len_le, sizeof(len_le));
    crypto_hash_sha256_update(&g->transcript, (const unsigned char *)payload, len);
}

static void transcript_hash(gw_ctx_t *g, uint8_t out[crypto_hash_sha256_BYTES]) {
    crypto_hash_sha256_state st = g->transcript;
    crypto_hash_sha256_final(&st, out);
}

static void log_transcript(gw_ctx_t *g, const char *when) {
    uint8_t h[crypto_hash_sha256_BYTES];
    char hex[2 * crypto_hash_sha256_BYTES + 1];
    transcript_hash(g, h);
    trust_hex(h, sizeof(h), hex);
    printf("    transcript SHA-256 (%s): %s\n", when, hex);
}

/* ── Recv helper with type check ─────────────────────────────────────── */
static int recv_expect(gw_ctx_t *g, msg_type_t expected,
                        void *buf, size_t buf_size, size_t *len_out)
{
    msg_type_t got;
    size_t     len;
    if (net_recv_frame(g->conn_fd, &got, buf, buf_size, &len) < 0) return -1;
    if (got != expected) {
        fprintf(stderr, "  [GW] Expected msg 0x%02X, got 0x%02X\n",
                (unsigned)expected, (unsigned)got);
        return -1;
    }
    if (len_out) *len_out = len;
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * Handshake steps
 * ══════════════════════════════════════════════════════════════════════ */

static int step1_recv_gateway_hello(gw_ctx_t *g) {
    log_step(1, "Receive GatewayHello  [Server → Gateway]");
    msg_gateway_hello_t hello;
    size_t len;
    if (recv_expect(g, MSG_GATEWAY_HELLO, &hello, sizeof(hello), &len) < 0) return -1;

    log_info("GatewayHello received");
    printf("    version       : %u\n", hello.version);
    printf("    supported KEM :%s%s\n",
           (hello.supported_kem & WIRE_KEM_CAP_CLASSICAL) ? "  Classical (X25519)" : "",
           (hello.supported_kem & WIRE_KEM_CAP_PQ)        ? "  PQ (Kyber-768)"     : "");
    printf("    supported SIG :%s%s\n",
           (hello.supported_sig & WIRE_SIG_CAP_CLASSICAL) ? "  Classical (ECDSA)"  : "",
           (hello.supported_sig & WIRE_SIG_CAP_PQ)        ? "  PQ (Dilithium)"     : "");

    /* Remember what the peer offers; the modes themselves are chosen from the risk
     * engine's recommendation, limited to these capabilities (gateway_negotiate.h). */
    g->peer_kem_caps = hello.supported_kem;
    g->peer_sig_caps = hello.supported_sig;
    /* save peer (server) nonce from GatewayHello */
    memcpy(g->nonce_peer, hello.nonce, NONCE_SIZE);
    log_info("Server nonce received");
    hex_dump("Server nonce", g->nonce_peer, NONCE_SIZE);
    fflush(stdout);
    transcript_update(g, MSG_GATEWAY_HELLO, &hello, sizeof(hello));
    return 0;
}

/*
 * Apply the negotiation policy (gateway_negotiate.h) for this session: the recommended modes
 * are mandatory, so a peer that did not offer them is rejected, never downgraded. On success
 * the modes to use are returned in *kem / *sig (the caller assigns them); on rejection
 * g->hs_error is set, one line is logged, and (notify_peer) a MSG_ERROR carrying the reason
 * is sent best-effort before the caller closes the session. Returns 0 or a gw_err_t (< 0).
 */
static int negotiate_modes(gw_ctx_t *g, wire_kem_mode_t rec_kem, wire_sig_mode_t rec_sig,
                           int notify_peer, wire_kem_mode_t *kem, wire_sig_mode_t *sig) {
    int rc = gw_negotiate_modes(rec_kem, rec_sig, g->peer_kem_caps, g->peer_sig_caps, kem, sig);
    if (rc == GW_OK) return GW_OK;

    g->hs_error = rc;
    char line[256];
    snprintf(line, sizeof(line),
             "%s: peer %s (%s) cannot satisfy the required mode — recommended KEM=%s SIG=%s, "
             "peer offers KEM caps 0x%02x SIG caps 0x%02x — rejecting the session",
             gw_err_name(rc), g->device_id, g->device_ip,
             rec_kem == KEM_PQ ? "PQ" : "Classical", rec_sig == SIG_PQ ? "PQ" : "Classical",
             g->peer_kem_caps, g->peer_sig_caps);
    log_err(line);
    if (notify_peer) {
        msg_error_t err;
        memset(&err, 0, sizeof(err));
        err.code = (uint8_t)(-rc);
        snprintf(err.message, sizeof(err.message), "%s", gw_err_name(rc));
        (void)NET_SEND(g->conn_fd, MSG_ERROR, &err);
    }
    return rc;
}

/*
 * Step 2: choose the modes for this connection (risk v2).
 *   - fixed by the caller (router server connections, --device-mode): those modes, no engine session;
 *   - the peer's manifest is known in advance (--manifest): open the engine session now; the mode is the
 *     highest over the declared streams (and, for a peer without the stream layer, its manifest's types);
 *     the manifest is bound to the certificate once the handshake has authenticated it;
 *   - otherwise (--manifest-dir: the peer is not known until it is authenticated): a stream-layer peer
 *     starts Classical (its streams escalate live); any other peer starts at the last decision for its
 *     address (router) or PQ if it offers PQ. The real decision follows authentication (rv2_gw_attach).
 */
static int step2_evaluate_risk(gw_ctx_t *g) {
    log_step(2, "Evaluate gateway identity & risk  [Internal]");

    /* session_id is generated here; step3_send_server_hello sends it and passes it to session_init. */
    if (g->random_sid)
        randombytes_buf(g->sess.session_id, STUB_SESSION_ID_SIZE);
    else
        for (int i = 0; i < STUB_SESSION_ID_SIZE; i++)
            g->sess.session_id[i] = (uint8_t)(0x20 + i);

    wire_kem_mode_t rec_kem = KEM_CLASSICAL;
    const char *why;
    if (g->force_modes) {
        rec_kem = g->force_kem;
        why = "fixed for this connection";
    } else if (g_rv2_manifest) {
        rv2_manifest m;
        if (rv2_gw_load_manifest(g, &m) != 0) { log_err("risk: no usable manifest — refusing the session (fail closed)"); return -1; }
        int r = rv2_gw_open(g, &m, 0);
        if (r == -1) return -1;
        if (r == -2) r = KEM_PQ;           /* negotiate_modes below rejects it with the standard error (and tells the peer) */
        rec_kem = (wire_kem_mode_t)r;
        g->rv2_decided = r;
        g->rv2_planned_pq = r == KEM_PQ;
        why = rv2_peer_speaks_streams(g) ? "highest of the declared streams (registry + rho)" : "highest of the manifest's stream types (registry + rho)";
    } else if (rv2_peer_speaks_streams(g)) {
        why = "stream-layer peer: starts Classical, each stream is decided when it opens";
    } else if (g->rv2_hint >= 0) {
        rec_kem = (wire_kem_mode_t)g->rv2_hint;
        why = "last decision for this device (re-checked once it is authenticated)";
    } else {
        rec_kem = rv2_peer_can_pq(g) ? KEM_PQ : KEM_CLASSICAL;
        why = "peer not known yet: PQ if it offers PQ (decided once it is authenticated)";
    }
    wire_sig_mode_t rec_sig = g->force_modes ? g->force_sig : rv2_sig_for(g, rec_kem);

    wire_kem_mode_t kem;
    wire_sig_mode_t sig;
    if (negotiate_modes(g, rec_kem, rec_sig, 1, &kem, &sig) < 0)
        return -1;
    g->kem_mode = kem;
    g->sig_mode = sig;
    printf("  [GW]  Risk engine recommends KEM=%s  (%s)\n", rec_kem == KEM_PQ ? "PQ" : "Classical", why);
    return 0;
}

static int step3_send_server_hello(gw_ctx_t *g) {
    log_step(3, "Send ServerHello  [Gateway → Server]");
    msg_server_hello_t hello;
    memset(&hello, 0, sizeof(hello));
    hello.version = PROTO_VERSION;

    /* session_id was pre-generated in step2_evaluate_risk so the risk engine
     * could register it; copy it into the hello message here. */
    memcpy(hello.session_id, g->sess.session_id, STUB_SESSION_ID_SIZE);

    /* Gateway generates its handshake nonce */
    if (generate_nonce(g->nonce_gw) != CRYPTO_OK) {
        log_err("generate_nonce failed");
        return -1;
    }
    memcpy(hello.nonce, g->nonce_gw, NONCE_SIZE);
    log_info("Gateway nonce generated");
    hex_dump("Gateway nonce", g->nonce_gw, NONCE_SIZE);
    fflush(stdout);

    if (session_init(&g->sess,
                     (kem_mode_t)g->kem_mode,
                     (sig_mode_t)g->sig_mode,
                     hello.session_id) != CRYPTO_OK) {
        log_err("session_init failed");
        return -1;
    }
    hello.proposed_kem = g->kem_mode;
    hello.proposed_sig = g->sig_mode;
    g->proposed_kem = g->kem_mode;
    g->proposed_sig = g->sig_mode;
    memcpy(hello.session_id, g->sess.session_id, STUB_SESSION_ID_SIZE);

    if (NET_SEND(g->conn_fd, MSG_SERVER_HELLO, &hello) < 0) return -1;
    log_info("ServerHello (session_id + proposed modes) sent");
    printf("    proposed KEM : %s\n", hello.proposed_kem == KEM_PQ ? "PQ" : "Classical");
    printf("    proposed SIG : %s\n", hello.proposed_sig == SIG_PQ ? "PQ" : "Classical");
    transcript_update(g, MSG_SERVER_HELLO, &hello, sizeof(hello));
    return 0;
}

static int step4_recv_confirm_mode(gw_ctx_t *g) {
    log_step(4, "Receive ConfirmMode  [Server → Gateway]");
    msg_confirm_mode_t msg;
    if (recv_expect(g, MSG_CONFIRM_MODE, &msg, sizeof(msg), NULL) < 0) return -1;

    /* The peer must confirm exactly what we proposed. Check BEFORE anything below touches
     * g->kem_mode / g->sig_mode / g->sess, so a mismatch derives no keys. */
    if (msg.kem_mode != g->proposed_kem || msg.sig_mode != g->proposed_sig) {
        int is_kem = (msg.kem_mode != g->proposed_kem);
        g->hs_error = is_kem ? GW_ERR_CONFIRM_KEM_MISMATCH : GW_ERR_CONFIRM_SIG_MISMATCH;
        char line[200];
        snprintf(line, sizeof(line),
                 "%s: peer %s (%s) confirmed KEM=%s SIG=%s but we proposed KEM=%s SIG=%s — aborting",
                 gw_err_name(g->hs_error), g->device_id, g->device_ip,
                 msg.kem_mode == KEM_PQ ? "PQ" : "Classical", msg.sig_mode == SIG_PQ ? "PQ" : "Classical",
                 g->proposed_kem == KEM_PQ ? "PQ" : "Classical", g->proposed_sig == SIG_PQ ? "PQ" : "Classical");
        log_err(line);
        return -1;
    }
    log_info("Mode selection confirmed by server");
    printf("    locked KEM : %s\n", msg.kem_mode == KEM_PQ ? "PQ" : "Classical");
    printf("    locked SIG : %s\n", msg.sig_mode == SIG_PQ ? "PQ" : "Classical");
    g->kem_mode = msg.kem_mode;
    g->sig_mode = msg.sig_mode;
    g->sess.kem_mode = (kem_mode_t)msg.kem_mode;
    g->sess.sig_mode = (sig_mode_t)msg.sig_mode;
    transcript_update(g, MSG_CONFIRM_MODE, &msg, sizeof(msg));
    return 0;
}

static int step6_recv_key_exchange(gw_ctx_t *g) {
    log_step(6, "Receive KeyExchange  [Server → Gateway]");
    msg_key_exchange_t msg;
    if (recv_expect(g, MSG_KEY_EXCHANGE, &msg, sizeof(msg), NULL) < 0) return -1;
    hex_dump("Server PK received", msg.public_key, STUB_PK_SIZE);

    memcpy(g->peer_kem_pk, msg.public_key, STUB_PK_SIZE);
    if (kem_encapsulate(&g->sess, msg.public_key, g->kem_ct, g->shared_secret) != CRYPTO_OK) {
        log_err("kem_encapsulate failed");
        return -1;
    }
    hex_dump("Shared secret (derived)", g->shared_secret, STUB_SHARED_SIZE);
    transcript_update(g, MSG_KEY_EXCHANGE, &msg, sizeof(msg));
    return 0;
}

static int step7_send_key_exchange(gw_ctx_t *g) {
    log_step(7, "Send KeyExchange  [Gateway → Server]");
    msg_key_exchange_t msg;
    memset(&msg, 0, sizeof(msg));
    /*
     * For X25519: kem_ct holds the ephemeral public key produced by
     * x25519_encapsulate.  Both fields carry it so the server can use
     * msg.ciphertext for kem_decapsulate regardless of algorithm.
     */
    memcpy(msg.public_key, g->kem_ct, STUB_CT_SIZE);
    memcpy(msg.ciphertext, g->kem_ct, STUB_CT_SIZE);

    if (NET_SEND(g->conn_fd, MSG_KEY_EXCHANGE, &msg) < 0) return -1;
    hex_dump("Gateway ciphertext/PK sent", g->kem_ct, STUB_PK_SIZE);
    transcript_update(g, MSG_KEY_EXCHANGE, &msg, sizeof(msg));
    return 0;
}

static int step9_derive_keys(gw_ctx_t *g) {
    log_step(9, "Derive session keys via HKDF  [Internal]");
    int pq = (g->sess.kem_mode == KEM_PQ);
    if (kdf_derive(&g->sess, g->shared_secret, STUB_SHARED_SIZE,
                   g->nonce_gw, g->nonce_peer,
                   g->kem_ct,      pq ? KYBER768_CT_SIZE : X25519_CT_SIZE,
                   g->peer_kem_pk, pq ? KYBER768_PK_SIZE : X25519_PK_SIZE,
                   PARTY_GATEWAY) != CRYPTO_OK) {
        log_err("kdf_derive failed");
        return -1;
    }
    hex_dump("AES key (enc)", g->sess.aes_key_enc, 32);
    hex_dump("AES key (dec)", g->sess.aes_key_dec, 32);
    hex_dump("IV seed (enc)", g->sess.iv_seed_enc, 12);
    hex_dump("IV seed (dec)", g->sess.iv_seed_dec, 12);
    /* Reset both TX and RX sequence counters after key derivation */
    g->sess.seq_num_enc = 0;
    g->sess.seq_num_dec = 0;
    g->rx_seq           = 0;
    log_info("Session keys ready");

    /* Layer 2: authenticate this session's frames from here on (session-management/l2_stream.h),
     * once per connection -- a rekey or renegotiation runs this step again but keeps these keys.
     * We sent our key exchange before deriving, so the device gets the keys only when it reads it:
     * we tag once its first tagged frame arrives (its certificate at the latest), and require tags
     * from then on. So both directions are authenticated before the handshake completes; only the
     * hellos and the key exchange, before any key exists, are not. Not an L2 session (TCP): ENOENT. */
    if (g_l2_link && !g->l2_keyed &&
        l2_set_frame_keys(g_l2_link, g->conn_fd, hmac_sha256, g->sess.l2_key_enc, g->sess.l2_key_dec, 0) == 0) {
        g->l2_keyed = 1;
        log_info("Layer-2 frame keys installed (right after the key exchange)");
    }
    return 0;
}

static int step10_recv_verify_server_cert(gw_ctx_t *g) {
    log_step(10, "Receive Server certificate  [Server → Gateway]");
    msg_signed_certificate_t msg;
    size_t len = 0;
    if (recv_expect(g, MSG_SIGNED_CERTIFICATE, &msg, sizeof(msg), &len) < 0) return -1;
    if (cert_msg_validate(&msg, len) < 0) {
        log_err("Malformed Server certificate message");
        return -1;
    }
    printf("    ← received MSG_SIGNED_CERTIFICATE (0x%02X): %zu B payload (cert_len field = %u) + %d B frame header\n",
           (unsigned)MSG_SIGNED_CERTIFICATE, len, msg.cert_len, FRAME_HEADER_SIZE);
    printf("    what the Server claims to be (nothing below is trusted yet):\n");
    trust_print_cert_info(stdout, "    ", msg.cert_der, msg.cert_len);
    transcript_update(g, MSG_SIGNED_CERTIFICATE, &msg, cert_msg_wire_size(&msg));
    log_transcript(g, "after Server certificate");

    log_step(11, "Verify Server certificate against baked-in CA public key  [Internal]");
    if (trust_verify_peer_cert(g->sig_mode, msg.cert_der, msg.cert_len, g->peer_cn ? g->peer_cn : g_peer_cn,
                               g->peer_pk, sizeof(g->peer_pk), &g->peer_pk_len) < 0) {
        log_err("Server certificate REJECTED");
        return -1;
    }
    if (der_cert_subject_cn(msg.cert_der, msg.cert_len, g->peer_name, sizeof(g->peer_name)) < 0)
        g->peer_name[0] = '\0';
    char fp[65];
    trust_fingerprint_hex(g->peer_pk, g->peer_pk_len, fp);
    log_info("Server certificate verified against baked-in CA public key ✓");
    printf("    Server's public key (%zu bytes, SHA-256 %s) is now the key its CertVerify must match\n",
           g->peer_pk_len, fp);
    return 0;
}

static int step12_send_cert(gw_ctx_t *g) {
    log_step(12, "Send own certificate  [Gateway → Server]  (baked-in, CA-issued)");

    size_t len = 0;
    const uint8_t *der = trust_node_cert(g->sig_mode, &len);
    msg_signed_certificate_t msg;
    if (!der || len == 0 || len > sizeof(msg.cert_der)) {
        log_err("Baked-in Gateway certificate is missing or too large");
        return -1;
    }
    memcpy(msg.cert_der, der, len);
    msg.cert_len = (uint32_t)len;

    printf("    presenting the baked-in %s certificate (the one matching the negotiated mode);\n"
           "    it was issued by the CA at enrollment — the CA is not contacted now\n",
           trust_mode_name(g->sig_mode));
    trust_print_cert_info(stdout, "    ", der, len);

    if (net_send_cert(g->conn_fd, MSG_SIGNED_CERTIFICATE, &msg) < 0) return -1;
    printf("    → sent MSG_SIGNED_CERTIFICATE (0x%02X): %zu B payload + %d B frame header = %zu B on the wire\n",
           (unsigned)MSG_SIGNED_CERTIFICATE, cert_msg_wire_size(&msg), FRAME_HEADER_SIZE,
           cert_msg_wire_size(&msg) + FRAME_HEADER_SIZE);
    transcript_update(g, MSG_SIGNED_CERTIFICATE, &msg, cert_msg_wire_size(&msg));
    log_transcript(g, "after Gateway certificate");
    return 0;
}

static int step13b_recv_cert_verify(gw_ctx_t *g) {
    log_step(13, "Receive CertVerify (proof of key possession)  [Server → Gateway]");
    msg_cert_verify_t cv;
    size_t len = 0;
    if (recv_expect(g, MSG_CERT_VERIFY, &cv, sizeof(cv), &len) < 0) return -1;
    if (cert_verify_msg_validate(&cv, len) < 0) {
        log_err("Malformed CertVerify message");
        return -1;
    }
    printf("    ← received MSG_CERT_VERIFY (0x%02X): %zu B payload + %d B frame header\n",
           (unsigned)MSG_CERT_VERIFY, len, FRAME_HEADER_SIZE);
    uint8_t thash[crypto_hash_sha256_BYTES];
    transcript_hash(g, thash);
    if (cert_verify_check(&g->sess, CERT_VERIFY_LABEL_SERVER, thash, g->peer_pk, &cv) < 0) {
        log_err("Server CertVerify FAILED — peer does not hold its certificate's key");
        return -1;
    }
    log_info("Server proved possession of its certificate's key ✓");
    transcript_update(g, MSG_CERT_VERIFY, &cv, cert_verify_msg_wire_size(&cv));
    log_transcript(g, "after Server CertVerify");
    return 0;
}

static int step13c_send_cert_verify(gw_ctx_t *g) {
    log_step(13, "Send CertVerify (proof of key possession)  [Gateway → Server]");
    printf("    why: a certificate is public; this signature shows we hold the matching secret key\n");
    uint8_t thash[crypto_hash_sha256_BYTES];
    transcript_hash(g, thash);

    msg_cert_verify_t cv;
    if (cert_verify_make(&g->sess, CERT_VERIFY_LABEL_GATEWAY, thash, g_identity[g->sig_mode].sk, &cv) < 0) {
        log_err("Could not sign the transcript with the Gateway's key");
        return -1;
    }
    if (net_send_cert_verify(g->conn_fd, &cv) < 0) return -1;
    printf("    → sent MSG_CERT_VERIFY (0x%02X): %zu B payload + %d B frame header = %zu B on the wire\n",
           (unsigned)MSG_CERT_VERIFY, cert_verify_msg_wire_size(&cv), FRAME_HEADER_SIZE,
           cert_verify_msg_wire_size(&cv) + FRAME_HEADER_SIZE);
    transcript_update(g, MSG_CERT_VERIFY, &cv, cert_verify_msg_wire_size(&cv));
    log_transcript(g, "after Gateway CertVerify — feeds the Finished HMACs");
    return 0;
}

/* Steps 10-13c: mutual authentication from the baked-in trust. Runs after
 * key derivation, on the initial handshake and again on every rekey (g->sig_mode
 * may have flipped, which just selects the other mode's cert and key). */
static int gateway_authenticate(gw_ctx_t *g) {
    size_t ca_len = 0;
    const uint8_t *ca = trust_ca_pk(g->sig_mode, &ca_len);
    char ca_fp[65], own_fp[65];
    trust_fingerprint_hex(ca, ca_len, ca_fp);
    trust_fingerprint_hex(g_identity[g->sig_mode].pk, trust_sig_pk_len(g->sig_mode), own_fp);
    printf("\n  ┌── CERTIFICATE EXCHANGE (mutual authentication) ──────────────────────\n");
    printf("  │  signature mode : %s\n", trust_mode_name(g->sig_mode));
    printf("  │  trust anchor   : baked-in CA public key, %zu B, SHA-256 %s\n", ca_len, ca_fp);
    if (trust_dump_enabled()) trust_print_hex_block(stdout, "  │      ", ca, ca_len);
    printf("  │  own identity   : CN=%s, public key SHA-256 %s\n", trust_node_cn(), own_fp);
    if (trust_dump_enabled()) trust_print_hex_block(stdout, "  │      ", g_identity[g->sig_mode].pk, trust_sig_pk_len(g->sig_mode));
    printf("  │  own secret key : %zu B, loaded from its 0600 file — NOT logged, never leaves this node\n",
           trust_sig_sk_len(g->sig_mode));
    printf("  │  message order  : Server cert → Gateway cert → verify → Server CertVerify → Gateway CertVerify\n");
    printf("  └───────────────────────────────────────────────────────────────────────\n");

    if (step10_recv_verify_server_cert(g) < 0) return -1;
    if (step12_send_cert(g)               < 0) return -1;
    if (step13b_recv_cert_verify(g)       < 0) return -1;
    if (step13c_send_cert_verify(g)       < 0) return -1;
    log_info("Mutual authentication complete ✓ — both sides proved identity from the same CA");
    return 0;
}

static int step14_recv_finished(gw_ctx_t *g) {
    log_step(14, "Receive Finished (HMAC proof)  [Server → Gateway]");
    msg_finished_t msg;
    if (recv_expect(g, MSG_FINISHED, &msg, sizeof(msg), NULL) < 0) return -1;
    uint8_t thash[crypto_hash_sha256_BYTES];
    uint8_t expected[STUB_HMAC_SIZE];
    transcript_hash(g, thash);
    if (hmac_sha256(g->sess.aes_key_dec, sizeof(g->sess.aes_key_dec),
                    thash, sizeof(thash), expected) != CRYPTO_OK ||
        sodium_memcmp(expected, msg.hmac, STUB_HMAC_SIZE) != 0) {
        log_err("Server HMAC proof FAILED");
        return -1;
    }
    log_info("Server HMAC proof verified ✓");
    hex_dump("HMAC", msg.hmac, STUB_HMAC_SIZE);
    return 0;
}

static int step15_send_finished(gw_ctx_t *g) {
    log_step(15, "Send Finished (HMAC proof)  [Gateway → Server]");
    msg_finished_t msg;
    uint8_t thash[crypto_hash_sha256_BYTES];
    transcript_hash(g, thash);
    if (hmac_sha256(g->sess.aes_key_enc, sizeof(g->sess.aes_key_enc),
                    thash, sizeof(thash), msg.hmac) != CRYPTO_OK) {
        log_err("hmac_compute failed");
        return -1;
    }
    if (NET_SEND(g->conn_fd, MSG_FINISHED, &msg) < 0) return -1;
    log_info("Gateway HMAC proof sent");
    hex_dump("HMAC", msg.hmac, STUB_HMAC_SIZE);
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * Data phase
 * ══════════════════════════════════════════════════════════════════════ */

/* ══════════════════════════════════════════════════════════════════════
 * Risk v2 stream layer — with a peer that offers WIRE_CAP_STREAMS (server.c, including its --l2 device role).
 * Wire: stream_id (4 B LE) is the first thing inside each encrypted record's plaintext; stream 0 carries
 * OPEN/CLOSE/ACCEPT/REFUSE. Frames, AD, keys and the handshake are untouched. Logic lives in risk_v2/src/wire.
 * ══════════════════════════════════════════════════════════════════════ */
static long now_ms(void);

static int rv2_gw_flush(gw_ctx_t *g) {
    for (size_t i = 0; i < rv2_wire_out_count(&g->rv2w); i++) {
        size_t n; const uint8_t *o = rv2_wire_out_get(&g->rv2w, i, &n);
        if (dc_send(g->conn_fd, &g->sess, o, n, NULL) < 0) { rv2_wire_out_clear(&g->rv2w); return -1; }
    }
    rv2_wire_out_clear(&g->rv2w);
    return 0;
}

/* The wire layer asks for an escalation; it runs from data_loop (rv2_gw_step), never nested inside a record handler. */
static int rv2_gw_escalate_cb(void *ctx, uint32_t trigger) {
    gw_ctx_t *g = ctx;
    g->rv2_esc_pending = 1;
    g->rv2_trigger     = trigger;
    return 2;
}

/* ── PQ_STATS=1 (demo UI): bytes and records per session and stream, each direction, printed once a second ──────
 *   [STATS] traffic sess=S stream=I type=T dir=rx|tx bytes=N records=N      (totals since the stream was first seen)
 * Off by default: one cached getenv test per record, no thread, no output. rx = device -> gateway, tx = gateway -> device. */
#define TS_MAX 256
typedef struct { uint64_t sid; uint32_t stream; char type[64]; uint64_t bytes[2], recs[2], printed[2]; } ts_ent_t;
static ts_ent_t        g_ts[TS_MAX];
static int             g_ts_n;
static pthread_mutex_t g_ts_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_once_t  g_ts_once = PTHREAD_ONCE_INIT;
static _Atomic int     g_ts_on = -1;

static int ts_enabled(void) {
    int v = atomic_load_explicit(&g_ts_on, memory_order_relaxed);
    if (v < 0) { const char *e = getenv("PQ_STATS"); v = e && !strcmp(e, "1"); atomic_store(&g_ts_on, v); }
    return v;
}

static void *ts_reporter(void *arg) {
    (void)arg;
    for (;;) {
        sleep(1);
        pthread_mutex_lock(&g_ts_mu);
        for (int i = 0; i < g_ts_n; i++)
            for (int d = 0; d < 2; d++) {
                ts_ent_t *e = &g_ts[i];
                if (e->recs[d] == e->printed[d]) continue;
                printf("[STATS] traffic sess=%llu stream=%u type=%s dir=%s bytes=%llu records=%llu\n", (unsigned long long)e->sid,
                       e->stream, e->type, d ? "tx" : "rx", (unsigned long long)e->bytes[d], (unsigned long long)e->recs[d]);
                e->printed[d] = e->recs[d];
            }
        pthread_mutex_unlock(&g_ts_mu);
        fflush(stdout);
    }
    return NULL;
}
static void ts_start(void) {
    pthread_t th;
    if (pthread_create(&th, NULL, ts_reporter, NULL) == 0) pthread_detach(th);
}

/* One record of `bytes` payload bytes on stream `stream` of g's session (dir 0 = rx, 1 = tx). */
static void ts_add(const gw_ctx_t *g, uint32_t stream, int dir, size_t bytes) {
    if (!ts_enabled() || !g->rv2_sid || !stream) return;
    pthread_mutex_lock(&g_ts_mu);
    int i;
    for (i = 0; i < g_ts_n; i++) if (g_ts[i].sid == g->rv2_sid && g_ts[i].stream == stream) break;
    if (i == g_ts_n) {
        if (g_ts_n == TS_MAX) { pthread_mutex_unlock(&g_ts_mu); return; }
        memset(&g_ts[i], 0, sizeof g_ts[i]);
        g_ts[i].sid = g->rv2_sid; g_ts[i].stream = stream;
        snprintf(g_ts[i].type, sizeof g_ts[i].type, "-");
        rv2_explanation ex;                                   /* the engine knows the stream's type (no lock order issue: g_ts_mu is a leaf) */
        if (g_rv2_eng && rv2_query_stream(g_rv2_eng, g->rv2_sid, stream, &ex) == 0 && ex.stream_type[0])
            snprintf(g_ts[i].type, sizeof g_ts[i].type, "%s", ex.stream_type);
        g_ts_n++;
    }
    g_ts[i].bytes[dir] += bytes;
    g_ts[i].recs[dir]++;
    pthread_mutex_unlock(&g_ts_mu);
    pthread_once(&g_ts_once, ts_start);
}

static int rv2_gw_send_data(gw_ctx_t *g, const char *s, size_t n) {
    uint32_t id = rv2_wire_first_open(&g->rv2w);
    if (!id) return 0;                                   /* no stream open: send nothing */
    uint8_t rec[DC_MAX_PLAINTEXT];
    if (n > sizeof(rec) - 4) n = sizeof(rec) - 4;
    size_t rl = rv2_wire_put_record(rec, sizeof(rec), id, (const uint8_t *)s, n);
    uint64_t seq;
    if (!rl || dc_send(g->conn_fd, &g->sess, rec, rl, &seq) < 0) { log_err("send on stream failed"); return -1; }
    ts_add(g, id, 1, n);
    printf("\n  [GW] → Sent on stream %u (seq=%llu, %zu B): \"%.*s%s\"\n", id, (unsigned long long)seq, n,
           (int)(n > 40 ? 40 : n), s, n > 40 ? "…" : "");
    return 0;
}

static int rv2_gw_deliver(gw_ctx_t *g, const uint8_t *pt, size_t len, uint64_t seq) {
    uint32_t id = 0; const uint8_t *d = NULL; size_t dl = 0;
    rv2_wire_verdict v = rv2_wire_on_plaintext(&g->rv2w, pt, len, (uint64_t)now_ms(), &id, &d, &dl);
    if (v == RV2_WIRE_DELIVER) {
        ts_add(g, id, 0, dl);
        printf("  [GW] ← stream %u (seq=%llu): \"%.*s\"\n", id, (unsigned long long)seq, (int)dl, (const char *)d);
    }
    else if (v == RV2_WIRE_DROP)
        printf("  [GW] ← record on a stream that is not open — dropped (seq=%llu)\n", (unsigned long long)seq);
    /* While our own rekey runs the peer is not reading data: replies stay queued and go out afterwards. */
    if (!g->rv2_in_rekey && rv2_gw_flush(g) < 0) return -1;
    if (v == RV2_WIRE_FATAL) { log_err("risk: stream-layer protocol violation — closing"); return -1; }
    return 0;
}

static int send_encrypted_payload(gw_ctx_t *g, const char *plaintext_str, size_t pt_len) {
    if (g->rv2_on) return rv2_gw_send_data(g, plaintext_str, pt_len);
    uint64_t seq;
    if (dc_send(g->conn_fd, &g->sess, (const uint8_t *)plaintext_str, pt_len, &seq) < 0) {
        log_err("send_encrypted_payload failed");
        return -1;
    }
    printf("\n  [GW] → Sent encrypted payload (seq=%llu, %zu B): \"%.*s%s\"\n",
           (unsigned long long)seq, pt_len,
           (int)(pt_len > 40 ? 40 : pt_len), plaintext_str,
           pt_len > 40 ? "…" : "");
    return 0;
}

/* Verify + decrypt one MSG_ENCRYPTED_PAYLOAD frame payload and log it.
 * A replayed / out-of-order / forged record is fatal for the session. */
static int deliver_payload(gw_ctx_t *g, const uint8_t *frame, size_t len) {
    uint8_t  plaintext[DC_MAX_PLAINTEXT + 1];
    size_t   pt_len;
    uint64_t seq;
    if (g_l2_link && !g->l2_auth_logged && l2_session_authenticated(g_l2_link, g->conn_fd)) {
        g->l2_auth_logged = 1;
        log_info("Layer-2 frames authenticated ✓ (a forged restart frame can no longer end this session)");
    }
    int rc = dc_open(&g->sess, frame, len, plaintext, sizeof(plaintext), &pt_len, &seq);
    if (rc == DC_ERR_REPLAY)    { log_err("record seq != expected (replay / reorder) — closing"); return -1; }
    if (rc == DC_ERR_MALFORMED) { log_err("malformed encrypted record — closing");               return -1; }
    if (rc < 0)                 { log_err("aead_decrypt failed");                                return -1; }
    g->rx_seq = g->sess.seq_num_dec;
    rv2_gw_wear(g, pt_len);                                  /* P0-4: what this key opens wears it as much as what it seals */
    if (g->router_peer) return rt_route_record(g->router_peer, plaintext, pt_len);   /* arrived mid-rekey */
    if (g->rv2_on) return rv2_gw_deliver(g, plaintext, pt_len, seq);
    printf("  [GW] ← Received encrypted payload (seq=%llu): \"%s\"\n",
           (unsigned long long)seq, plaintext);
    return 0;
}

/*
 * Read ONE frame (the caller has already seen the socket become readable).
 * Returns 0 after delivering a data record, 1 if it was a MSG_REKEY_REQUEST from the peer
 * (copied into req_buf for refuse_peer_rekey), -1 on error / closed peer.
 */
static int recv_encrypted_payload(gw_ctx_t *g,
                                   uint8_t *req_buf, size_t req_buf_size,
                                   size_t *req_len_out)
{
    uint8_t    buf[DC_MAX_RECORD];
    msg_type_t type;
    size_t     len;

    if (net_recv_frame(g->conn_fd, &type, buf, sizeof(buf), &len) < 0) return -1;

    if (type == MSG_REKEY_REQUEST) {
        if (req_buf && req_len_out) {
            size_t copy_len = len < req_buf_size ? len : req_buf_size;
            memcpy(req_buf, buf, copy_len);
            *req_len_out = copy_len;
        }
        return 1;
    }

    if (type != MSG_ENCRYPTED_PAYLOAD) {
        fprintf(stderr, "  [GW] Unexpected msg 0x%02X in data phase\n", (unsigned)type);
        return -1;
    }
    return deliver_payload(g, buf, len);
}

/* ══════════════════════════════════════════════════════════════════════
 * Rekey sub-flow  (opt 7.*)
 * ══════════════════════════════════════════════════════════════════════ */

/* Only the Gateway starts a rekey. A peer (server or device) never asks for one: it changes what it sends (opens or
 * adjusts streams) and the risk engine here decides whether that needs a rekey. A REKEY_REQUEST from a peer in the
 * data phase is refused with REKEY_ACK accepted=0 and the session carries on in its current modes and keys. */
static int refuse_peer_rekey(gw_ctx_t *g, const uint8_t *req_buf, size_t req_len) {
    msg_rekey_request_t req = {0};
    memcpy(&req, req_buf, req_len < sizeof(req) ? req_len : sizeof(req));
    char line[160];
    snprintf(line, sizeof(line), "Rekey request from the peer refused (KEM=%s, reason 0x%02X): only the Gateway starts a rekey",
             req.new_kem_mode == KEM_PQ ? "PQ" : "Classical", req.reason);
    log_info(line);
    msg_rekey_ack_t ack = { .accepted = 0x00 };
    return NET_SEND(g->conn_fd, MSG_REKEY_ACK, &ack) < 0 ? -1 : 0;
}

/*
 * Wait for the server's MSG_REKEY_ACK. The link is full duplex now, so data
 * records the server sent BEFORE it saw our request can still be in flight.
 * They were sealed under the old keys, which are still active, so deliver them
 * normally and keep waiting. (After the ACK the server sends no data until the
 * new keys are up.)
 */
static int recv_rekey_ack(gw_ctx_t *g, msg_rekey_ack_t *ack) {
    for (;;) {
        uint8_t    buf[DC_MAX_RECORD];
        msg_type_t type;
        size_t     len;
        if (net_recv_frame(g->conn_fd, &type, buf, sizeof(buf), &len) < 0) return -1;
        if (type == MSG_ENCRYPTED_PAYLOAD) {
            if (deliver_payload(g, buf, len) < 0) return -1;
            continue;
        }
        if (type == MSG_REKEY_ACK && len == sizeof(*ack)) {
            memcpy(ack, buf, sizeof(*ack));
            return 0;
        }
        /* A peer never starts a rekey, so a REKEY_REQUEST here is a protocol error like any other message. */
        fprintf(stderr, "  [GW] Expected REKEY_ACK, got 0x%02X (%zu B)\n", (unsigned)type, len);
        return -1;
    }
}

static int request_rekey(gw_ctx_t *g,
                          wire_kem_mode_t new_kem, wire_sig_mode_t new_sig,
                          uint8_t reason)
{
    /* Never ask for a mode the peer did not offer: reject (close the session) instead. */
    wire_kem_mode_t rk;
    wire_sig_mode_t rs;
    if (negotiate_modes(g, new_kem, new_sig, 1, &rk, &rs) < 0) return -1;

    printf("\n  ┌─ REKEY FLOW (risk escalation) ─────────────────────┐\n");
    log_info("Escalating modes due to risk trigger...");

    msg_rekey_request_t req;
    req.new_kem_mode = new_kem;
    req.new_sig_mode = new_sig;
    req.reason       = reason;
    if (NET_SEND(g->conn_fd, MSG_REKEY_REQUEST, &req) < 0) return -1;
    printf("  │  Rekey request sent → KEM=%s, SIG=%s\n",
           req.new_kem_mode == KEM_PQ ? "PQ" : "Classical",
           req.new_sig_mode == SIG_PQ ? "PQ" : "Classical");

    msg_rekey_ack_t ack;
    if (recv_rekey_ack(g, &ack) < 0) return -1;
    if (ack.accepted != 0x01) { log_err("Server rejected rekey"); return -1; }
    log_info("Rekey acknowledged by server");

    if (session_rekey(&g->sess, req.new_kem_mode, req.new_sig_mode) != CRYPTO_OK) {
        log_err("session_rekey failed");
        return -1;
    }
    g->kem_mode = req.new_kem_mode;
    g->sig_mode = req.new_sig_mode;

    /* sig_mode may have flipped classical↔PQ — gateway_authenticate() below
     * presents/verifies the certs and keys of the new mode. */
    int pq = g->kem_mode == KEM_PQ || g->sig_mode == SIG_PQ;
    if (pq) fpga_pq_begin();
    int krc = (step6_recv_key_exchange(g) < 0 || step7_send_key_exchange(g) < 0 ||
               step9_derive_keys(g) < 0 || gateway_authenticate(g) < 0) ? -1 : 0;
    if (pq) fpga_pq_end();
    if (krc < 0) return -1;

    msg_rekey_done_t done;
    if (recv_expect(g, MSG_REKEY_DONE, &done, sizeof(done), NULL) < 0) return -1;
    log_info("New session keys active ✓");
    rv2_gw_rekeyed(g);
    printf("  └────────────────────────────────────────────────────┘\n");
    return 0;
}

/* ── Risk v2: after authentication, during the data phase ─────────────────── */

/* Escalate this session to PQ through the existing rekey flow (signature mode unchanged: no certificate change). */
static int rv2_gw_escalate_now(gw_ctx_t *g, const char *why) {
    char line[160];
    snprintf(line, sizeof(line), "risk: %s needs PQ — escalating through the rekey flow", why);
    log_info(line);
    g->rv2_esc_wait = 1;
    if (request_rekey(g, KEM_PQ, g->sig_mode, 0x03) < 0) {
        if (g->rv2_sid) rv2_escalation_done(g_rv2_eng, g->rv2_sid, 0);
        g->rv2_esc_wait = 0;
        return -1;
    }
    return 0;
}

/*
 * Right after the handshake, before any data is read: bind the peer's manifest to the certificate it just
 * proved, take the real decision, and escalate before data flows if it needs more than the connection has.
 * A session with fixed modes (router server connections, --device-mode) has no engine session.
 * 0 = go on; -1 = refuse the session (no manifest, manifest for someone else, PQ needed but impossible).
 */
static int rv2_gw_attach(gw_ctx_t *g) {
    g->rv2_decided = -1;
    if (g->force_modes) return 0;
    rv2_manifest m;
    if (g->rv2_sid) {                                        /* opened at step 2 (--manifest) */
        if (rv2_gw_load_manifest(g, &m) != 0 || rv2_gw_bind(g, &m) < 0) return -1;
        g->rv2_decided = g->rv2_planned_pq ? KEM_PQ : KEM_CLASSICAL;
        if (g->rv2_esc_wait && g->kem_mode == KEM_PQ) { g->rv2_esc_wait = 0; rv2_escalation_done(g_rv2_eng, g->rv2_sid, 1); }
    } else {
        int lr = rv2_gw_load_manifest(g, &m);
        if (lr != 0) {
            char line[200];
            snprintf(line, sizeof(line), "risk: no usable manifest for '%s' — refusing the session (fail closed)", g->peer_name);
            log_err(line);
            return -1;
        }
        if (!g_rv2_have_issuer) { log_err("risk: --manifest-issuer-pk is not set, no manifest can be verified — refusing"); return -1; }
        if (rv2_gw_bind(g, &m) < 0) return -1;
        int r = rv2_gw_open(g, &m, g->kem_mode == KEM_PQ);
        if (r < 0) return -1;
        g->rv2_decided = r;
        if (r == KEM_PQ && g->kem_mode != KEM_PQ && rv2_gw_escalate_now(g, "this peer's data") < 0) return -1;
    }
    if (g->rv2_esc_wait && g->kem_mode == KEM_PQ) { g->rv2_esc_wait = 0; rv2_escalation_done(g_rv2_eng, g->rv2_sid, 1); }
    printf("  [GW]  Risk decision for %s: %s (session runs KEM=%s)\n", g->peer_name, g->rv2_decided == KEM_PQ ? "PQ" : "Classical",
           g->kem_mode == KEM_PQ ? "PQ" : "Classical");
    if (rv2_peer_speaks_streams(g)) {
        rv2_wire_init(&g->rv2w, g_rv2_eng, g->rv2_sid, (g->router_dev || strcmp(g_peer_cn, TRUST_ROLE_DEVICE) == 0) ? RV2_PEER_DEVICE : RV2_PEER_SERVER,
                      rv2_gw_escalate_cb, g);
        rv2_wire_set_timeouts(&g->rv2w, RV2_WIRE_HELD_TIMEOUT_MS, g_label_timeout_ms);
        if (g_max_pending) rv2_wire_set_max_pending(&g->rv2w, g_max_pending);
        pthread_mutex_lock(&g_lab_mu); g->lab_serial = g_lab_next_serial++; pthread_mutex_unlock(&g_lab_mu);
        g->rv2_on = 1;
        log_info("Stream layer active: every stream is decided by the registry and rho when it opens");
    } else {
        log_info("Peer has no stream layer: the session covers every stream type in its manifest");
    }
    return 0;
}

static int rv2_gw_events(gw_ctx_t *g, const rv2_event *ev, int n);
static void rt_risk_events(rv2_event *ev, int n);

/* One finished stream job for session g: ready / retry / failed on its wire, and the JEV-down policy (queue / pq / hold). */
static void rv2_gw_label_result(gw_ctx_t *g, const lab_res_t *res, uint64_t now) {
    uint32_t id = (uint32_t)(res->ticket & 0xffffffffu);
    int r;
    if (res->applied) {                                /* P1-3: the device may now open this type by name (its manifest stays as signed) */
        for (size_t k = 0; k < RV2_MAX_PENDING; k++) {
            rv2_wire_pending *q = rv2_wire_pending_get(&g->rv2w, k);
            if (!q || q->id != id) continue;
            if (g->peer_name[0] && rv2_enrolled_for_add(g_rv2_eng, g->peer_name, q->type) == 0) {
                char efp[700]; const char *rb = strrchr(res->d.registry_path, '/'); rb = rb ? rb + 1 : res->d.registry_path;
                if (!strncmp(rb, "registry-", 9)) { rv2_gw_ef_path(res->d.registry_path, efp, sizeof efp); snprintf(g_ef_cur, sizeof g_ef_cur, "%s", efp); }
                else snprintf(efp, sizeof efp, "%s", g_ef_cur);   /* the type already existed: keep the file in use */
                if (rv2_enrolled_for_save(g_rv2_eng, efp) != 0) printf("  [GW]  warning: could not save %s (enrolled_for is kept in memory only)\n", efp);
            }
            break;
        }
    }
    if (res->applied)                                  { rv2_wire_label_ready(&g->rv2w, id, now); r = RV2_LABEL_READY; }
    else if (rv2_label_jev_unavailable(&res->d))       { rv2_wire_label_retry(&g->rv2w, id, now + g_jev_retry_ms); r = RV2_LABEL_RETRY; }
    else                                               { rv2_wire_label_failed(&g->rv2w, id, now); r = RV2_LABEL_FAILED; }
    if (r == RV2_LABEL_RETRY && g_jev_down != JEV_DOWN_HOLD) {
        rv2_wire_pending *p = NULL;
        for (size_t k = 0; k < RV2_MAX_PENDING; k++) { rv2_wire_pending *q = rv2_wire_pending_get(&g->rv2w, k); if (q && q->id == id) { p = q; break; } }
        int slot = -1;
        for (int k = 0; p && k < g_bg_slots; k++) if (!g_rv2_bg[k].used) { slot = k; break; }
        if (slot >= 0) {
            g_rv2_bg[slot].used = 1; g_rv2_bg[slot].submitted = 0; g_rv2_bg[slot].retry_at = now + g_jev_retry_ms;
            snprintf(g_rv2_bg[slot].type, sizeof(g_rv2_bg[slot].type), "%s", p->type);
            g_rv2_bg[slot].desc = p->desc;
            snprintf(g_rv2_bg[slot].device_class, sizeof(g_rv2_bg[slot].device_class), "%s", p->device_class);
        }
        if (g_jev_down == JEV_DOWN_PQ) {
            rv2_wire_label_pq_for_now(&g->rv2w, id, now);
            printf("  [GW]  stream %u: JEV down \u2014 PQ for now (PQ-required until JEV is back), labelling job queued\n", id);
        } else {
            rv2_wire_label_refuse(&g->rv2w, id);
            printf("  [GW]  stream %u: JEV down \u2014 stream refused, labelling job queued\n", id);
        }
        return;
    }
    printf("  [GW]  stream %u: %s\n", id,
           r == RV2_LABEL_READY ? "labelled, registry updated \u2014 rho decides"
           : r == RV2_LABEL_RETRY ? "JEV unavailable \u2014 stream held, request queued for a retry"
           : "label unusable \u2014 stream refused");
}

/* Hand "undefined" streams to JEV (one job at a time), and finish the jobs that are done. Safe to call from several sessions' threads: the
 * queue is shared and locked, and each session only collects its own results. Returns -1 if acting on a re-evaluation event
 * (an enrolment's reload raised this session's mode, P0-3) failed. */
static int rv2_gw_labels(gw_ctx_t *g, uint64_t now) {
    if (!g_rv2_label) return 0;
    rv2_event ev[64]; size_t ne = 0;
    pthread_mutex_lock(&g_lab_mu);
    for (size_t i = 0; i < RV2_MAX_PENDING; i++) {
        rv2_wire_pending *p = rv2_wire_pending_get(&g->rv2w, i);
        if (!g->rv2_on || !p || p->submitted || now < p->retry_at_ms) continue;
        if (rv2_label_submit(g_rv2_label, ((uint64_t)g->lab_serial << LAB_SERIAL_SHIFT) | p->id, p->type, &p->desc, p->device_class) == 0) {
            p->submitted = 1;
            printf("  [GW]  stream %u (\"undefined\", proposed '%s') -> JEV for labelling%s\n", p->id, p->type, p->attempts ? " (retry)" : "");
        }
    }
    for (int i = 0; i < RV2_BG_MAX; i++)                    /* queued labelling jobs whose stream is gone */
        if (g_rv2_bg[i].used && !g_rv2_bg[i].submitted && now >= g_rv2_bg[i].retry_at &&
            rv2_label_submit(g_rv2_label, RV2_BG_TICKET | (uint64_t)i, g_rv2_bg[i].type, &g_rv2_bg[i].desc, g_rv2_bg[i].device_class) == 0)
            g_rv2_bg[i].submitted = 1;
    rv2_label_done done[4];
    size_t n = rv2_label_poll(g_rv2_label, now, done, 4);
    for (size_t i = 0; i < n; i++) {
        char err[256];
        if (done[i].ticket & RV2_BG_TICKET) {                   /* a queued job: teach the registry, no stream to answer */
            int k = (int)(done[i].ticket & 0xff);
            if (k >= RV2_BG_MAX || !g_rv2_bg[k].used) continue;
            if (done[i].ok && rv2_label_apply(g_rv2_label, g_rv2_eng, &done[i], err, sizeof(err)) == 0) {
                printf("  [GW]  queued job '%s': JEV is back \u2014 labelled, registry updated (the next OPEN is decided by rho)\n", g_rv2_bg[k].type);
                g_rv2_bg[k].used = 0;
            } else if (rv2_label_jev_unavailable(&done[i])) {
                g_rv2_bg[k].submitted = 0; g_rv2_bg[k].retry_at = now + g_jev_retry_ms;
            } else {
                printf("  [GW]  queued job '%s': label unusable \u2014 dropped\n", g_rv2_bg[k].type);
                g_rv2_bg[k].used = 0;
            }
            continue;
        }
        lab_res_t r; memset(&r, 0, sizeof r);
        r.ticket = done[i].ticket; r.d = done[i];
        r.applied = done[i].ok && rv2_label_apply(g_rv2_label, g_rv2_eng, &done[i], err, sizeof(err)) == 0;   /* the engine reload happens once, here */
        if (g_lab_nres == LAB_RES_MAX) { memmove(g_lab_res, g_lab_res + 1, (LAB_RES_MAX - 1) * sizeof g_lab_res[0]); g_lab_nres--; }
        g_lab_res[g_lab_nres++] = r;
    }
    ne = rv2_label_take_events(g_rv2_label, ev, 64);             /* P0-3: events the reloads above raised go through the same path as a tick */
    if (g->rv2_on && g->lab_serial) {                            /* collect this session's results */
        size_t k = 0;
        for (size_t i = 0; i < g_lab_nres; i++) {
            if ((g_lab_res[i].ticket >> LAB_SERIAL_SHIFT) == g->lab_serial) rv2_gw_label_result(g, &g_lab_res[i], now);
            else g_lab_res[k++] = g_lab_res[i];
        }
        g_lab_nres = k;
    }
    pthread_mutex_unlock(&g_lab_mu);
    if (!ne) return 0;
    if (g->router_peer) { rt_risk_events(ev, (int)ne); return 0; }   /* the router: every device session may be affected */
    return rv2_gw_events(g, ev, (int)ne);
}

/* The ONE path for engine re-evaluation events (calendar tick, registry reload after an enrolment, /reload): a session that now needs PQ is
 * escalated. An event for another session is not ours. A 'handled' event already ran. */
static int rv2_gw_events(gw_ctx_t *g, const rv2_event *ev, int n) {
    for (int i = 0; i < n; i++) {
        if (ev[i].kind != RV2_EV_ESCALATE || ev[i].session_id != g->rv2_sid || ev[i].handled) continue;
        if (g->rv2_esc_wait) continue;                              /* an escalation to PQ is already in flight for this session: one rekey is enough */
        if (g->kem_mode == KEM_PQ) { rv2_escalation_done(g_rv2_eng, g->rv2_sid, 1); continue; }
        if (rv2_gw_escalate_now(g, "re-evaluation") < 0) return -1;
    }
    return 0;
}

static int rv2_gw_tick(gw_ctx_t *g) {
    rv2_event ev[32];
    return rv2_gw_events(g, ev, rv2_tick(g_rv2_eng, ev, 32));
}

static int rv2_gw_step(gw_ctx_t *g) {
    uint64_t now = (uint64_t)now_ms();
    static uint64_t last_tick;
    if (now - last_tick >= rv2_tick_period_ms()) { last_tick = now; if (g->rv2_sid && rv2_gw_tick(g) < 0) return -1; }
    if (g_hup) {                                              /* SIGHUP: reload the policy file; validate first, on failure keep the old one */
        g_hup = 0;
        rv2_event ev[64]; char err[256] = "";
        int n = rv2_gw_reload_paths(g_rv2_policy, NULL, ev, 64, err, sizeof err);
        if (n < 0) log_err("risk: SIGHUP reload rejected, the old policy stays active");
        else { printf("  [GW]  SIGHUP: policy %s reloaded -- %d re-evaluation event(s)\n", g_rv2_policy, n); if (g->rv2_sid && rv2_gw_events(g, ev, n) < 0) return -1; }
    }
    if (g->rv2_wear_rekey) {
        log_info("risk: key wear limit reached \u2014 rekeying (same modes, fresh exchange)");
        g->rv2_in_rekey = 1;
        int rr = request_rekey(g, g->kem_mode, g->sig_mode, 0x04);
        g->rv2_in_rekey = 0;
        if (rr < 0) return -1;
        if (g->rv2_on && rv2_gw_flush(g) < 0) return -1;
    }
    if (rv2_gw_labels(g, now) < 0) return -1;                                    /* also runs queued jobs when the stream layer is off */
    if (!g->rv2_on) return 0;
    if (g->rv2_esc_pending) {
        g->rv2_esc_pending = 0;
        g->rv2_in_rekey = 1;
        log_info("risk: a stream needs PQ — escalating through the existing rekey flow");
        int rr = request_rekey(g, KEM_PQ, g->sig_mode, 0x03);     /* signature mode unchanged: no certificate change */
        g->rv2_in_rekey = 0;
        rv2_wire_escalation_finished(&g->rv2w, rr == 0, now);
        if (rr < 0) {                                              /* failure rule: close; keys may be mid-switch, send nothing */
            rv2_wire_out_clear(&g->rv2w);
            log_err("risk: escalation failed — closing the session");
            return -1;
        }
        if (rv2_gw_flush(g) < 0) return -1;
    }
    if (rv2_wire_poll(&g->rv2w, now) > 0) {}
    if (rv2_wire_out_count(&g->rv2w) && rv2_gw_flush(g) < 0) return -1;
    if (g->rv2w.fatal) { (void)rv2_gw_flush(g); return -1; }
    return 0;
}

/*
 * Steps 3-15 of the handshake: everything after the Gateway has chosen the
 * modes. Shared by the first handshake (run_handshake) and a renegotiation.
 */
static int handshake_finish(gw_ctx_t *g) {
    if (step3_send_server_hello(g)  < 0) return -1;
    if (step4_recv_confirm_mode(g)  < 0) return -1;

    /* Mode is locked now — g_identity[g->sig_mode] and the baked-in cert of
     * that mode are the ones used for the agreed signature algorithm.
     * A PQ exchange tells the FPGA switcher (fpga_personality.h) that Keccak would help now. */
    int pq = g->kem_mode == KEM_PQ || g->sig_mode == SIG_PQ;
    if (pq) fpga_pq_begin();
    int rc = (step6_recv_key_exchange(g) < 0 || step7_send_key_exchange(g) < 0 ||
              step9_derive_keys(g) < 0 || gateway_authenticate(g) < 0) ? -1 : 0;
    if (pq) fpga_pq_end();
    if (rc < 0) return -1;
    if (step14_recv_finished(g)    < 0) return -1;
    if (step15_send_finished(g)    < 0) return -1;
    return 0;
}

/*
 * Renegotiation, Gateway-initiated (the TLS HelloRequest pattern).
 *
 * The Gateway sends a bare MSG_HELLO_REQUEST. The Server answers with a fresh
 * GatewayHello and the normal handshake runs again over the live connection:
 * new nonces, new KEM exchange, mutual authentication, Finished. The Gateway
 * chooses the modes (the risk engine's committed mode for this session; it
 * never goes down). The short REKEY_* flow is separate and unchanged.
 *
 * The link is full duplex, so records the Server sent before it saw the poke may
 * still be in flight. They are sealed under the OLD keys, which stay active until
 * step 3 of the new handshake, so they are delivered normally; TCP order puts
 * them ahead of the GatewayHello.
 */
static int request_renegotiation(gw_ctx_t *g) {
    printf("\n  ┌─ RENEGOTIATION (Gateway → HelloRequest) ───────────┐\n");
    if (net_send_frame(g->conn_fd, MSG_HELLO_REQUEST, NULL, 0) < 0) return -1;
    log_info("HelloRequest sent — waiting for the Server's GatewayHello");

    for (;;) {
        msg_type_t next;
        if (net_peek_type(g->conn_fd, &next) < 0) return -1;
        if (next == MSG_GATEWAY_HELLO) break;
        if (next != MSG_ENCRYPTED_PAYLOAD) {
            fprintf(stderr, "  [GW] Unexpected msg 0x%02X while waiting for GatewayHello\n", (unsigned)next);
            return -1;
        }
        uint8_t    buf[DC_MAX_RECORD];
        msg_type_t type;
        size_t     len;
        if (net_recv_frame(g->conn_fd, &type, buf, sizeof(buf), &len) < 0) return -1;
        if (deliver_payload(g, buf, len) < 0) return -1;
    }

    wire_kem_mode_t cur_kem = g->kem_mode;      /* the modes of the session being renegotiated */
    wire_sig_mode_t cur_sig = g->sig_mode;

    g->transcript_initialized = 0;              /* fresh transcript: this is a new handshake */
    if (step1_recv_gateway_hello(g) < 0) return -1;

    /* The risk engine's committed mode for this session; it never goes down, so neither does the renegotiation. */
    wire_kem_mode_t rec_kem = cur_kem;
    wire_sig_mode_t rec_sig = cur_sig;
    rv2_mode committed;
    if (g->rv2_sid && rv2_session_mode(g_rv2_eng, g->rv2_sid, &committed) == 0 && committed == RV2_MODE_PQ && rec_kem != KEM_PQ) {
        rec_kem = KEM_PQ;
        rec_sig = rv2_sig_for(g, KEM_PQ);
    }
    printf("  [GW]  Risk engine recommends KEM=%s\n", rec_kem == KEM_PQ ? "PQ" : "Classical");
    if (negotiate_modes(g, rec_kem, rec_sig, 1, &g->kem_mode, &g->sig_mode) < 0) return -1;

    if (handshake_finish(g) < 0) return -1;
    rv2_gw_rekeyed(g);
    log_info("Renegotiation complete — new session keys active ✓");
    printf("  └────────────────────────────────────────────────────┘\n");
    return 0;
}

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static int data_loop(gw_ctx_t *g) {
    /* Baseline demo traffic: ~64 B every 2 s. g_fast_mode / g_large_mode (SIGUSR1 / SIGRTMIN) change it. */
    size_t base_msg_size    = 64;
    long   base_interval_us = 2000000;

    printf("\n══════════════════════════════════════\n");
    printf("  SESSION ACTIVE  (data loop — Ctrl-C to stop)\n");
    printf("  Gateway PID: %d\n", (int)getpid());
    printf("  Anomaly control (from a 3rd terminal):\n");
    printf("    pkill -USR1 gateway              ← start high-TX rate  (50 pps)\n");
    printf("    pkill -USR2 gateway              ← stop  high-TX rate\n");
    printf("    pkill -RTMIN   gateway           ← start large packets (~1400 B)\n");
    printf("    pkill -RTMIN+1 gateway           ← stop  large packets\n");
    printf("    # Combine both TX anomalies:\n");
    printf("    pkill -USR1 gateway && pkill -RTMIN gateway\n");
    printf("    # Network faults (sudo required):\n");
    printf("    sudo tc qdisc add dev lo root netem loss 15%%\n");
    printf("    sudo tc qdisc add dev lo root netem corrupt 10%%\n");
    printf("    sudo tc qdisc add dev lo root netem loss 15%% corrupt 10%%\n");
    printf("    sudo tc qdisc del dev lo root    ← remove all faults\n");
    printf("══════════════════════════════════════\n");

    /*
     * Full duplex: one poll() loop over the socket (and, with --console,
     * stdin). Either side may send at any moment; nothing waits for a reply.
     * The gateway still emits its periodic traffic on a timer, but it no longer blocks on the server's answer, and
     * the server can push records to us whenever it likes.
     */
    int  console_open = g_console;
    long last_send_ms = now_ms() - 1000000;   /* first periodic send fires immediately */
    int  round        = 0;

    for (;;) {
        long interval_ms = g_fast_mode ? 20 : base_interval_us / 1000;
        if (interval_ms < 1) interval_ms = 1;
        long wait = last_send_ms + interval_ms - now_ms();
        if (wait < 0) wait = 0;
        if (wait > 60000) wait = 60000;
        if (g->rv2_on && wait > 200) wait = 200;   /* stream timers and JEV jobs advance between records */

        struct pollfd fds[2] = {
            { .fd = g->conn_fd,   .events = POLLIN },
            { .fd = STDIN_FILENO, .events = POLLIN },
        };
        int pr = poll(fds, console_open ? 2 : 1, (int)wait);
        if (pr < 0 && errno != EINTR) { perror("poll"); return -1; }

        if (pr > 0 && (fds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
            uint8_t req_buf[sizeof(msg_rekey_request_t)];
            size_t  req_len = 0;
            int rc = recv_encrypted_payload(g, req_buf, sizeof(req_buf), &req_len);
            if (rc == 1) {
                if (refuse_peer_rekey(g, req_buf, req_len) < 0) return -1;
            } else if (rc < 0) {
                return -1;
            } else {
            }
        }

        if (pr > 0 && console_open && (fds[1].revents & (POLLIN | POLLHUP))) {
            char    line[DC_MAX_PLAINTEXT];
            ssize_t n = read(STDIN_FILENO, line, sizeof(line));
            if (n <= 0) {
                console_open = 0;           /* EOF: stop watching stdin */
            } else {
                while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) n--;
                if (n >= 7 && memcmp(line, "/reload", 7) == 0 && (n == 7 || line[7] == ' ')) {
                    /* /reload [REGISTRY.json [POLICY.json]]: validate first; on failure the old ones stay (P1-5) */
                    char argl[512] = ""; if (n > 8) { size_t k = (size_t)n - 8 < sizeof argl - 1 ? (size_t)n - 8 : sizeof argl - 1; memcpy(argl, line + 8, k); argl[k] = 0; }
                    char *reg = argl[0] ? argl : NULL, *pol = NULL;
                    if (reg && (pol = strchr(reg, ' '))) { *pol++ = 0; if (!*pol) pol = NULL; }
                    rv2_event ev[64]; char err[256] = "";
                    int ne = rv2_gw_reload_paths(pol ? pol : g_rv2_policy, reg, ev, 64, err, sizeof err);
                    if (ne < 0) log_err("risk: /reload rejected, the old policy and registry stay active");
                    else { printf("  [GW]  /reload: %s -- %d re-evaluation event(s)\n", reg ? reg : "policy only", ne); if (g->rv2_sid && rv2_gw_events(g, ev, ne) < 0) return -1; }
                } else if (n == 12 && memcmp(line, "/renegotiate", 12) == 0) {
                    if (request_renegotiation(g) < 0) return -1;     /* reserved console command */
                } else if (n >= 6 && memcmp(line, "/rekey", 6) == 0 && (n == 6 || line[6] == ' ')) {
                    /* reserved console command: /rekey [pq|classical] — omitted = refresh the keys in the current mode */
                    wire_kem_mode_t k = g->kem_mode;
                    wire_sig_mode_t sg = g->sig_mode;
                    if (n >= 9 && memcmp(line + 7, "pq", 2) == 0)             { k = KEM_PQ;        sg = SIG_PQ; }
                    else if (n >= 16 && memcmp(line + 7, "classical", 9) == 0) { k = KEM_CLASSICAL; sg = SIG_CLASSICAL; }
                    if (request_rekey(g, k, sg, 0x02) < 0) return -1;
                } else if (n > 0) {
                    if (send_encrypted_payload(g, line, (size_t)n) < 0) return -1;
                    rv2_gw_wear(g, (size_t)n);
                }
            }
        }

        if (rv2_gw_step(g) < 0) return -1;

        if (now_ms() - last_send_ms >= interval_ms) {
            round++;
            char   msg[MAX_PAYLOAD];
            size_t msg_len;
            if (g_large_mode) {
                /* Large-packet anomaly: fill to ~1400 bytes to spike bw= score */
                msg_len = (size_t)snprintf(msg, sizeof(msg),
                              "Gateway sensor data [LARGE PKT] — round %d ", round);
                memset(msg + msg_len, 'X', MAX_PAYLOAD - 100 - msg_len);
                msg_len = MAX_PAYLOAD - 100;
                msg[msg_len] = '\0';
            } else {
                /* Pad to base_msg_size (envelope-derived, or the 64 B default).
                 * snprintf's return value is how much it WOULD write if
                 * unbounded, not the truncated length, so clamp explicitly
                 * rather than trusting it as msg_len — a naive use of the
                 * return value here would overrun into uninitialized stack
                 * bytes for small envelopes (e.g. device-heartbeat, ~16 B). */
                size_t target = base_msg_size;
                if (target > sizeof(msg) - 1) target = sizeof(msg) - 1;
                if (target < 2) target = 2;
                int written = snprintf(msg, target + 1, "R%d", round);
                size_t hdr_len = (written < 0) ? 0
                                : ((size_t)written < target ? (size_t)written : target);
                if (hdr_len < target) memset(msg + hdr_len, '.', target - hdr_len);
                msg_len = target;
                msg[msg_len] = '\0';
            }
            if (send_encrypted_payload(g, msg, msg_len) < 0) return -1;
            rv2_gw_wear(g, msg_len);
            last_send_ms = now_ms();
        }
    }
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * Top-level handshake
 * ══════════════════════════════════════════════════════════════════════ */
static int run_handshake(gw_ctx_t *g) {
    g->session_created = time(NULL);
    {
        char ts_buf[32];
        struct tm *local = localtime(&g->session_created);
        if (local && strftime(ts_buf, sizeof(ts_buf), "%Y-%m-%d %H:%M:%S", local) > 0)
            printf("  [GW]  Session created at %s\n", ts_buf);
        else
            printf("  [GW]  Session created at %lld\n", (long long)g->session_created);
    }
    if (step1_recv_gateway_hello(g) < 0) return -1;
    if (step2_evaluate_risk(g) < 0) return -1;
    if (handshake_finish(g) < 0) return -1;

    /* The frame keys went in right after the key exchange (step9_derive_keys), and the device's
     * certificate and Finished could only arrive in tagged frames: so by now every frame of this
     * session must carry a valid tag, before it is ever used as an established session. */
    if (g_l2_link && l2_session_authenticated(g_l2_link, g->conn_fd)) {
        g->l2_auth_logged = 1;
        log_info("Layer-2 frames authenticated before the handshake completed ✓");
    }

    printf("\n  ╔══════════════════════════════════════╗\n");
    printf("  ║   HANDSHAKE COMPLETE ✓               ║\n");
    printf("  ╚══════════════════════════════════════╝\n");
    return 0;
}

/* ══════════════════════════════════════════════════════════════════════
 * Entry point
 * ══════════════════════════════════════════════════════════════════════ */
/*
 * One connection's lifetime: handshake, then the full-duplex data loop.
 * Takes ownership of conn_fd (closes it). Returns 0 if the session ran to a
 * normal end, 1 on handshake or data-loop failure; *handshook is set once the
 * handshake completed (used to reset the reconnect backoff).
 */
static int run_session(int conn_fd, const char *peer_ip,
                       const char *const decl_types[2],
                       int *handshook)
{
    int rc = 0;
    gw_ctx_t g;
    memset(&g, 0, sizeof(g));
    g.conn_fd = conn_fd;
    g.state   = GW_STATE_WAIT_GATEWAY_HELLO;
    strncpy(g.device_ip, peer_ip, sizeof(g.device_ip) - 1);
    snprintf(g.device_id, sizeof(g.device_id), "server-%s", peer_ip);
    g.rv2_hint = -1;
    for (int i = 0; i < 2; i++)
        if (decl_types[i]) snprintf(g.decl_types[i], sizeof(g.decl_types[i]), "%s", decl_types[i]);

    struct timespec hs_wall0, hs_cpu0;
    clock_gettime(CLOCK_MONOTONIC, &hs_wall0);
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &hs_cpu0);
#ifdef USE_KECCAK_HW
    hal_keccak_reset_stats();
#endif
    int hs_rc = run_handshake(&g);
    {
        struct timespec w1, c1;
        clock_gettime(CLOCK_MONOTONIC, &w1);
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &c1);
        double wall_ms = (w1.tv_sec - hs_wall0.tv_sec) * 1e3 + (w1.tv_nsec - hs_wall0.tv_nsec) / 1e6;
        double cpu_ms  = (c1.tv_sec - hs_cpu0.tv_sec)  * 1e3 + (c1.tv_nsec - hs_cpu0.tv_nsec)  / 1e6;
#ifdef USE_KECCAK_HW
        hal_keccak_stats ks;
        hal_keccak_get_stats(&ks);
        printf("  [TIMING] handshake %s: wall=%.1f ms  gateway-cpu=%.1f ms  keccak backend=%s "
               "hw_calls=%lu hw_fail=%lu sw_calls=%lu\n",
               hs_rc < 0 ? "FAILED" : "ok", wall_ms, cpu_ms,
               hal_keccak_backend() == KECCAK_BACKEND_HW ? "FPGA" : "software",
               ks.hw_calls, ks.hw_fail, ks.sw_calls);
#else
        printf("  [TIMING] handshake %s: wall=%.1f ms  gateway-cpu=%.1f ms  keccak backend=liboqs-software\n",
               hs_rc < 0 ? "FAILED" : "ok", wall_ms, cpu_ms);
#endif
    }
    if (hs_rc < 0) {
        if (g.hs_error) {
            char why[96];
            snprintf(why, sizeof(why), "Handshake failed (%s) – closing", gw_err_name(g.hs_error));
            log_err(why);
        } else {
            log_err("Handshake failed – closing");
        }
        rc = 1; goto done;
    }
    *handshook = 1;

    if (rv2_gw_attach(&g) < 0) { rc = 1; goto done; }
    if (data_loop(&g) < 0) {
        log_err("Data loop error"); rc = 1;
    }

done:
    rv2_gw_end(&g);
    session_destroy(&g.sess);
    close(conn_fd);
    printf("\n  [GW] Session ended.\n");
    return rc;
}

/* ══════════════════════════════════════════════════════════════════════
 * Router mode (--router): many devices and many servers, hop by hop
 *
 *   devices ══(layer 2, one session each)══ gateway ══(TCP)══ servers
 *
 * Every device has its own session with this gateway (its type chosen by the risk
 * engine and what the device offers). Every server is reached over at most two
 * connections, one fixed CLASSICAL and one fixed PQ, each carrying many devices'
 * messages. A message starts with a route.h label: devices and servers write
 * "to: <name>"; the gateway decrypts, rewrites it to "from: <sender>" (the name the
 * sender's certificate proved, plus how the sender's own hop was protected) and
 * re-encrypts on the destination's session.
 *
 * Server connections are opened when first needed and closed when idle
 * (idle_timeout.h). Routing rule, towards a server:
 *     PQ connection up                -> PQ  (classical data is upgraded, never the reverse)
 *     PQ data, PQ connection down     -> open PQ and queue (never over classical)
 *     classical data, PQ down         -> classical (opened if needed)
 * A server can only reach a device through a connection this gateway opened (it sits
 * behind NAT); --standby keeps the PQ connection to every server open for that.
 * A message for a device that is not connected waits in a short queue while the gateway
 * looks for it: its last known address first, else every station on the AP.
 *
 * One thread per session reads; each session also has an outbox (outbox.h) whose own thread
 * encrypts and writes. Routing only queues the plaintext there, so sessions encrypt in
 * parallel (the FPGA AES / Keccak backends lock themselves) and a slow peer only fills its
 * own outbox (full: that peer is closed). One mutex (R.mu) guards the tables; nothing under
 * it waits for the network. Lock order: R.mu, then an outbox's lock; send_mu is taken by a
 * session's own writers (its outbox thread, its read loop's control replies) only.
 * ══════════════════════════════════════════════════════════════════════ */

#define RT_MAX_SERVERS 64
#define RT_MAX_DEVICES 1024
#define RT_CLS 0
#define RT_PQ  1

typedef struct { uint8_t *buf; size_t len; uint64_t t; int origin_srv; char origin_dev[64]; } rt_item_t;
typedef struct { rt_item_t *v; int n; } rt_queue_t;

typedef struct {
    gw_ctx_t        g;
    pthread_mutex_t send_mu;
    outbox_t        out;                /* records waiting to be encrypted and sent (its own thread) */
    int             out_full;           /* the outbox overflowed: the peer is being closed */
    int             wake[2];            /* pipe: wakes the read loop (a rekey was asked for) */
    _Atomic int     rekey_want;         /* 1: rekey this session to rekey_kem / rekey_sig */
    int             rekey_kem, rekey_sig, rekey_reason;
    int             is_server, srv, type, dialed, idle_closing;
    _Atomic uint32_t down_stream;      /* a device hop with the stream layer: the stream server->device records ride on (0: none open yet) */
    l2_addr_t       addr;
    char            name[64];
} rt_peer_t;

enum { RT_DOWN, RT_CONNECTING, RT_UP };
typedef struct {
    int          state;
    rt_peer_t   *peer;
    rt_queue_t   q;
    idle_timer_t idle;
    int          idle_set;
    uint64_t     last_use, last_tx, retry_at;
    unsigned     backoff_ms;
    unsigned     keepalives;
} rt_conn_t;

typedef struct { char name[64], host[128]; int port; rt_conn_t c[2]; } rt_server_t;

typedef struct {
    char       name[64];
    rt_peer_t *peer;
    l2_addr_t  addr;
    int        has_addr;
    int        kem, sig;
    int        decided;     /* the risk engine's last decision for it (KEM_*), -1 none: the next session starts there */
    rt_queue_t q;
    uint64_t   next_dial;
} rt_device_t;

static struct {
    pthread_mutex_t mu;
    l2_link_t   *link;
    char         stations_cmd[512];
    l2_addr_t    static_peers[64];
    int          nstatic;
    rt_server_t  srv[RT_MAX_SERVERS];
    int          nsrv;
    rt_device_t  dev[RT_MAX_DEVICES];
    int          ndev;
    uint32_t     idle_init, idle_min, idle_max, keepalive;
    double       ratio_fixed, bench_ratio;
    double       hs_ms[2];
    int          hs_n[2];
    int          qmax;
    int          outmax;        /* messages waiting in one session's outbox before it counts as stuck */
    uint32_t     qttl, probe_ms, dial_timeout_ms;
    int          standby;
    int          device_mode;   /* -1: the risk engine picks each device hop; else KEM_CLASSICAL / KEM_PQ */
} R = { .mu = PTHREAD_MUTEX_INITIALIZER, .device_mode = -1 };

static const char *rt_type_name(int t) { return t == RT_PQ ? "PQ" : "classical"; }
static const char *rt_kem_name(int k)  { return k == KEM_PQ ? "PQ" : "classical"; }

static uint64_t rt_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

#define RLOG(...) do { printf("  [ROUTER] " __VA_ARGS__); printf("\n"); } while (0)

static void rt_spawn(void *(*fn)(void *), void *arg)
{
    pthread_t th;
    pthread_attr_t a;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&a, 1024 * 1024);          /* the handshake keeps PQ messages on the stack */
    if (pthread_create(&th, &a, fn, arg) != 0) RLOG("could not start a thread: %s", strerror(errno));
    pthread_attr_destroy(&a);
}

static void rt_set_timeouts(int fd, uint32_t rcv_ms)
{
    struct timeval r = { .tv_sec = rcv_ms / 1000, .tv_usec = (rcv_ms % 1000) * 1000 };
    struct timeval w = { .tv_sec = 10, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &r, sizeof(r));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &w, sizeof(w));
}

/* ── queues (R.mu held) ─────────────────────────────────────────────── */

static void rtq_drop(rt_item_t *it) { sodium_memzero(it->buf, it->len); free(it->buf); }

static int rtq_push(rt_queue_t *q, const char *for_whom, const uint8_t *buf, size_t len,
                    int origin_srv, const char *origin_dev)
{
    if (R.qmax <= 0) { RLOG("no queue configured -- message for %s dropped", for_whom); return -1; }
    if (q->n >= R.qmax) {
        RLOG("queue for %s full (%d) -- dropped the oldest message", for_whom, R.qmax);
        rtq_drop(&q->v[0]);
        memmove(q->v, q->v + 1, (size_t)(q->n - 1) * sizeof(*q->v));
        q->n--;
    }
    if (!q->v) q->v = calloc((size_t)R.qmax, sizeof(*q->v));
    rt_item_t *it = q->v ? &q->v[q->n] : NULL;
    if (!it || !(it->buf = malloc(len))) return -1;
    memcpy(it->buf, buf, len);
    it->len = len;
    it->t = rt_now();
    it->origin_srv = origin_srv;
    snprintf(it->origin_dev, sizeof(it->origin_dev), "%s", origin_dev ? origin_dev : "");
    q->n++;
    return 0;
}

/* ── sending (R.mu held) ────────────────────────────────────────────── */

/* The outbox thread: encrypt and write one record. Runs without R.mu. */
static int rt_peer_write(void *arg, const uint8_t *buf, size_t len)
{
    rt_peer_t *p = arg;
    pthread_mutex_lock(&p->send_mu);
    int rc = dc_send(p->g.conn_fd, &p->g.sess, buf, len, NULL);
    pthread_mutex_unlock(&p->send_mu);
    if (rc < 0) shutdown(p->g.conn_fd, SHUT_RDWR);       /* its read loop notices and cleans up */
    else if (p->g.rv2_sid) {                              /* P1-1 item 4 / P0-4: what this key seals wears it; the read loop does the rekey */
        int was = p->g.rv2_wear_rekey;
        rv2_gw_wear(&p->g, len);
        if (!was && p->g.rv2_wear_rekey && write(p->wake[1], "w", 1) < 0) { /* pipe full: a wake-up is pending */ }
    }
    return rc;
}

/* Queue a record for p (copied; sent by p's outbox thread). 0 = queued; 1 = p is a device hop with the stream layer and no stream is open
 * on it yet (nothing is sent, the caller keeps the message queued); -1 = it could not be queued (the peer is being closed).
 * On a stream-layer device hop every route-labelled record is wrapped in a stream: [stream_id][route label][payload]. */
static int rt_send(rt_peer_t *p, const uint8_t *buf, size_t len)
{
    uint8_t wrapped[DC_MAX_PLAINTEXT];
    if (!p->is_server && p->g.rv2_on) {
        uint32_t id = atomic_load(&p->down_stream);
        if (!id) return 1;
        size_t wl = rv2_wire_put_record(wrapped, sizeof wrapped, id, buf, len);
        if (!wl) { RLOG("%s: message too large for a stream record -- dropped", p->name); return -1; }
        ts_add(&p->g, id, 1, len);
        buf = wrapped; len = wl;
    }
    if (outbox_put(&p->out, buf, len) == 0) return 0;
    if (!p->out_full) {
        p->out_full = 1;
        RLOG("%s is not keeping up (%d messages waiting to be sent) -- closing that connection",
             p->name[0] ? p->name : "a peer", R.outmax);
    }
    shutdown(p->g.conn_fd, SHUT_RDWR);
    return -1;
}

/* Start p's outbox and its wake-up pipe (after its handshake, before it is in the tables). */
static int rt_peer_start_out(rt_peer_t *p)
{
    p->g.router_peer = p;
    if (pipe(p->wake) == 0) {
        for (int i = 0; i < 2; i++) {
            fcntl(p->wake[i], F_SETFD, FD_CLOEXEC);
            fcntl(p->wake[i], F_SETFL, O_NONBLOCK);
        }
        if (outbox_start(&p->out, R.outmax, rt_peer_write, p) == 0) return 0;
        close(p->wake[0]);
        close(p->wake[1]);
    }
    RLOG("%s: could not start its sender thread", p->name[0] ? p->name : "a peer");
    return -1;
}

/* Stop p's outbox (after it left the tables, so nothing queues any more or wakes it). */
static void rt_peer_stop_out(rt_peer_t *p)
{
    if (!p->out.running) return;
    int left = outbox_stop(&p->out);
    if (left) RLOG("%s: %d message(s) still waiting to be sent were dropped (connection closed)", p->name, left);
    close(p->wake[0]);
    close(p->wake[1]);
}

/* Ask p's own thread to rekey (R.mu held). Its read loop picks it up. */
static void rt_ask_rekey(rt_peer_t *p, int kem, int sig, int reason)
{
    p->rekey_kem = kem;
    p->rekey_sig = sig;
    p->rekey_reason = reason;
    atomic_store(&p->rekey_want, 1);
    if (write(p->wake[1], "r", 1) < 0) { /* pipe full: a wake-up is already pending */ }
}

static int rt_conn_send(rt_conn_t *c, const uint8_t *buf, size_t len, int is_use)
{
    if (c->state != RT_UP || !c->peer) return -1;
    uint64_t now = rt_now();
    c->last_tx = now;
    if (is_use) c->last_use = now;
    return rt_send(c->peer, buf, len);
}

static size_t rt_label(uint8_t *out, uint8_t kind, const char *name, int kem, int sig, uint8_t code,
                       const void *data, size_t n)
{
    return route_encode(out, DC_MAX_PLAINTEXT, kind, name, (uint8_t)kem, (uint8_t)sig, code, data, n);
}

static rt_server_t *rt_find_server(const char *name)
{
    for (int i = 0; i < R.nsrv; i++) if (!strcmp(R.srv[i].name, name)) return &R.srv[i];
    return NULL;
}

static rt_device_t *rt_find_device(const char *name, int create)
{
    for (int i = 0; i < R.ndev; i++) if (!strcmp(R.dev[i].name, name)) return &R.dev[i];
    if (!create || R.ndev >= RT_MAX_DEVICES) return NULL;
    rt_device_t *d = &R.dev[R.ndev++];
    memset(d, 0, sizeof(*d));
    d->decided = -1;
    snprintf(d->name, sizeof(d->name), "%s", name);
    return d;
}

/* Tell a device that its message could not be delivered. */
static void rt_err_to_device(const char *dev_name, const char *dest, uint8_t code)
{
    rt_device_t *d = rt_find_device(dev_name, 0);
    if (!d || !d->peer) return;
    uint8_t lab[DC_MAX_PLAINTEXT];
    size_t n = rt_label(lab, ROUTE_ERR, dest, 0, 0, code, NULL, 0);
    if (n) rt_send(d->peer, lab, n);
}

static void rtq_push_and_connect(rt_server_t *s, int type, const uint8_t *buf, size_t len);

/* Messages queued for a device that was not connected (R.mu held). A stream-layer hop keeps them until its first stream is open. */
static void rt_deliver_queue(rt_peer_t *p, rt_device_t *d)
{
    if (!d->q.n) return;
    if (p->g.rv2_on && !atomic_load(&p->down_stream)) { RLOG("%s: %d queued message(s) wait for its first open stream", p->name, d->q.n); return; }
    int sent = 0;
    for (int i = 0; i < d->q.n; i++) {
        if (rt_send(p, d->q.v[i].buf, d->q.v[i].len) == 0) sent++;
        rtq_drop(&d->q.v[i]);
    }
    RLOG("delivered %d queued message(s) to %s", sent, p->name);
    d->q.n = 0;
}

/* Tell a server that its message could not be delivered: on whichever connection is up, else
 * on a connection opened for it (the server cannot open one itself). */
static void rt_err_to_server(int si, const char *dest, uint8_t code)
{
    if (si < 0 || si >= R.nsrv) return;
    rt_server_t *s = &R.srv[si];
    uint8_t lab[DC_MAX_PLAINTEXT];
    size_t n = rt_label(lab, ROUTE_ERR, dest, 0, 0, code, NULL, 0);
    if (!n) return;
    if (rt_conn_send(&s->c[RT_PQ], lab, n, 0) == 0 || rt_conn_send(&s->c[RT_CLS], lab, n, 0) == 0) return;
    rtq_push_and_connect(s, RT_CLS, lab, n);
}

/* ── server connections (R.mu held) ─────────────────────────────────── */

static void *rt_server_thread(void *arg);

static double rt_cost_ratio(void)
{
    if (R.ratio_fixed > 0) return R.ratio_fixed;
    if (R.hs_n[RT_CLS] && R.hs_n[RT_PQ]) return idle_cost_ratio(R.hs_ms[RT_CLS], R.hs_ms[RT_PQ]);
    return R.bench_ratio;
}

static void rt_connect(rt_server_t *s, int type)
{
    rt_conn_t *c = &s->c[type];
    if (c->state != RT_DOWN || rt_now() < c->retry_at) return;
    c->state = RT_CONNECTING;
    if (c->idle_set) {
        uint32_t before = c->idle.timeout_ms;
        int ch = idle_on_reopen(&c->idle, rt_now());
        if (ch > 0) RLOG("%s %s connection needed again soon after its idle close -- closed too early: "
                         "idle timeout %.1f s -> %.1f s", s->name, rt_type_name(type),
                         before / 1000.0, c->idle.timeout_ms / 1000.0);
        if (ch < 0) RLOG("%s %s connection idled out twice with nothing following: "
                         "idle timeout %.1f s -> %.1f s", s->name, rt_type_name(type),
                         before / 1000.0, c->idle.timeout_ms / 1000.0);
    }
    rt_spawn(rt_server_thread, (void *)(intptr_t)(((s - R.srv) << 1) | type));
}

static void rtq_push_and_connect(rt_server_t *s, int type, const uint8_t *buf, size_t len)
{
    rtq_push(&s->c[type].q, s->name, buf, len, -1, NULL);
    rt_connect(s, type);
}

/* Send one FROM-labelled message towards server s, following the routing rule. */
static void rt_up(rt_server_t *s, const uint8_t *lab, size_t n, int origin_pq, const char *from)
{
    rt_conn_t *pq = &s->c[RT_PQ], *cl = &s->c[RT_CLS];
    if (pq->state == RT_UP) {
        if (rt_conn_send(pq, lab, n, 1) == 0)
            RLOG("%s -> %s over the PQ connection (device hop %s%s)", from, s->name,
                 origin_pq ? "PQ" : "classical", origin_pq ? "" : "; upgraded to PQ");
    } else if (origin_pq) {
        rtq_push(&pq->q, s->name, lab, n, -1, from);
        RLOG("%s -> %s: PQ connection not up -- queued while it opens (PQ data never goes over classical)", from, s->name);
        rt_connect(s, RT_PQ);
    } else if (cl->state == RT_UP) {
        if (rt_conn_send(cl, lab, n, 1) == 0)
            RLOG("%s -> %s over the classical connection (device hop classical)", from, s->name);
    } else {
        rtq_push(&cl->q, s->name, lab, n, -1, from);
        RLOG("%s -> %s: queued while the classical connection opens", from, s->name);
        rt_connect(s, RT_CLS);
    }
}

static void rt_flush(rt_queue_t *q, rt_conn_t *c, const char *what)
{
    int sent = 0;
    for (int i = 0; i < q->n; i++) {
        if (rt_conn_send(c, q->v[i].buf, q->v[i].len, 1) == 0) sent++;
        rtq_drop(&q->v[i]);
    }
    if (q->n) RLOG("delivered %d queued message(s) %s", sent, what);
    q->n = 0;
}

static void rt_read_loop(rt_peer_t *p);

static void rt_server_failed(int si, int type, const char *why)
{
    pthread_mutex_lock(&R.mu);
    rt_conn_t *c = &R.srv[si].c[type];
    c->state = RT_DOWN;
    c->peer = NULL;
    c->backoff_ms = c->backoff_ms ? (c->backoff_ms * 2 > 30000 ? 30000 : c->backoff_ms * 2) : 1000;
    c->retry_at = rt_now() + c->backoff_ms;
    RLOG("%s %s connection: %s -- retry in %.0f s if still needed", R.srv[si].name, rt_type_name(type),
         why, c->backoff_ms / 1000.0);
    pthread_mutex_unlock(&R.mu);
}

static void *rt_server_thread(void *arg)
{
    int si = (int)((intptr_t)arg >> 1), type = (int)((intptr_t)arg & 1);
    char name[64], host[128];
    int port;
    pthread_mutex_lock(&R.mu);
    snprintf(name, sizeof(name), "%s", R.srv[si].name);
    snprintf(host, sizeof(host), "%s", R.srv[si].host);
    port = R.srv[si].port;
    pthread_mutex_unlock(&R.mu);

    RLOG("opening the %s connection to %s (%s:%d)", rt_type_name(type), name, host, port);
    int fd = conn_dial(host, port);
    if (fd < 0) { rt_server_failed(si, type, "could not connect"); return NULL; }

    rt_peer_t *p = calloc(1, sizeof(*p));
    if (!p) { close(fd); rt_server_failed(si, type, "out of memory"); return NULL; }
    pthread_mutex_init(&p->send_mu, NULL);
    p->is_server = 1; p->srv = si; p->type = type;
    snprintf(p->name, sizeof(p->name), "%s", name);
    gw_ctx_t *g = &p->g;
    g->conn_fd = fd;
    g->state = GW_STATE_WAIT_GATEWAY_HELLO;
    g->peer_cn = TRUST_ROLE_SERVER;
    g->force_modes = 1;
    g->force_kem = type == RT_PQ ? KEM_PQ : KEM_CLASSICAL;
    g->force_sig = type == RT_PQ ? SIG_PQ : SIG_CLASSICAL;
    g->random_sid = 1;
    g->rv2_hint = -1;
    snprintf(g->device_id, sizeof(g->device_id), "server-%.56s", name);
    snprintf(g->device_ip, sizeof(g->device_ip), "%.15s", host);

    rt_set_timeouts(fd, 20000);
    uint64_t t0 = rt_now();
    int rc = run_handshake(g);
    double hs_ms = (double)(rt_now() - t0);
    if (rc == 0 && strcmp(g->peer_name, name) != 0) {
        RLOG("%s:%d presented the certificate of '%s', not '%s' -- refusing", host, port, g->peer_name, name);
        rc = -1;
    }
    if (rc < 0) {
        rv2_gw_end(g);
        session_destroy(&g->sess);
        close(fd);
        free(p);
        rt_server_failed(si, type, "handshake failed");
        return NULL;
    }
    rt_set_timeouts(fd, 0);
    if (rt_peer_start_out(p) < 0) {
        rv2_gw_end(g);
        session_destroy(&g->sess);
        close(fd);
        free(p);
        rt_server_failed(si, type, "no sender thread");
        return NULL;
    }

    pthread_mutex_lock(&R.mu);
    rt_server_t *s = &R.srv[si];
    rt_conn_t *c = &s->c[type];
    R.hs_ms[type] = R.hs_n[type] ? 0.7 * R.hs_ms[type] + 0.3 * hs_ms : hs_ms;
    R.hs_n[type]++;
    c->state = RT_UP;
    c->peer = p;
    c->backoff_ms = 0;
    c->last_use = c->last_tx = rt_now();
    if (!c->idle_set) {
        double ratio = type == RT_PQ ? rt_cost_ratio() : 1.0;
        idle_init(&c->idle, R.idle_init, ratio, R.idle_min, R.idle_max);
        c->idle_set = 1;
        if (type == RT_PQ)
            RLOG("%s PQ connection up (handshake %.0f ms) -- idle timeout %.1f s (%.1f s x %.2f handshake-cost ratio)",
                 name, hs_ms, c->idle.timeout_ms / 1000.0, R.idle_init / 1000.0, ratio);
        else
            RLOG("%s classical connection up (handshake %.0f ms) -- idle timeout %.1f s",
                 name, hs_ms, c->idle.timeout_ms / 1000.0);
    } else {
        RLOG("%s %s connection up again (handshake %.0f ms) -- idle timeout %.1f s",
             name, rt_type_name(type), hs_ms, c->idle.timeout_ms / 1000.0);
    }
    rt_flush(&c->q, c, "to the server");
    if (type == RT_PQ) rt_flush(&s->c[RT_CLS].q, c, "(classical, upgraded) over the new PQ connection");
    pthread_mutex_unlock(&R.mu);

    rt_read_loop(p);

    pthread_mutex_lock(&R.mu);
    c->state = RT_DOWN;
    c->peer = NULL;
    if (p->idle_closing) {
        c->retry_at = 0;
    } else {
        RLOG("%s %s connection lost", name, rt_type_name(type));
        c->backoff_ms = 1000;
        c->retry_at = rt_now() + c->backoff_ms;
    }
    pthread_mutex_unlock(&R.mu);

    rt_peer_stop_out(p);
    rv2_gw_end(g);
    session_destroy(&g->sess);
    close(fd);
    pthread_mutex_destroy(&p->send_mu);
    free(p);
    return NULL;
}

/* ── devices ────────────────────────────────────────────────────────── */

static void *rt_device_thread(void *arg)
{
    rt_peer_t *p = arg;
    gw_ctx_t *g = &p->g;
    char where[128];
    l2_format_addr(&p->addr, where, sizeof(where));
    g->state = GW_STATE_WAIT_GATEWAY_HELLO;
    g->peer_cn = TRUST_ROLE_DEVICE;
    g->router_dev = 1;
    g->random_sid = 1;
    g->rv2_hint = -1;
    if (R.device_mode >= 0) {                  /* --device-mode: a fixed type for every device hop */
        g->force_modes = 1;
        g->force_kem = R.device_mode == KEM_PQ ? KEM_PQ : KEM_CLASSICAL;
        g->force_sig = R.device_mode == KEM_PQ ? SIG_PQ : SIG_CLASSICAL;
    } else {                                   /* the risk engine decides: start from the last decision for this address */
        pthread_mutex_lock(&R.mu);
        for (int i = 0; i < R.ndev; i++)
            if (R.dev[i].has_addr && R.dev[i].decided >= 0 && l2_addr_equal(&R.dev[i].addr, &p->addr)) { g->rv2_hint = R.dev[i].decided; break; }
        pthread_mutex_unlock(&R.mu);
    }
    snprintf(g->device_id, sizeof(g->device_id), "device@%.56s", where);
    snprintf(g->device_ip, sizeof(g->device_ip), "l2");

    rt_set_timeouts(g->conn_fd, p->dialed ? R.dial_timeout_ms : 20000);
    struct timespec hs_t0, hs_c0;
    clock_gettime(CLOCK_MONOTONIC, &hs_t0);
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &hs_c0);
    int hs_ok = run_handshake(g) == 0 && g->peer_name[0];
    {   /* the gateway's own share of this handshake: wall time on this thread (includes waiting for the device) and the
         * CPU time this thread used (the gateway's crypto + protocol; the layer-2 pump's per-frame tags run elsewhere) */
        struct timespec w1, c1;
        clock_gettime(CLOCK_MONOTONIC, &w1);
        clock_gettime(CLOCK_THREAD_CPUTIME_ID, &c1);
        printf("  [TIMING] router handshake %s peer=%s kem=%s sig=%s wall=%.1f ms gateway-cpu=%.2f ms\n",
               hs_ok ? "ok" : "FAILED", g->peer_name[0] ? g->peer_name : where,
               g->kem_mode == KEM_PQ ? "pq" : "classical", g->sig_mode == SIG_PQ ? "pq" : "classical",
               (w1.tv_sec - hs_t0.tv_sec) * 1e3 + (w1.tv_nsec - hs_t0.tv_nsec) / 1e6,
               (c1.tv_sec - hs_c0.tv_sec) * 1e3 + (c1.tv_nsec - hs_c0.tv_nsec) / 1e6);
    }
    if (!hs_ok) {
        RLOG("%s %s", where, p->dialed ? "did not answer / handshake failed (not one of our devices?)"
                                       : "handshake failed");
        rv2_gw_end(g);
        session_destroy(&g->sess);
        close(g->conn_fd);
        pthread_mutex_destroy(&p->send_mu);
        free(p);
        return NULL;
    }
    if (rv2_gw_attach(g) < 0) {                /* manifest + registry + rho, before any of its data is read */
        RLOG("%s: refused by the risk engine (see above)", g->peer_name);
        rv2_gw_end(g);
        session_destroy(&g->sess);
        close(g->conn_fd);
        pthread_mutex_destroy(&p->send_mu);
        free(p);
        return NULL;
    }
    if (ts_enabled()) {                        /* PQ_STATS=1: how long this device's handshake took on the gateway */
        struct timespec hs_t1;
        clock_gettime(CLOCK_MONOTONIC, &hs_t1);
        printf("[STATS] handshake peer=%s kem=%s sig=%s wall_ms=%.1f\n", g->peer_name, g->kem_mode == KEM_PQ ? "pq" : "classical",
               g->sig_mode == SIG_PQ ? "pq" : "classical",
               (hs_t1.tv_sec - hs_t0.tv_sec) * 1e3 + (hs_t1.tv_nsec - hs_t0.tv_nsec) / 1e6);
    }
    rt_set_timeouts(g->conn_fd, 0);
    snprintf(p->name, sizeof(p->name), "%s", g->peer_name);
    if (rt_peer_start_out(p) < 0) {
        rv2_gw_end(g);
        session_destroy(&g->sess);
        close(g->conn_fd);
        pthread_mutex_destroy(&p->send_mu);
        free(p);
        return NULL;
    }

    pthread_mutex_lock(&R.mu);
    rt_device_t *d = rt_find_device(p->name, 1);
    if (d) {
        if (d->peer && d->peer != p) shutdown(d->peer->g.conn_fd, SHUT_RDWR);   /* its new session replaces the old */
        d->peer = p;
        d->addr = p->addr;
        d->has_addr = 1;
        d->kem = (int)g->kem_mode;
        d->sig = (int)g->sig_mode;
        if (g->rv2_decided >= 0) d->decided = g->rv2_decided;
        int online = 0;
        for (int i = 0; i < R.ndev; i++) if (R.dev[i].peer) online++;
        RLOG("device %s connected from %s (%s) -- KEM=%s SIG=%s -- %d device(s) online", p->name, where,
             p->dialed ? "we contacted it" : "it contacted us", rt_kem_name(d->kem),
             d->sig == SIG_PQ ? "PQ" : "classical", online);
        rt_deliver_queue(p, d);
    }
    pthread_mutex_unlock(&R.mu);

    if (d) rt_read_loop(p);

    pthread_mutex_lock(&R.mu);
    if (d && d->peer == p) {
        d->peer = NULL;
        RLOG("device %s disconnected", p->name);
    }
    pthread_mutex_unlock(&R.mu);

    rt_peer_stop_out(p);
    rv2_gw_end(g);
    session_destroy(&g->sess);
    close(g->conn_fd);
    pthread_mutex_destroy(&p->send_mu);
    free(p);
    return NULL;
}

static void rt_start_device(int fd, const l2_addr_t *addr, int dialed)
{
    rt_peer_t *p = calloc(1, sizeof(*p));
    if (!p) { close(fd); return; }
    pthread_mutex_init(&p->send_mu, NULL);
    p->g.conn_fd = fd;
    p->addr = *addr;
    p->dialed = dialed;
    rt_spawn(rt_device_thread, p);
}

static void *rt_accept_thread(void *arg)
{
    (void)arg;
    for (;;) {
        l2_addr_t a;
        int fd = l2_accept_from(R.link, -1, &a);
        if (fd < 0) { usleep(100 * 1000); continue; }
        rt_start_device(fd, &a, 0);
    }
    return NULL;
}

/* ── routing a received message (R.mu held) ─────────────────────────── */

static void rt_from_device(rt_peer_t *p, const route_msg_t *m)
{
    rt_device_t *d = rt_find_device(p->name, 0);
    if (!d || m->kind == ROUTE_KEEPALIVE) return;
    if (m->kind != ROUTE_TO) {
        RLOG("dropped: device %s sent a '%s' label -- only the gateway writes 'from' (spoofing attempt?)",
             p->name, m->kind == ROUTE_FROM ? "from" : "error");
        return;
    }
    if (!strcmp(m->name, trust_node_cn())) {
        RLOG("%s -> this gateway: %.*s", p->name, (int)m->data_len, (const char *)m->data);
        return;
    }
    rt_server_t *s = rt_find_server(m->name);
    if (!s) {
        RLOG("%s -> %s: no such node -- told the sender", p->name, m->name);
        rt_err_to_device(p->name, m->name, ROUTE_ERR_NO_SUCH_NODE);
        return;
    }
    uint8_t lab[DC_MAX_PLAINTEXT];
    size_t n = rt_label(lab, ROUTE_FROM, p->name, d->kem, d->sig, 0, m->data, m->data_len);
    if (!n) { RLOG("%s -> %s: message too large for a label -- dropped", p->name, m->name); return; }
    rt_up(s, lab, n, d->kem == KEM_PQ, p->name);
}

static void rt_from_server(rt_peer_t *p, const route_msg_t *m)
{
    rt_server_t *s = &R.srv[p->srv];
    rt_conn_t *c = &s->c[p->type];
    if (m->kind == ROUTE_KEEPALIVE) return;                      /* keep-alives are not use */
    if (m->kind != ROUTE_TO) {
        RLOG("dropped: server %s sent a '%s' label", s->name, m->kind == ROUTE_FROM ? "from" : "error");
        return;
    }
    c->last_use = rt_now();
    if (!strcmp(m->name, trust_node_cn())) {                    /* for this gateway itself */
        RLOG("%s -> this gateway: %.*s", s->name, (int)m->data_len, (const char *)m->data);
        return;
    }
    rt_device_t *d = rt_find_device(m->name, 1);
    if (!d) { rt_err_to_server(p->srv, m->name, ROUTE_ERR_NO_SUCH_NODE); return; }
    int pq = p->type == RT_PQ;
    uint8_t lab[DC_MAX_PLAINTEXT];
    size_t n = rt_label(lab, ROUTE_FROM, s->name, pq ? KEM_PQ : KEM_CLASSICAL, pq ? SIG_PQ : SIG_CLASSICAL,
                        0, m->data, m->data_len);
    if (!n) { RLOG("%s -> %s: message too large for a label -- dropped", s->name, m->name); return; }
    if (d->peer) {
        int rc = rt_send(d->peer, lab, n);
        if (rc == 0)
            RLOG("%s -> %s (arrived on the %s connection; device hop %s)", s->name, m->name,
                 rt_type_name(p->type), rt_kem_name(d->kem));
        else if (rc == 1) {
            rtq_push(&d->q, m->name, lab, n, p->srv, NULL);
            RLOG("%s -> %s: no stream is open on its hop yet -- queued", s->name, m->name);
        }
    } else {
        rtq_push(&d->q, m->name, lab, n, p->srv, NULL);
        RLOG("%s -> %s: device not connected -- queued; looking for it", s->name, m->name);
        d->next_dial = 0;
    }
}

static int rt_rekey(rt_peer_t *p, int kem, int sig, int reason);

/* The stream layer on a device hop (this thread only): the control replies the wire layer queued go out now, except while our own
 * rekey runs (then they stay queued and the step after it sends them). */
static int rt_rv2_flush(rt_peer_t *p)
{
    gw_ctx_t *g = &p->g;
    if (!rv2_wire_out_count(&g->rv2w)) return 0;
    int rc = 0;
    pthread_mutex_lock(&p->send_mu);
    for (size_t i = 0; i < rv2_wire_out_count(&g->rv2w); i++) {
        size_t n; const uint8_t *o = rv2_wire_out_get(&g->rv2w, i, &n);
        if (dc_send(g->conn_fd, &g->sess, o, n, NULL) < 0) { rc = -1; break; }
    }
    pthread_mutex_unlock(&p->send_mu);
    rv2_wire_out_clear(&g->rv2w);
    if (rc < 0) shutdown(g->conn_fd, SHUT_RDWR);
    return rc;
}

/* Route one decrypted record from p (its read loop, or deliver_payload during a rekey). 0, or -1 to close.
 * A stream-layer device hop first runs the record through the stream layer: control messages (OPEN / CLOSE) are answered, a record on an
 * open stream is unwrapped and its route label read as usual, a record on a stream that is not open is dropped. */
static int rt_route_record(void *peer, const uint8_t *pt, size_t n)
{
    rt_peer_t *p = peer;
    route_msg_t m;
    if (!p->is_server && p->g.rv2_on) {
        uint32_t id = 0; const uint8_t *d = NULL; size_t dl = 0;
        rv2_wire_verdict v = rv2_wire_on_plaintext(&p->g.rv2w, pt, n, (uint64_t)now_ms(), &id, &d, &dl);
        if (v == RV2_WIRE_FATAL) { (void)rt_rv2_flush(p); RLOG("%s: stream-layer protocol violation -- closing", p->name); return -1; }
        if (!p->g.rv2_in_rekey && rt_rv2_flush(p) < 0) return -1;
        if (v == RV2_WIRE_DROP) { RLOG("%s: record on a stream that is not open -- dropped", p->name); return 0; }
        if (v != RV2_WIRE_DELIVER) return 0;
        ts_add(&p->g, id, 0, dl);
        pt = d; n = dl;
    }
    if (route_decode(pt, n, &m) < 0) {
        RLOG("%s: message without an address label -- dropped", p->name);
        return 0;
    }
    pthread_mutex_lock(&R.mu);
    if (p->is_server) rt_from_server(p, &m);
    else              rt_from_device(p, &m);
    pthread_mutex_unlock(&R.mu);
    return 0;
}

/* One step of a device hop's own thread (called after every record and at least every RT_STEP_MS): labelling results, an escalation a stream
 * asked for, a wear rekey, held streams timing out, queued messages once the first stream is open. -1 = close the session. */
#define RT_STEP_MS 200
static int rt_rv2_step(rt_peer_t *p)
{
    gw_ctx_t *g = &p->g;
    if (!g->rv2_sid || p->is_server) return 0;
    uint64_t now = (uint64_t)now_ms();
    if (g->rv2_wear_rekey) {                                    /* this key wore out (either direction): same modes, fresh keys */
        RLOG("%s: key wear limit reached -- rekeying (same modes)", p->name);
        g->rv2_wear_rekey = 0;
        if (rt_rekey(p, g->kem_mode, g->sig_mode, 0x04) < 0) return -1;
    }
    if (!g->rv2_on) return 0;
    if (rv2_gw_labels(g, now) < 0) return -1;
    if (g->rv2_esc_pending) {                                   /* a stream needs PQ: rekey this device hop only (signature mode unchanged) */
        g->rv2_esc_pending = 0;
        RLOG("%s: a stream needs PQ -- escalating this device hop", p->name);
        int rc = rt_rekey(p, KEM_PQ, g->sig_mode, 0x03);
        rv2_wire_escalation_finished(&g->rv2w, rc == 0 && g->kem_mode == KEM_PQ, now);
        if (rc < 0) { rv2_wire_out_clear(&g->rv2w); RLOG("%s: escalation failed -- closing the session", p->name); return -1; }
    }
    (void)rv2_wire_poll(&g->rv2w, now);
    if (rt_rv2_flush(p) < 0) return -1;
    if (g->rv2w.fatal) return -1;
    uint32_t cur = rv2_wire_first_open(&g->rv2w);
    uint32_t old = atomic_exchange(&p->down_stream, cur);
    if (cur && !old) {
        pthread_mutex_lock(&R.mu);
        rt_device_t *d = rt_find_device(p->name, 0);
        if (d && d->peer == p) rt_deliver_queue(p, d);
        pthread_mutex_unlock(&R.mu);
    }
    return 0;
}

/* p's own thread: rekey this session (request_rekey, the same flow as a single session). Its outbox is paused
 * meanwhile, so no record goes out under keys that are being replaced; messages for it keep queueing and go
 * out under the new keys. Records the peer sent before it saw the request are routed as they arrive.
 * 0 = rekeyed (or nothing to do); -1 = failed, the session must close (keys may be half switched). */
static int rt_rekey(rt_peer_t *p, int kem, int sig, int reason)
{
    gw_ctx_t *g = &p->g;
    int old_kem = g->kem_mode, old_sig = g->sig_mode;
    uint8_t kcap = kem == KEM_PQ ? WIRE_KEM_CAP_PQ : WIRE_KEM_CAP_CLASSICAL;
    uint8_t scap = sig == SIG_PQ ? WIRE_SIG_CAP_PQ : WIRE_SIG_CAP_CLASSICAL;
    if (!(g->peer_kem_caps & kcap) || !(g->peer_sig_caps & scap)) {   /* request_rekey would close the session */
        RLOG("%s: cannot rekey to KEM %s / SIG %s -- it did not offer that mode; session unchanged", p->name,
             rt_kem_name(kem), sig == SIG_PQ ? "PQ" : "classical");
        return 0;
    }
    RLOG("%s: rekeying (KEM %s -> %s, SIG %s -> %s)", p->name, rt_kem_name(old_kem), rt_kem_name(kem),
         old_sig == SIG_PQ ? "PQ" : "classical", sig == SIG_PQ ? "PQ" : "classical");
    uint64_t t0 = rt_now();
    outbox_pause(&p->out);
    pthread_mutex_lock(&p->send_mu);
    rt_set_timeouts(g->conn_fd, 20000);                  /* a peer that stops answering must not hang us */
    g->rv2_in_rekey = 1;                                 /* stream-layer replies stay queued until the new keys are active */
    int rc = request_rekey(g, (wire_kem_mode_t)kem, (wire_sig_mode_t)sig, (uint8_t)reason);
    g->rv2_in_rekey = 0;
    rt_set_timeouts(g->conn_fd, 0);
    pthread_mutex_unlock(&p->send_mu);
    outbox_resume(&p->out);
    if (rc < 0) { RLOG("%s: rekey FAILED -- closing the session", p->name); return -1; }
    pthread_mutex_lock(&R.mu);
    if (!p->is_server) {
        rt_device_t *d = rt_find_device(p->name, 0);
        if (d && d->peer == p) { d->kem = (int)g->kem_mode; d->sig = (int)g->sig_mode; }
    }
    pthread_mutex_unlock(&R.mu);
    RLOG("%s: rekeyed in %llu ms -- KEM=%s SIG=%s, new keys active", p->name, (unsigned long long)(rt_now() - t0),
         rt_kem_name(g->kem_mode), g->sig_mode == SIG_PQ ? "PQ" : "classical");
    return 0;
}

static void rt_read_loop(rt_peer_t *p)
{
    int fd = p->g.conn_fd;
    for (;;) {
        struct pollfd pf[2] = { { .fd = fd, .events = POLLIN }, { .fd = p->wake[0], .events = POLLIN } };
        if (poll(pf, 2, (!p->is_server && p->g.rv2_sid) ? RT_STEP_MS : -1) < 0) { if (errno == EINTR) continue; return; }
        if (pf[1].revents & POLLIN) {
            char drain[16];
            while (read(p->wake[0], drain, sizeof drain) > 0) {}
            if (atomic_exchange(&p->rekey_want, 0) &&
                rt_rekey(p, p->rekey_kem, p->rekey_sig, p->rekey_reason) < 0) return;
        }
        if (rt_rv2_step(p) < 0) return;
        if (!(pf[0].revents & (POLLIN | POLLHUP | POLLERR))) continue;
        uint8_t    buf[DC_MAX_RECORD];
        msg_type_t type;
        size_t     len;
        if (net_recv_frame(fd, &type, buf, sizeof(buf), &len) < 0) return;
        if (type == MSG_REKEY_REQUEST) {                         /* only the Gateway starts a rekey: refuse, keep the session as it is */
            if (len != sizeof(msg_rekey_request_t)) return;
            msg_rekey_ack_t no = { .accepted = 0 };
            pthread_mutex_lock(&p->send_mu);
            int rc = NET_SEND(fd, MSG_REKEY_ACK, &no);
            pthread_mutex_unlock(&p->send_mu);
            if (rc < 0) return;
            RLOG("%s: asked for a rekey -- refused (only the gateway starts a rekey)", p->name);
            continue;
        }
        if (type == MSG_HELLO_REQUEST) continue;
        if (type != MSG_ENCRYPTED_PAYLOAD) {
            RLOG("%s: unexpected message 0x%02X -- closing", p->name, (unsigned)type);
            return;
        }
        uint8_t pt[DC_MAX_PLAINTEXT + 1];
        size_t  n;
        if (dc_open(&p->g.sess, buf, len, pt, sizeof(pt), &n, NULL) < 0) {
            RLOG("%s: a record failed to decrypt (forged / replayed) -- closing", p->name);
            return;
        }
        rv2_gw_wear(&p->g, n);                                   /* P1-1 item 4: what this key opens wears it too */
        if (rt_route_record(p, pt, n) < 0) return;
        if (rt_rv2_step(p) < 0) return;
    }
}

/* ── housekeeping: idle timeouts, keep-alives, queues, finding devices ── */

static void rt_expire(rt_queue_t *q, const char *dest, int to_device)
{
    uint64_t now = rt_now();
    int kept = 0;
    for (int i = 0; i < q->n; i++) {
        if (now - q->v[i].t < R.qttl) { q->v[kept++] = q->v[i]; continue; }
        RLOG("a message for %s waited %.0f s -- dropped, sender told", dest, R.qttl / 1000.0);
        if (to_device) rt_err_to_server(q->v[i].origin_srv, dest, ROUTE_ERR_UNREACHABLE);
        else           rt_err_to_device(q->v[i].origin_dev, dest, ROUTE_ERR_UNREACHABLE);
        rtq_drop(&q->v[i]);
    }
    q->n = kept;
}

/* Returns how many addresses were put in dial[] and whether a station scan is wanted. */
static int rt_tick(l2_addr_t *dial, int max_dial, int *want_scan)
{
    int nd = 0;
    *want_scan = 0;
    pthread_mutex_lock(&R.mu);
    uint64_t now = rt_now();
    for (int i = 0; i < R.nsrv; i++) {
        rt_server_t *s = &R.srv[i];
        for (int t = 0; t < 2; t++) {
            rt_conn_t *c = &s->c[t];
            if (c->state == RT_UP && c->peer) {
                int pinned = R.standby && t == RT_PQ;
                if (!pinned && idle_expired(&c->idle, c->last_use, now)) {
                    RLOG("%s %s connection idle %.1f s >= timeout %.1f s -- closing (idle timeout; %u keep-alive(s) "
                         "sent meanwhile did not count as use)", s->name, rt_type_name(t),
                         (now - c->last_use) / 1000.0, c->idle.timeout_ms / 1000.0, c->keepalives);
                    idle_on_idle_close(&c->idle, now);
                    c->peer->idle_closing = 1;
                    c->keepalives = 0;
                    shutdown(c->peer->g.conn_fd, SHUT_RDWR);
                } else if (now - c->last_tx >= R.keepalive) {
                    uint8_t lab[16];
                    size_t n = rt_label(lab, ROUTE_KEEPALIVE, NULL, 0, 0, 0, NULL, 0);
                    if (rt_conn_send(c, lab, n, 0) == 0) {
                        c->keepalives++;
                        RLOG("keep-alive -> %s (%s connection)", s->name, rt_type_name(t));
                    }
                }
            }
            if (c->state == RT_DOWN && (c->q.n > 0 || (R.standby && t == RT_PQ)) && now >= c->retry_at)
                rt_connect(s, t);
            rt_expire(&c->q, s->name, 0);
        }
    }
    for (int i = 0; i < R.ndev; i++) {
        rt_device_t *d = &R.dev[i];
        rt_expire(&d->q, d->name, 1);
        if (d->q.n && !d->peer && now >= d->next_dial) {
            if (d->has_addr && nd < max_dial) dial[nd++] = d->addr;
            else *want_scan = 1;
            d->next_dial = now + R.probe_ms;
        }
    }
    pthread_mutex_unlock(&R.mu);
    return nd;
}

/* Contact one station; the device answers by starting the handshake. */
static void rt_dial(const l2_addr_t *a)
{
    int fd = l2_dial_addr(R.link, a);
    if (fd < 0) return;                       /* already in session (or mid-handshake) */
    char s[128];
    l2_format_addr(a, s, sizeof(s));
    RLOG("contacting %s", s);
    rt_start_device(fd, a, 1);
}

/* Contact every station on the AP (and every --l2-peers address). */
static void rt_scan(void)
{
    l2_addr_t st[256];
    int n = 0;
    for (int i = 0; i < R.nstatic && n < 256; i++) st[n++] = R.static_peers[i];
    if (R.stations_cmd[0]) {
        int k = l2_discover_stations(R.stations_cmd, st + n, 256 - n);
        if (k > 0) n += k;
    }
    RLOG("looking for devices: %d station(s) to try", n);
    for (int i = 0; i < n; i++) rt_dial(&st[i]);
}

/* ── console ────────────────────────────────────────────────────────── */

static void rt_list(void)
{
    pthread_mutex_lock(&R.mu);
    uint64_t now = rt_now();
    printf("  ┌─ servers ─────────────────────────────────────────\n");
    for (int i = 0; i < R.nsrv; i++)
        for (int t = 0; t < 2; t++) {
            rt_conn_t *c = &R.srv[i].c[t];
            printf("  │  %-16s %-9s %-10s", R.srv[i].name, rt_type_name(t),
                   c->state == RT_UP ? "up" : c->state == RT_CONNECTING ? "connecting" : "down");
            if (c->idle_set) printf(" idle timeout %.1f s", c->idle.timeout_ms / 1000.0);
            if (c->state == RT_UP) printf(", idle for %.1f s", (now - c->last_use) / 1000.0);
            printf(", queue %d\n", c->q.n);
        }
    printf("  ├─ devices ─────────────────────────────────────────\n");
    for (int i = 0; i < R.ndev; i++) {
        rt_device_t *d = &R.dev[i];
        char a[128] = "?";
        if (d->has_addr) l2_format_addr(&d->addr, a, sizeof(a));
        printf("  │  %-16s %-8s KEM=%-9s %s, queue %d\n", d->name, d->peer ? "online" : "offline",
               d->peer ? rt_kem_name(d->kem) : "-", a, d->q.n);
    }
    printf("  └───────────────────────────────────────────────────\n");
    pthread_mutex_unlock(&R.mu);
}

/* Engine re-evaluation (calendar tick, every 60 s from the router loop): a device hop whose session now needs
 * PQ is asked to rekey to PQ; its rekey completes the escalation (rv2_gw_rekeyed). Server connections have a
 * fixed type and no engine session. */
static void rt_risk_events(rv2_event *ev, int n);

static void rt_risk_tick(void)
{
    static uint64_t last;
    uint64_t now = rt_now();
    if (g_hup && g_rv2_eng) {                                   /* SIGHUP: reload the policy file */
        g_hup = 0;
        rv2_event ev[64]; char err[256] = "";
        int n = rv2_gw_reload_paths(g_rv2_policy, NULL, ev, 64, err, sizeof err);
        if (n < 0) RLOG("SIGHUP: policy reload rejected, the old policy stays (%s)", err[0] ? err : "?");
        else { RLOG("SIGHUP: policy %s reloaded -- %d re-evaluation event(s)", g_rv2_policy, n); rt_risk_events(ev, n); }
    }
    if (now - last < rv2_tick_period_ms()) return;
    last = now;
    rv2_event ev[64];
    rt_risk_events(ev, rv2_tick(g_rv2_eng, ev, 64));
}

/* /reload REGISTRY [POLICY]: load a new registry (and policy) into the running engine. It re-scores every open
 * stream; a session that now needs PQ is asked to rekey, exactly as on a calendar tick. Classical is never chosen. */
static void rt_console_reload(char *arg)
{
    char *pol = strchr(arg, ' ');
    if (pol) { *pol++ = '\0'; if (!*pol) pol = NULL; }
    if (!*arg) { RLOG("usage: /reload REGISTRY.json [POLICY.json]"); return; }
    if (!g_rv2_eng) { RLOG("/reload: no risk engine"); return; }
    rv2_event ev[64];
    char err[256] = "";
    int n = rv2_reload(g_rv2_eng, pol, arg, ev, 64, err, sizeof(err));
    if (n < 0) { RLOG("/reload: rejected, old registry stays active (%s)", err[0] ? err : "?"); return; }
    RLOG("/reload: registry %s%s%s loaded -- %d re-evaluation event(s)", arg, pol ? ", policy " : "", pol ? pol : "", n);
    rt_risk_events(ev, n);
}

static void rt_risk_events(rv2_event *ev, int n)
{
    if (n <= 0) return;
    pthread_mutex_lock(&R.mu);
    for (int k = 0; k < n; k++) {
        if (ev[k].kind != RV2_EV_ESCALATE || ev[k].handled) continue;
        for (int i = 0; i < R.ndev; i++) {
            rt_peer_t *p = R.dev[i].peer;
            if (!p || p->g.rv2_sid != ev[k].session_id) continue;
            R.dev[i].decided = KEM_PQ;
            if (p->g.kem_mode == KEM_PQ) { rv2_escalation_done(g_rv2_eng, ev[k].session_id, 1); break; }
            RLOG("risk engine: device %s now needs PQ -- asking its session to rekey", p->name);
            p->g.rv2_esc_wait = 1;
            rt_ask_rekey(p, KEM_PQ, rv2_sig_for(&p->g, KEM_PQ), 0x03);
            break;
        }
    }
    pthread_mutex_unlock(&R.mu);
}

/* /rekey NAME [pq|classical]: a device hop (to that mode; default: same mode, fresh keys) or both connections
 * to a server (always their own type: fresh keys). */
static void rt_console_rekey(char *arg)
{
    char *mode = strchr(arg, ' ');
    if (mode) *mode++ = '\0';
    int want = -1;
    if (mode && !strcmp(mode, "pq")) want = KEM_PQ;
    else if (mode && !strcmp(mode, "classical")) want = KEM_CLASSICAL;
    else if (mode && *mode) { RLOG("usage: /rekey NAME [pq|classical]"); return; }
    pthread_mutex_lock(&R.mu);
    rt_device_t *d = rt_find_device(arg, 0);
    rt_server_t *s = rt_find_server(arg);
    int n = 0;
    if (d && d->peer) {
        int k = want >= 0 ? want : (int)d->peer->g.kem_mode;
        int g = want >= 0 ? (want == KEM_PQ ? SIG_PQ : SIG_CLASSICAL) : (int)d->peer->g.sig_mode;
        rt_ask_rekey(d->peer, k, g, 0x02);
        n++;
    } else if (s) {
        if (want >= 0) RLOG("/rekey: a server connection keeps its type -- refreshing its keys");
        for (int t = 0; t < 2; t++)
            if (s->c[t].state == RT_UP && s->c[t].peer) {
                rt_ask_rekey(s->c[t].peer, (int)s->c[t].peer->g.kem_mode, (int)s->c[t].peer->g.sig_mode, 0x02);
                n++;
            }
    }
    pthread_mutex_unlock(&R.mu);
    if (!n) RLOG("/rekey: nothing connected called %s", arg);
}

static void rt_stats(void);

static void rt_console_line(char *line)
{
    if (!strncmp(line, "/list", 5)) { rt_list(); return; }
    if (!strncmp(line, "/stats", 6)) { rt_stats(); return; }
    if (!strncmp(line, "/rekey ", 7)) { rt_console_rekey(line + 7); return; }
    if (!strncmp(line, "/reload ", 8)) { rt_console_reload(line + 8); return; }
    if (!strncmp(line, "/fpga", 5)) {
        const char *a = line[5] == ' ' ? line + 6 : "";
        if (!fpga_personality_active()) { RLOG("/fpga: switching is off (start with --fpga-swap)"); return; }
        if (!strcmp(a, "aes"))         { fpga_request(FPGA_AES);    RLOG("FPGA: AES-GCM requested (manual until /fpga auto)"); }
        else if (!strcmp(a, "keccak")) { fpga_request(FPGA_KECCAK); RLOG("FPGA: Keccak requested (manual until /fpga auto)"); }
        else if (!strcmp(a, "auto"))   { fpga_request(FPGA_NONE);   RLOG("FPGA: automatic switching"); }
        else rt_stats();
        return;
    }
    if (!strncmp(line, "/dial", 5)) { rt_scan(); return; }
    if (!strncmp(line, "/close ", 7)) {
        const char *name = line + 7;
        pthread_mutex_lock(&R.mu);
        rt_device_t *d = rt_find_device(name, 0);
        rt_server_t *s = rt_find_server(name);
        if (d && d->peer) shutdown(d->peer->g.conn_fd, SHUT_RDWR);
        if (s) for (int t = 0; t < 2; t++) if (s->c[t].peer) shutdown(s->c[t].peer->g.conn_fd, SHUT_RDWR);
        if (!(d && d->peer) && !s) RLOG("/close: nothing open called %s", name);
        pthread_mutex_unlock(&R.mu);
        return;
    }
    if (!strncmp(line, "/send ", 6)) {
        char *name = line + 6, *text = strchr(name, ' ');
        if (!text) { RLOG("usage: /send NAME TEXT"); return; }
        *text++ = '\0';
        const char *me = trust_node_cn();
        uint8_t lab[DC_MAX_PLAINTEXT];
        pthread_mutex_lock(&R.mu);
        rt_server_t *s = rt_find_server(name);
        rt_device_t *d = s ? NULL : rt_find_device(name, 0);
        if (s) {
            size_t n = rt_label(lab, ROUTE_FROM, me, KEM_PQ, SIG_PQ, 0, text, strlen(text));
            if (n) rt_up(s, lab, n, 1, me);
        } else if (d && d->peer) {
            size_t n = rt_label(lab, ROUTE_FROM, me, KEM_PQ, SIG_PQ, 0, text, strlen(text));
            if (n && rt_send(d->peer, lab, n) == 0) RLOG("%s -> %s", me, name);
        } else {
            RLOG("/send: %s is neither a configured server nor a connected device", name);
        }
        pthread_mutex_unlock(&R.mu);
        return;
    }
    RLOG("commands: /list  /send NAME TEXT  /close NAME  /dial  /rekey NAME [pq|classical]  /reload REGISTRY [POLICY]  /stats  /fpga [aes|keccak|auto]");
}

/* ── setup ──────────────────────────────────────────────────────────── */

static int rt_load_servers(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) { fprintf(stderr, "  [ROUTER] cannot open %s: %s\n", path, strerror(errno)); return -1; }
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        char name[64], hp[200];
        if (line[0] == '#' || sscanf(line, "%63s %199s", name, hp) != 2) continue;
        char *colon = strrchr(hp, ':');
        if (!colon || R.nsrv >= RT_MAX_SERVERS) { fprintf(stderr, "  [ROUTER] bad line in %s: %s", path, line); continue; }
        *colon = '\0';
        rt_server_t *s = &R.srv[R.nsrv++];
        memset(s, 0, sizeof(*s));
        snprintf(s->name, sizeof(s->name), "%s", name);
        snprintf(s->host, sizeof(s->host), "%.127s", hp);
        s->port = atoi(colon + 1);
    }
    fclose(f);
    return 0;
}

/* Handshake crypto cost on this machine (KEM + one signature + its check), per mode, in ms. */
static double rt_bench_ms(int mode)
{
    session_ctx_t sess;
    uint8_t sid[STUB_SESSION_ID_SIZE] = {0};
    if (session_init(&sess, (kem_mode_t)mode, (sig_mode_t)mode, sid) != CRYPTO_OK) return 0;
    static uint8_t pk[STUB_PK_SIZE], sk[STUB_SK_SIZE], ct[STUB_CT_SIZE], ss[STUB_SHARED_SIZE], ss2[STUB_SHARED_SIZE];
    uint8_t th[32];
    memset(th, 7, sizeof(th));
    msg_cert_verify_t cv;
    uint64_t t0 = rt_now();
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    const int N = 10;
    for (int i = 0; i < N; i++) {
        kem_keypair(&sess, pk, sk);
        kem_encapsulate(&sess, pk, ct, ss);
        kem_decapsulate(&sess, ct, sk, ss2);
        cert_verify_make(&sess, "bench", th, g_identity[mode].sk, &cv);
        cert_verify_check(&sess, "bench", th, g_identity[mode].pk, &cv);
    }
    clock_gettime(CLOCK_MONOTONIC, &b);
    (void)t0;
    session_destroy(&sess);
    return ((b.tv_sec - a.tv_sec) * 1e3 + (b.tv_nsec - a.tv_nsec) / 1e6) / N;
}

/* ── FPGA: AES-GCM for records, Keccak switched in for PQ handshakes (fpga_personality.h) ── */

static int         g_aes_hw;                    /* --aes-hw: sessions encrypt records on the AES-GCM accelerator */
static int         g_aes_locked;                /* gw_quiesce_aes holds the AES hardware lock */
static const char *g_swap_cmd = "scripts/fpga_swap.sh";

static int gw_quiesce_aes(void)
{
    for (int i = 0; i < 1000; i++) {            /* a call in progress finishes first (~1 s at most) */
        int lk = hal_hw_lock_try();
        if (lk == 0) { g_aes_locked = 1; hal_aes_gcm_hw_detach_locked(); return 0; }
        if (lk == HAL_LOCK_UNAVAIL) {           /* no lock file: every hardware call already goes to software */
            g_aes_locked = 0;
            hal_aes_gcm_hw_detach_locked();
            return 0;
        }
        usleep(1000);
    }
    return -1;
}
static void gw_release_aes(void) { if (g_aes_locked) { g_aes_locked = 0; hal_hw_unlock(); } }
static int  gw_attach_aes(void)  { return (!g_aes_hw || hal_aes_gcm_hw_probe() == CRYPTO_OK) ? 0 : -1; }
/* 0 = Keccak hardware suspended (or not built in); -1 = a Keccak job is still in flight: not suspended, the caller
 * (fpga_personality) abandons the switch and the current design and backend stay as they are. */
static int gw_suspend_keccak(void)
{
#ifdef USE_KECCAK_HW
    return hal_keccak_hw_suspend() == 0 ? 0 : -1;
#else
    return 0;
#endif
}
static int gw_attach_keccak(void)
{
#ifdef USE_KECCAK_HW
    return hal_keccak_hw_resume() == 0 ? 0 : -1;
#else
    return 0;
#endif
}

/* Run the loader: <cmd> aes|keccak. It loads the bitstream (+ u-dma-buf setup) and records the design in
 * the state file (fpga_state.h). 0 = exit status 0. */
static int gw_load(fpga_design_t d)
{
    extern char **environ;
    char *argv[] = { (char *)g_swap_cmd, (char *)(d == FPGA_KECCAK ? "keccak" : "aes"), NULL };
    pid_t pid;
    if (posix_spawn(&pid, g_swap_cmd, NULL, NULL, argv, environ) != 0) {
        RLOG("cannot run the FPGA loader %s: %s", g_swap_cmd, strerror(errno));
        return -1;
    }
    int st;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
}

/* The steps of fpga_setup_plan (hal/fpga_setup.h), with the gateway's own hooks. */
static void gw_set_hw_backend(void) { crypto_set_default_backend(BACKEND_HW); }   /* the HAL serves in software while detached */
static void gw_detach_aes(void)
{
    if (hal_hw_lock_try() == 0) { hal_aes_gcm_hw_detach_locked(); hal_hw_unlock(); }
    else hal_aes_gcm_hw_detach_locked();
}
static void gw_keccak_force_sw(void)
{
#ifdef USE_KECCAK_HW
    setenv("KECCAK_BACKEND", "sw", 1);       /* read by hal_keccak_init (oqs_sha3_hw_install) later: no Keccak hardware access at all */
#endif
}

/* --aes-hw / --fpga-swap set-up, before any session; also whenever the state file says "combined" (so the board-mismatch guard
 * runs before hal_keccak_init). The decisions are fpga_setup_plan() in hal/fpga_setup.h. */
static int rt_fpga_needed(int fpga_swap) { return g_aes_hw || fpga_swap || fpga_state_is_combined() == 1; }
static int rt_fpga_setup(int fpga_swap, const char *loaded_opt, const fpga_policy_t *pol)
{
    fpga_setup_in_t in = { fpga_state_is("aes"), fpga_state_is("keccak"), fpga_state_is_combined(), pq_board_get(), fpga_swap, g_aes_hw, loaded_opt };
    fpga_setup_plan_t pl;
    fpga_setup_plan(&in, &pl);
    if (pl.refuse) { RLOG("%s", pl.msg); return -1; }
    if (pl.warn_no_record)
        RLOG("FPGA: no record of which design is loaded (%s missing): assuming none -- "
             "run scripts/fpga_swap.sh aes, or pass --fpga-loaded aes|keccak", fpga_state_path());
    fpga_setup_ops_t ops_s = { gw_set_hw_backend, gw_attach_aes, gw_detach_aes, gw_suspend_keccak, gw_keccak_force_sw };
    int failed = fpga_setup_apply(&pl, &ops_s);
    if (pl.combined || pl.mismatch) {
        RLOG("%s", pl.msg);
        if (pl.combined)
            RLOG("FPGA: records on %s; PQ handshakes' SHA-3 on the Keccak accelerator (it attaches itself at start-up and falls back to software on its own)",
                 g_aes_hw && hal_aes_gcm_hw_attached() ? "the AES-GCM accelerator" : g_aes_hw ? "software (AES-GCM did not attach)" : "software (no --aes-hw)");
        return 0;
    }
    if ((failed & 2) && pl.suspend_keccak)
        RLOG("FPGA: Keccak still busy at start-up; it stays in use");
    fpga_design_t initial = pl.initial;
    RLOG("FPGA: %s loaded; records on %s; PQ handshakes' SHA-3 on %s", fpga_design_name(initial),
         g_aes_hw && hal_aes_gcm_hw_attached() ? "the AES-GCM accelerator" : g_aes_hw ? "software until AES-GCM is loaded" : "software (no --aes-hw)",
         initial == FPGA_KECCAK ? "the Keccak accelerator" : fpga_swap ? "Keccak once switched in" : "software");
    if (!fpga_swap) return 0;
    fpga_ops_t ops = { gw_quiesce_aes, gw_release_aes, gw_attach_aes, gw_suspend_keccak, gw_attach_keccak, gw_load };
    if (fpga_personality_start(&ops, pol, initial) < 0) { RLOG("FPGA: cannot start the switcher"); return -1; }
    RLOG("FPGA switching on (%s): AES-GCM by default, Keccak for pending PQ handshakes; at least %.1f s between "
         "switches, back to AES-GCM %.1f s after the last one%s", g_swap_cmd, pol->dwell_ms / 1000.0, pol->grace_ms / 1000.0,
         pol->wait_ms ? "; a PQ handshake waits for Keccak" : "");
    return 0;
}

static void rt_stats(void)
{
    hal_stats_t h;
    hal_get_stats(&h);
    printf("  ┌─ crypto paths ────────────────────────────────────\n");
    printf("  │  AES-GCM  on the FPGA: AXI-Lite enc %llu dec %llu, DMA enc %llu dec %llu\n",
           (unsigned long long)h.axi_enc, (unsigned long long)h.axi_dec, (unsigned long long)h.dma_enc, (unsigned long long)h.dma_dec);
    printf("  │           in software: %llu enc %llu dec (HW sessions: %llu, %llu of them accelerator busy in this process, "
           "%llu elsewhere); SW sessions %llu enc %llu dec\n",
           (unsigned long long)h.sw_fallback_enc, (unsigned long long)h.sw_fallback_dec,
           (unsigned long long)(h.sw_fallback_enc + h.sw_fallback_dec), (unsigned long long)h.hw_busy_fallbacks,
           (unsigned long long)h.xproc_busy_fallbacks, (unsigned long long)h.sw_enc, (unsigned long long)h.sw_dec);
    {
        pq_hwq_stats_t q;
        hal_hwq_get_stats(&q);
        printf("  │           software AES-GCM backend: %s; FPGA state file %s says \"%s\"\n", hal_sw_aes_backend_name(),
               fpga_state_path(), fpga_state_is_combined() == 1 ? "combined" : fpga_state_is_combined() == 0 ? "not combined" : "(no file)");
        printf("  │  AES queue: hw %llu (waited %llu, avg wait %.1f us, max %.1f us), busy->sw %llu, small->sw %llu\n",
               (unsigned long long)q.hw_calls, (unsigned long long)q.waited_calls,
               q.waited_calls ? q.wait_ns_total / 1e3 / (double)q.waited_calls : 0.0, q.wait_ns_max / 1e3,
               (unsigned long long)q.fallbacks, (unsigned long long)q.small_sw);
    }
#ifdef USE_KECCAK_HW
    hal_keccak_stats k;
    hal_keccak_get_stats(&k);
    printf("  │  SHA-3    on the FPGA: %lu calls (%lu bytes), %lu failed; in software %lu (%lu accelerator busy)\n",
           k.hw_calls, k.hw_bytes_in, k.hw_fail, k.sw_calls, k.hw_busy);
    {
        pq_hwq_stats_t q;
        hal_keccak_hwq_get_stats(&q);
        printf("  │  Keccak queue: hw %llu (waited %llu, avg wait %.1f us, max %.1f us), busy->sw %llu, small->sw %llu\n",
               (unsigned long long)q.hw_calls, (unsigned long long)q.waited_calls,
               q.waited_calls ? q.wait_ns_total / 1e3 / (double)q.waited_calls : 0.0, q.wait_ns_max / 1e3,
               (unsigned long long)q.fallbacks, (unsigned long long)q.small_sw);
    }
#endif
    if (fpga_personality_active()) {
        fpga_stats_t f;
        fpga_get_stats(&f);
        printf("  │  FPGA     %s%s, %d PQ handshake(s) pending; %lu switch(es) (last %.0f ms, max %.0f ms, %lu failed)\n",
               f.switching ? "switching" : fpga_design_name(f.current), f.manual ? " (manual)" : "",
               f.pq_pending, f.swaps, f.last_swap_ms, f.max_swap_ms, f.swap_failures);
        printf("  │           time loaded: AES-GCM %.1f s, Keccak %.1f s, none/switching %.1f s\n",
               f.ms_in[FPGA_AES] / 1000.0, f.ms_in[FPGA_KECCAK] / 1000.0, f.ms_in[FPGA_NONE] / 1000.0);
    }
    printf("  └───────────────────────────────────────────────────\n");
}

static uint32_t rt_secs(const char *v) { return (uint32_t)(atof(v) * 1000.0); }

static volatile sig_atomic_t g_rt_quit;
static void rt_on_term(int sig) { g_rt_quit = sig; }

static int router_main(int argc, char *argv[])
{
    const char *l2_spec = NULL, *servers = NULL;
    R.idle_init = IDLE_DEFAULT_INIT_MS;
    R.idle_min  = IDLE_DEFAULT_MIN_MS;
    R.idle_max  = IDLE_DEFAULT_MAX_MS;
    R.keepalive = IDLE_DEFAULT_KEEPALIVE_MS;
    R.qmax = 16;
    R.outmax = 256;
    R.qttl = 30000;
    R.probe_ms = 2000;
    R.dial_timeout_ms = 3000;
    int console = 0, have_cmd = 0, fpga_swap = 0;
    const char *fpga_loaded = NULL;
    fpga_policy_t fpol = { .dwell_ms = 2000, .grace_ms = 500, .wait_ms = 0 };

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
        if      (!strcmp(a, "--router"))  continue;
        else if (!strcmp(a, "--console")) console = 1;
        else if (!strcmp(a, "--standby")) R.standby = 1;
        else if (!strcmp(a, "--aes-hw"))   g_aes_hw = 1;
        else if (!strcmp(a, "--fpga-swap")) fpga_swap = 1;
        else if (!v) { fprintf(stderr, "option %s needs a value\n", a); return 2; }
        else if (!strcmp(a, "--l2"))              { l2_spec = v; i++; }
        else if (!strcmp(a, "--servers"))         { servers = v; i++; }
        else if (!strcmp(a, "--l2-stations-cmd")) { snprintf(R.stations_cmd, sizeof(R.stations_cmd), "%s", v); have_cmd = 1; i++; }
        else if (!strcmp(a, "--l2-peers")) {
            char buf[2048];
            snprintf(buf, sizeof(buf), "%s", v);
            for (char *t = strtok(buf, ","); t && R.nstatic < 64; t = strtok(NULL, ","))
                if (l2_parse_addr(t, &R.static_peers[R.nstatic]) == 0) R.nstatic++;
            i++;
        }
        else if (!strcmp(a, "--idle-init"))    { R.idle_init = rt_secs(v); i++; }
        else if (!strcmp(a, "--idle-min"))     { R.idle_min = rt_secs(v); i++; }
        else if (!strcmp(a, "--idle-max"))     { R.idle_max = rt_secs(v); i++; }
        else if (!strcmp(a, "--keepalive"))    { R.keepalive = rt_secs(v); i++; }
        else if (!strcmp(a, "--pq-ratio"))     { R.ratio_fixed = atof(v); i++; }
        else if (!strcmp(a, "--queue"))        { R.qmax = atoi(v); i++; }
        else if (!strcmp(a, "--outbox"))       { R.outmax = atoi(v) > 0 ? atoi(v) : 1; i++; }
        else if (!strcmp(a, "--fpga-loaded"))  { fpga_loaded = v; i++; }
        else if (!strcmp(a, "--fpga-cmd"))     { g_swap_cmd = v; i++; }
        else if (!strcmp(a, "--fpga-dwell"))   { fpol.dwell_ms = rt_secs(v); i++; }
        else if (!strcmp(a, "--fpga-grace"))   { fpol.grace_ms = rt_secs(v); i++; }
        else if (!strcmp(a, "--fpga-wait"))    { fpol.wait_ms = rt_secs(v); i++; }
        else if (!strcmp(a, "--queue-ttl"))    { R.qttl = rt_secs(v); i++; }
        else if (!strcmp(a, "--probe"))        { R.probe_ms = rt_secs(v); i++; }
        else if (!strcmp(a, "--dial-timeout")) { R.dial_timeout_ms = rt_secs(v); i++; }
        else if (rv2_cli_option(a, v)) i++;
        else if (!strcmp(a, "--device-mode")) {
            if      (!strcmp(v, "pq"))        R.device_mode = KEM_PQ;
            else if (!strcmp(v, "classical")) R.device_mode = KEM_CLASSICAL;
            else if (!strcmp(v, "risk"))      R.device_mode = -1;
            else { fprintf(stderr, "--device-mode pq | classical | risk\n"); return 2; }
            i++;
        }
        else { fprintf(stderr, "unknown router option %s\n", a); return 2; }
    }
    if (!l2_spec) {
        fprintf(stderr, "usage: gateway --router --l2 <iface | unix:OWN> [--servers FILE] [--console] [--standby]\n"
                        "         [--l2-stations-cmd CMD] [--l2-peers ADDR,...] [--idle-init S] [--idle-min S]\n"
                        "         [--idle-max S] [--keepalive S] [--pq-ratio R] [--queue N] [--queue-ttl S] [--outbox N]\n"
                        "         [--probe S] [--dial-timeout S] [--device-mode pq|classical|risk]\n"
                        "         [--manifest-dir DIR --manifest-issuer-pk FILE] [--policy F] [--registry F]\n"
                        "         [--aes-hw] [--fpga-swap] [--fpga-loaded aes|keccak|combined] [--fpga-cmd PATH]\n"
                        "         [--fpga-dwell S] [--fpga-grace S] [--fpga-wait S]\n");
        return 2;
    }
    if (!have_cmd && strncmp(l2_spec, "unix:", 5) != 0)
        snprintf(R.stations_cmd, sizeof(R.stations_cmd), "iw dev %s station dump 2>/dev/null", l2_spec);
    if (servers && rt_load_servers(servers) < 0) return 1;
    if (R.idle_min > R.idle_max) R.idle_min = R.idle_max;

    printf("╔══════════════════════════════════════╗\n");
    printf("║   GATEWAY  –  router                 ║\n");
    printf("╚══════════════════════════════════════╝\n");
    signal(SIGPIPE, SIG_IGN);
    if (gw_load_all_identities() < 0) return 1;
    trust_set_trace(stdout);
    if (getenv("PQ_LOG_BRIEF")) trust_set_dump(0);

    if (rv2_gw_start() < 0) return 1;
    if (R.device_mode < 0 && !g_rv2_manifest_dir) {
        fprintf(stderr, "router: device hops are decided by the risk engine, which needs --manifest-dir DIR (and\n"
                        "--manifest-issuer-pk FILE); or fix every device hop with --device-mode pq|classical\n");
        return 2;
    }
    if (rt_fpga_needed(fpga_swap) && rt_fpga_setup(fpga_swap, fpga_loaded, &fpol) < 0) return 1;

    if (R.ratio_fixed <= 0) {
        double cls = rt_bench_ms(SIG_CLASSICAL), pq = rt_bench_ms(SIG_PQ);
        R.bench_ratio = idle_cost_ratio(cls, pq);
        RLOG("handshake crypto on this machine: classical %.3f ms, PQ %.3f ms -> PQ idle timeout = %.2f x classical "
             "(replaced by measured handshake times once both kinds have run)", cls, pq, R.bench_ratio);
    } else {
        RLOG("PQ idle timeout = %.2f x classical (--pq-ratio)", R.ratio_fixed);
    }
    RLOG("idle timeout: start %.1f s, floor %.1f s, cap %.1f s; keep-alive every %.1f s; queue %d x %.0f s",
         R.idle_init / 1000.0, R.idle_min / 1000.0, R.idle_max / 1000.0, R.keepalive / 1000.0, R.qmax, R.qttl / 1000.0);
    RLOG("device hops: %s", R.device_mode < 0 ? "chosen per device by the risk engine (its manifest: registry + rho)"
                            : R.device_mode == KEM_PQ ? "PQ required (--device-mode pq)" : "classical (--device-mode classical)");
    for (int i = 0; i < R.nsrv; i++)
        RLOG("server %s at %s:%d (connections opened when first needed%s)", R.srv[i].name, R.srv[i].host,
             R.srv[i].port, R.standby ? "; PQ kept open: --standby" : "");

    R.link = l2_open(l2_spec);
    if (!R.link) return 1;
    g_l2_link = R.link;
    rt_spawn(rt_accept_thread, NULL);
    RLOG("listening for devices on %s", l2_spec);

    {   /* SIGTERM / SIGINT: print the crypto-path statistics, then exit (the HAL's exit line follows) */
        struct sigaction sa;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = rt_on_term;
        sigemptyset(&sa.sa_mask);
        sigaction(SIGTERM, &sa, NULL);
        sigaction(SIGINT, &sa, NULL);
    }
    int console_open = console;
    for (;;) {
        if (g_rt_quit) {
            RLOG("stopping (signal %d): final statistics", (int)g_rt_quit);
            rt_stats();
            fflush(stdout);
            exit(0);
        }
        struct pollfd p = { .fd = STDIN_FILENO, .events = POLLIN };
        int pr = poll(&p, console_open ? 1 : 0, 200);
        if (pr > 0 && (p.revents & (POLLIN | POLLHUP))) {
            char line[DC_MAX_PLAINTEXT];
            ssize_t n = read(STDIN_FILENO, line, sizeof(line) - 1);
            if (n <= 0) console_open = 0;
            else {
                line[n] = '\0';
                for (char *t = strtok(line, "\n"); t; t = strtok(NULL, "\n")) {
                    size_t k = strlen(t);
                    while (k && (t[k - 1] == '\r' || t[k - 1] == ' ')) t[--k] = '\0';
                    if (k) rt_console_line(t);
                }
            }
        }
        l2_addr_t dial[64];
        int want_scan = 0;
        int nd = rt_tick(dial, 64, &want_scan);
        rt_risk_tick();
        for (int i = 0; i < nd; i++) rt_dial(&dial[i]);
        if (want_scan) rt_scan();
    }
    return 0;
}

/*
 * Usage:
 *   gateway <server_ip> [port] [stream_type ...]   (dial the server — default)
 *   gateway --listen <port> [stream_type ...]      (wait for the server to dial us)
 * Options (anywhere on the line):
 *   --listen PORT   accept the TCP connection instead of dialing it
 *   --reconnect     after a dropped / failed session, wait and connect (or accept) again
 *   --console       send each line typed on stdin to the server as an encrypted record
 *   --aes-hw        records on the AES-GCM accelerator (the HAL falls back to software on its own)
 *   --fpga-swap     AES-GCM by default, Keccak loaded for PQ handshakes (single-design bitstreams)
 *   --fpga-loaded aes|keccak|combined   what is loaded when no loader wrote the state file
 *   --fpga-cmd PATH the loader --fpga-swap runs (default scripts/fpga_swap.sh)
 *   risk options    see rv2_cli_option() and the comment at the top of this file
 */
int main(int argc, char *argv[]) {
    const char *host = DEFAULT_HOST;
    int         port = DEFAULT_PORT;
    int         listen_port = 0;      /* >0: accept instead of dial */
    const char *l2_spec = NULL;       /* --l2: accept the peer over layer 2 (raw frames), no TCP */
    l2_link_t  *l2 = NULL;
    int         reconnect   = 0;
    int         rc = 0;
    const char *decl_types[2] = { NULL, NULL };   /* stream types declared at connect (optional) */
    int         fpga_swap = 0;                    /* --fpga-swap: AES-GCM by default, Keccak for PQ handshakes */
    const char *fpga_loaded = NULL;               /* --fpga-loaded aes|keccak|combined (no state file) */
#ifdef USE_KECCAK_HW
    /* route liboqs SHA-3/SHAKE (ML-KEM, ML-DSA) through the FPGA; must precede any OQS_* call */
    oqs_sha3_hw_install(KECCAK_BACKEND_AUTO);
#endif
    setvbuf(stdout, NULL, _IOLBF, 0);   /* logs stay live when redirected to a file / pipe */
    for (int i = 1; i < argc; i++)
        if (!strcmp(argv[i], "--router")) return router_main(argc, argv);

    /* Pull the options out; what is left is the positional list. */
    const char *pos[8];
    int npos = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--listen") && i + 1 < argc) listen_port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--l2") && i + 1 < argc) { l2_spec = argv[++i]; g_peer_cn = TRUST_ROLE_DEVICE; }
        else if (!strcmp(argv[i], "--reconnect"))          reconnect = 1;
        else if (!strcmp(argv[i], "--console"))            g_console = 1;
        else if (!strcmp(argv[i], "--aes-hw"))             g_aes_hw = 1;
        else if (!strcmp(argv[i], "--fpga-swap"))          fpga_swap = 1;
        else if (!strcmp(argv[i], "--fpga-loaded") && i + 1 < argc) fpga_loaded = argv[++i];
        else if (!strcmp(argv[i], "--fpga-cmd") && i + 1 < argc)    g_swap_cmd = argv[++i];
        else if (i + 1 < argc && rv2_cli_option(argv[i], argv[i + 1])) i++;
        else if (npos < 8)                                 pos[npos++] = argv[i];
    }
    int p = 0;
    if (!listen_port && !l2_spec) {
        if (p < npos) host = pos[p++];
        if (p < npos) port = atoi(pos[p++]);
    }
    for (int k = 0; k < 2 && p < npos; k++, p++)
        if (pos[p][0]) decl_types[k] = pos[p];
    if (!g_rv2_manifest && !g_rv2_manifest_dir) {
        fprintf(stderr, "The risk engine needs the peer's signed manifest: --manifest FILE (or --manifest-dir DIR)\n"
                        "and --manifest-issuer-pk FILE. Without one every session is refused (fail closed).\n");
        return 2;
    }
    if (rt_fpga_needed(fpga_swap)) {              /* the same hardware set-up and guard as router mode, a combined state included */
        fpga_policy_t fpol = { .dwell_ms = 2000, .grace_ms = 500, .wait_ms = 0 };
        if (rt_fpga_setup(fpga_swap, fpga_loaded, &fpol) < 0) return 1;
    }

    signal(SIGUSR1,    handle_sigusr1);
    signal(SIGUSR2,    handle_sigusr2);
    signal(SIGRTMIN,   handle_sigrtmin);
    signal(SIGRTMIN+1, handle_sigrtmin1);
    signal(SIGPIPE,    SIG_IGN);   /* a dead peer must surface as EPIPE, not kill us (reconnect) */

    printf("╔══════════════════════════════════════╗\n");
    printf("║   GATEWAY  –  %-22s ║\n", l2_spec ? "layer 2 (accepts)" : listen_port ? "TCP server (accepts)" : "TCP client (dials)");
    printf("╚══════════════════════════════════════╝\n");

    /* Load the Gateway's secret keys BEFORE connecting, so a missing or
     * mismatched identity fails fast instead of after the TCP connect. */
    if (gw_load_all_identities() < 0) return 1;
    trust_set_trace(stdout);   /* from here on, narrate every certificate check in the handshake log */
    if (getenv("PQ_LOG_BRIEF")) trust_set_dump(0);   /* skip the full key / PEM dumps (PQ certs are ~5.4 KB) */

    int listen_fd = -1;
    if (l2_spec) {
        l2 = l2_open(l2_spec);
        if (!l2) return 1;
        g_l2_link = l2;
        printf("  Waiting for a peer on layer 2 (%s) ...\n", l2_spec);
    } else if (listen_port) {
        listen_fd = conn_listen(listen_port);
        if (listen_fd < 0) return 1;
        printf("  Listening on port %d ...\n", listen_port);
    }

    if (rv2_gw_start() < 0) { rc = 1; goto cleanup; }

    unsigned backoff_s = 1;
    for (;;) {
        int  conn_fd;
        char peer_ip[INET_ADDRSTRLEN];

        if (l2) {
            conn_fd = l2_accept(l2, -1);
            snprintf(peer_ip, sizeof(peer_ip), "l2");
            if (conn_fd >= 0) printf("  Layer-2 peer connected\n\n");
        } else if (listen_port) {
            unsigned peer_port = 0;
            conn_fd = conn_accept(listen_fd, peer_ip, &peer_port);
            if (conn_fd >= 0) printf("  Connection from %s:%u\n\n", peer_ip, peer_port);
        } else {
            printf("  Connecting to %s:%d ...\n", host, port);
            conn_fd = conn_dial(host, port);
            if (conn_fd >= 0) printf("  Connected ✓\n\n");
            snprintf(peer_ip, sizeof(peer_ip), "%s", host);
        }

        int handshook = 0;
        if (conn_fd < 0) rc = 1;
        else             rc = run_session(conn_fd, peer_ip, decl_types, &handshook);

        if (!reconnect) break;
        if (handshook) backoff_s = 1;
        printf("  [GW] Reconnecting in %u s ...\n", backoff_s);
        sleep(backoff_s);
        if (backoff_s < 30) backoff_s *= 2;
    }

cleanup:
    rv2_gw_stop();
    if (listen_fd >= 0) close(listen_fd);
    if (l2) l2_close(l2);
    sodium_memzero(g_identity, sizeof(g_identity));
    return rc;
}
