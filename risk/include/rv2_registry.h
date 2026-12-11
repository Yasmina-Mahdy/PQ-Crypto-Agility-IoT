#ifndef RV2_REGISTRY_H
#define RV2_REGISTRY_H
/* Risk v2 stream-type registry, device manifest, lookup (Phase 2). Plain C11. */
#include <stddef.h>
#include "rv2_core.h"

#define RV2_MAX_CLASSES 16
#define RV2_MAX_MTYPES  64
#define RV2_SIG_MAX     6720      /* hex of an ML-DSA-65 signature (3309 B) + slack */

typedef enum { RV2_DC_WAVEFORM, RV2_DC_NUMERIC, RV2_DC_EVENT, RV2_DC_SPOT_READING, RV2_DC_IMAGING,
               RV2_DC_CONFIG, RV2_DC_FIRMWARE, RV2_DC_TELEMETRY, RV2_DC_LOG, RV2_DC_COUNT } rv2_data_class;
typedef enum { RV2_INIT_DEVICE, RV2_INIT_SERVER, RV2_INIT_EITHER } rv2_initiator;
typedef enum { RV2_ST_ACTIVE, RV2_ST_DEPRECATED, RV2_ST_WITHDRAWN } rv2_status;

typedef struct {
    char stream_type[64];
    int  version;
    char title[96], description[256];
    rv2_data_class data_class;
    rv2_horizon horizon; rv2_reversibility reversibility; rv2_aggregation aggregation;
    int  contains_patient_identifiers;
    char label_rationale[512], approved_by[96], approved_on[11], review_by[11];
    char allowed_classes[RV2_MAX_CLASSES][40]; size_t n_classes;   /* {"*"} = all */
    rv2_initiator initiator;
    char standard_ref[96];
    double indicative_rate, indicative_bytes;                      /* <0 = absent; never read by decisions */
    rv2_status status;
    int  fixture;
} rv2_entry;

typedef struct {
    char version[64];
    size_t n; rv2_entry *e;
    size_t n_warnings; char warnings[1024];                        /* e.g. review_by in the past */
} rv2_registry;

/* Parse+validate. today_days is injected (NFR-10). test_mode allows fixture:true entries.
 * On failure returns -1, fills err, leaves *out untouched. Free with rv2_registry_free. */
int  rv2_registry_parse(const char *json, int test_mode, double today_days, rv2_registry *out, char *err, size_t errlen);
/* Read a registry file and parse it like rv2_registry_parse. */
int  rv2_registry_load(const char *path, int test_mode, double today_days, rv2_registry *out, char *err, size_t errlen);
/* Free a loaded registry. */
void rv2_registry_free(rv2_registry *r);
/* Find the entry for a stream type name. Returns NULL if there is none. */
const rv2_entry *rv2_registry_find(const rv2_registry *r, const char *stream_type);
/* Return 1 if the entry allows this device class. */
int  rv2_entry_class_allowed(const rv2_entry *e, const char *device_class);
/* Compute the mode for an entry from the policy and the current time; fills out with the numbers. */
rv2_mode rv2_entry_eval(const rv2_policy *p, const rv2_entry *e, double now_years, rv2_eval *out);

/* Active-registry holder: a bad reload leaves the old registry active (T-29).
 * ponytail: single-threaded swap; Phase 3 adds a refcount/lock for concurrent readers. */
typedef struct { rv2_registry *cur; } rv2_registry_holder;
/* Load a new registry file and swap it in only if it is valid. */
int rv2_registry_holder_reload(rv2_registry_holder *h, const char *path, int test_mode, double today_days, char *err, size_t errlen);
/* Free the holder and its registry. */
void rv2_registry_holder_free(rv2_registry_holder *h);

/* Device manifest (never carries sensitivity labels). */
typedef struct {
    char device_id[64], device_class[40], certificate_serial[64];
    char stream_types[RV2_MAX_MTYPES][64]; size_t n_types;
    char registry_version[64], issued_by[64], issued_on[11], expires_on[11];
    char signature[RV2_SIG_MAX];
} rv2_manifest;
/* Parse a manifest JSON text. Returns 0 on success; the reason is written to err. */
int rv2_manifest_parse(const char *json, rv2_manifest *out, char *err, size_t errlen);
/* Canonical bytes covered by the signature (everything except `signature`). Returns length, or 0 if buf too small. */
size_t rv2_manifest_signed_bytes(const rv2_manifest *m, char *buf, size_t n);

/* Signature check behind an interface. Returns 1 if signature valid for msg, 0 otherwise. */
typedef struct rv2_manifest_verifier {
    int (*verify)(void *ctx, const char *msg, size_t msg_len, const char *signature, const char *issued_by);
    void *ctx;
} rv2_manifest_verifier;

typedef enum {
    RV2_OK = 0,
    RV2_REJ_TYPE_UNDEFINED, RV2_REJ_TYPE_WITHDRAWN, RV2_REJ_TYPE_NOT_IN_MANIFEST,
    RV2_REJ_TYPE_NOT_ALLOWED_FOR_CLASS, RV2_REJ_WRONG_INITIATOR,
    RV2_REJ_MANIFEST_INVALID, RV2_REJ_MANIFEST_EXPIRED,
    /* engine-level refusals (Phase 3) */
    RV2_REJ_PEER_CANNOT_PQ, RV2_REJ_STREAM_ID_IN_USE, RV2_REJ_BAD_SESSION, RV2_REJ_ESCALATION_FAILED
} rv2_reason;
/* Name of a reason code, for logs. */
const char *rv2_reason_name(rv2_reason r);

/* Session-open check: signature valid and bound to the presented certificate, then not expired. */
rv2_reason rv2_manifest_check(const rv2_manifest *m, const rv2_manifest_verifier *v,
                              const char *presented_cert_serial, double today_days, int *alert);

/* Stream-open lookup. `opener` is RV2_INIT_DEVICE or RV2_INIT_SERVER. `m` is the device's manifest (checked for
 * device-opened streams only). Precedence: undefined > withdrawn > not_in_manifest > class > initiator.
 * *alert = 1 on every rejection and when a deprecated type is accepted (reason RV2_OK, *entry_out set). */
rv2_reason rv2_lookup_stream(const rv2_registry *reg, const rv2_manifest *m, const char *device_class,
                             const char *stream_type, rv2_initiator opener, const rv2_entry **entry_out, int *alert);

#endif
