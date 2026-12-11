#ifndef RV2_LABEL_H
#define RV2_LABEL_H
/*
 * Risk v2 labelling adapter (Phase 7). POSIX only (lives with the other OS adapters, not in the portable core).
 *
 * JEV classifies the data; the registry and rho decide the mode. When a device opens a stream type the registry does not know,
 * the wire layer parks the stream (rv2_wire_pending). This adapter runs tools/risk/jev/enroll_type.py for it in a child process
 * (no shell: arguments are passed as an argv array), which asks the JEV service, maps its answers to a registry entry, validates it with the v2
 * loader and writes a NEW registry file. The caller then applies it with rv2_label_apply (rv2_reload) and tells the wire layer:
 *
 *     for each parked, not yet submitted stream with now >= retry_at_ms:   rv2_label_submit(...), mark ->submitted
 *     rv2_label_poll(...):  for each finished job: rv2_label_finish(...)  (ready / retry / failed, see below)
 *
 * JEV down (exit 3, timeout, cannot start): the stream stays parked, no data flows, and the request is retried. Any other failure
 * (invalid answer, invalid registry): the stream is refused. No path ever produces a Classical stream without a label.
 * Only one job runs at a time, and each job builds on the latest APPLIED registry, so one enrolment can never overwrite another.
 * The engine itself never calls this file, JEV or the network.
 */
#include <stddef.h>
#include <stdint.h>
#include "rv2_engine.h"
#include "rv2_wire.h"

typedef struct {
    const char *python;          /* interpreter, looked up on PATH (execvp), e.g. "python3" */
    const char *script;          /* path of enroll_type.py (or a test stand-in) */
    const char *policy_path;
    const char *registry_path;   /* the registry the engine runs now */
    const char *work_dir;        /* writable: new registries and per-job logs */
    const char *today;           /* optional YYYY-MM-DD, for reproducible runs */
    const char *loader;          /* optional: path of rv2_registry_report, so the real v2 loader validates the result */
    const char *cache_dir;       /* optional: JEV answer cache directory */
    uint64_t timeout_ms;         /* per job; a job running longer is killed and reported failed */
} rv2_label_cfg;

typedef struct rv2_label rv2_label;
typedef struct { uint64_t ticket; int ok; int exit_code; char registry_path[512]; } rv2_label_done;

rv2_label *rv2_label_create(const rv2_label_cfg *cfg);          /* NULL on bad config or out of memory */
void       rv2_label_destroy(rv2_label *l);                      /* kills a running job */
/* Queue one request (max 16 queued). device_class = the session's manifest device class. 0 queued, -1 refused (full or invalid). */
int        rv2_label_submit(rv2_label *l, uint64_t ticket, const char *type, const rv2_wire_desc *d, const char *device_class);
/* Starts the next job if idle, reaps a finished one, kills one past the timeout. Returns jobs finished (written to out, <= cap). */
size_t     rv2_label_poll(rv2_label *l, uint64_t now_ms, rv2_label_done *out, size_t cap);
/* rv2_reload(eng, NULL, done->registry_path) and, on success, remember the path as the base for the next job. 0 ok, -1 failed. */
int        rv2_label_apply(rv2_label *l, rv2_engine *eng, const rv2_label_done *done, char *err, size_t errlen);
/* P0-3: escalation events the reloads done by rv2_label_apply raised (a session whose mode a new registry or reload raised). The caller must act
 * on them exactly as on a tick event. Returns the number written to out (<= cap); they are removed from the adapter. */
size_t     rv2_label_take_events(rv2_label *l, rv2_event *out, size_t cap);
size_t     rv2_label_queued(const rv2_label *l);                 /* queued + running */
/* 1 if the job failed because JEV could not be reached (exit 3, killed on timeout, could not start): retry later. */
int        rv2_label_jev_unavailable(const rv2_label_done *done);
/* One finished job for the parked stream done->ticket on wire w:
 *   ok and applied          -> rv2_wire_label_ready (rho decides)             returns RV2_LABEL_READY
 *   JEV unavailable         -> rv2_wire_label_retry at now + backoff_ms       returns RV2_LABEL_RETRY
 *   anything else           -> rv2_wire_label_failed (stream refused)         returns RV2_LABEL_FAILED */
/* P0-2, at gateway start: which registry to run. The newest registry-N.json in work_dir that loads and still contains every base entry
 * unchanged; otherwise base_path. out = the path; why = a sentence to log. Returns 0, or -1 when a file differs from the base (hand edit) or
 * the base does not load: the caller must refuse to start. */
int        rv2_label_pick_registry(const char *work_dir, const char *base_path, int test_mode, double today_days,
                                   char *out, size_t outlen, char *why, size_t whylen);
enum { RV2_LABEL_READY, RV2_LABEL_RETRY, RV2_LABEL_FAILED };
/* Handle a finished labelling job. Returns RV2_LABEL_READY, RV2_LABEL_RETRY or RV2_LABEL_FAILED. */
int        rv2_label_finish(rv2_label *l, rv2_engine *eng, rv2_wire *w, const rv2_label_done *done, uint64_t now_ms, uint64_t backoff_ms);
#endif
