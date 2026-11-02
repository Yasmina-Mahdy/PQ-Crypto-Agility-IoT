#ifndef RV2_LABEL_H
#define RV2_LABEL_H
/*
 * Risk v2 labelling adapter (Phase 7). POSIX only (lives with the other OS adapters, not in the portable core).
 *
 * JEV classifies the data; the registry and rho decide the mode. When a device opens a stream type the registry does not know,
 * the wire layer parks the stream (rv2_wire_pending). This adapter runs tools/risk_v2/jev/enroll_type.py for it in a child process
 * (no shell: arguments are passed as an argv array), which asks the JEV service, maps its answers to a registry entry, validates it with the v2
 * loader and writes a NEW registry file. The caller then applies it with rv2_label_apply (rv2_reload) and tells the wire layer:
 *
 *     for each parked, not yet submitted stream:   rv2_label_submit(...), mark ->submitted
 *     rv2_label_poll(...):  for each finished job: if ok and rv2_label_apply(...) == 0 -> rv2_wire_label_ready(...)
 *                                                  else                                  -> rv2_wire_label_failed(...)
 *
 * A failed, killed (timeout) or invalid job never produces a Classical stream: rv2_wire_label_failed makes the stream PQ-required.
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
size_t     rv2_label_queued(const rv2_label *l);                 /* queued + running */
#endif
