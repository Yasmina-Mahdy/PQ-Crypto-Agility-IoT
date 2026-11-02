#include "rv2_label.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define QMAX 16
#define PATHMAX 512
#define WORKMAX 400   /* leaves room for "/registry-N.json" inside PATHMAX */

typedef struct {
    uint64_t ticket; char type[RV2_WIRE_MAX_TYPE + 1]; rv2_wire_desc d; char device_class[41];
} req_t;

struct rv2_label {
    rv2_label_cfg cfg;
    char python[PATHMAX], script[PATHMAX], policy[PATHMAX], base[PATHMAX], work[WORKMAX], today[16], loader[PATHMAX], cache[PATHMAX];
    req_t q[QMAX]; size_t qn;                 /* FIFO; q[0] is the running job while pid != 0 */
    pid_t pid; uint64_t started_ms; unsigned seq; char out[PATHMAX];
};

static void cp(char *dst, size_t cap, const char *src) { dst[0] = 0; if (src) snprintf(dst, cap, "%s", src); }

rv2_label *rv2_label_create(const rv2_label_cfg *c) {
    if (!c || !c->python || !c->script || !c->policy_path || !c->registry_path || !c->work_dir || !c->timeout_ms || strlen(c->work_dir) >= WORKMAX) return NULL;
    rv2_label *l = calloc(1, sizeof *l);
    if (!l) return NULL;
    l->cfg = *c;
    cp(l->python, sizeof l->python, c->python); cp(l->script, sizeof l->script, c->script); cp(l->policy, sizeof l->policy, c->policy_path);
    cp(l->base, sizeof l->base, c->registry_path); cp(l->work, sizeof l->work, c->work_dir); cp(l->today, sizeof l->today, c->today);
    cp(l->loader, sizeof l->loader, c->loader); cp(l->cache, sizeof l->cache, c->cache_dir);
    return l;
}

static void reap(rv2_label *l, int kill_it) {
    if (l->pid > 0) {
        if (kill_it) kill(l->pid, SIGKILL);
        int st; while (waitpid(l->pid, &st, 0) < 0 && errno == EINTR) {}
        l->pid = 0;
    }
}
void rv2_label_destroy(rv2_label *l) { if (!l) return; reap(l, 1); free(l); }

int rv2_label_submit(rv2_label *l, uint64_t ticket, const char *type, const rv2_wire_desc *d, const char *device_class) {
    if (!l || !type || !d || !d->present || !device_class || l->qn >= QMAX || strlen(device_class) > 40) return -1;
    req_t *r = &l->q[l->qn];
    memset(r, 0, sizeof *r);
    r->ticket = ticket; snprintf(r->type, sizeof r->type, "%s", type); r->d = *d; snprintf(r->device_class, sizeof r->device_class, "%s", device_class);
    l->qn++;
    return 0;
}
size_t rv2_label_queued(const rv2_label *l) { return l ? l->qn : 0; }

static int start(rv2_label *l, uint64_t now) {
    req_t *r = &l->q[0];
    char fields[RV2_WIRE_DESC_MAX + 8] = "", log[PATHMAX], tmo[32], init[8] = "device";
    for (size_t i = 0; i < r->d.n_fields; i++) { strcat(fields, i ? "," : ""); strcat(fields, r->d.fields[i]); }
    snprintf(l->out, sizeof l->out, "%s/registry-%u.json", l->work, ++l->seq);
    snprintf(log, sizeof log, "%s/label-%u.log", l->work, l->seq);
    snprintf(tmo, sizeof tmo, "%llu", (unsigned long long)((l->cfg.timeout_ms * 3 / 4000) ? (l->cfg.timeout_ms * 3 / 4000) : 1));
    const char *argv[40]; int n = 0;
    argv[n++] = l->python; argv[n++] = l->script;
    argv[n++] = "--registry"; argv[n++] = l->base; argv[n++] = "--policy"; argv[n++] = l->policy; argv[n++] = "--out"; argv[n++] = l->out;
    argv[n++] = "--device"; argv[n++] = r->d.device; argv[n++] = "--type"; argv[n++] = r->type; argv[n++] = "--fields"; argv[n++] = fields;
    argv[n++] = "--department"; argv[n++] = r->d.department; argv[n++] = "--data-class"; argv[n++] = r->d.data_class;
    argv[n++] = "--device-class"; argv[n++] = r->device_class; argv[n++] = "--initiator"; argv[n++] = init;
    if (l->today[0]) { argv[n++] = "--today"; argv[n++] = l->today; }
    if (l->loader[0]) { argv[n++] = "--loader"; argv[n++] = l->loader; }
    if (l->cache[0]) { argv[n++] = "--cache-dir"; argv[n++] = l->cache; }
    argv[n] = NULL;
    pid_t p = fork();
    if (p < 0) return -1;
    if (p == 0) {
        int fd = open(log, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd >= 0) { dup2(fd, 1); dup2(fd, 2); close(fd); }
        setenv("JEV_TIMEOUT_S", tmo, 1);
        execvp(argv[0], (char *const *)argv);
        _exit(127);
    }
    l->pid = p; l->started_ms = now;
    return 0;
}
static void pop(rv2_label *l) { memmove(&l->q[0], &l->q[1], (l->qn - 1) * sizeof l->q[0]); l->qn--; }

size_t rv2_label_poll(rv2_label *l, uint64_t now, rv2_label_done *out, size_t cap) {
    size_t n = 0;
    if (!l) return 0;
    while (n < cap) {
        if (l->pid == 0) {
            if (l->qn == 0) break;
            if (start(l, now) != 0) {                                  /* cannot even fork: fail this request, keep going */
                rv2_label_done *d = &out[n++]; memset(d, 0, sizeof *d); d->ticket = l->q[0].ticket; d->exit_code = -1; pop(l); continue;
            }
        }
        int st = 0; pid_t w = waitpid(l->pid, &st, WNOHANG);
        rv2_label_done *d = &out[n]; memset(d, 0, sizeof *d); d->ticket = l->q[0].ticket;
        if (w == 0) {
            if (now - l->started_ms < l->cfg.timeout_ms) break;          /* still running */
            reap(l, 1); d->exit_code = -2; d->ok = 0;                    /* timeout: killed, reported failed */
        } else {
            l->pid = 0;
            d->exit_code = (w > 0 && WIFEXITED(st)) ? WEXITSTATUS(st) : -1;
            if (d->exit_code == 0) { d->ok = 1; snprintf(d->registry_path, sizeof d->registry_path, "%s", l->out); }
            else if (d->exit_code == 5) { d->ok = 1; snprintf(d->registry_path, sizeof d->registry_path, "%s", l->base); }   /* type already exists: current registry is right */
        }
        pop(l); n++;
    }
    return n;
}

int rv2_label_jev_unavailable(const rv2_label_done *d) {
    return d && !d->ok && (d->exit_code == 3 || d->exit_code == -2 || d->exit_code == -1);
}

int rv2_label_finish(rv2_label *l, rv2_engine *eng, rv2_wire *w, const rv2_label_done *d, uint64_t now, uint64_t backoff_ms) {
    char err[256];
    uint32_t id = (uint32_t)d->ticket;
    if (d->ok && rv2_label_apply(l, eng, d, err, sizeof err) == 0) { rv2_wire_label_ready(w, id, now); return RV2_LABEL_READY; }
    if (rv2_label_jev_unavailable(d)) { rv2_wire_label_retry(w, id, now + backoff_ms); return RV2_LABEL_RETRY; }
    rv2_wire_label_failed(w, id, now);
    return RV2_LABEL_FAILED;
}

int rv2_label_apply(rv2_label *l, rv2_engine *eng, const rv2_label_done *d, char *err, size_t errlen) {
    if (!l || !eng || !d || !d->ok) return -1;
    rv2_event ev[256];   /* the new registry only ADDS a type, so existing streams do not change; events (if any) are not acted on here */
    if (rv2_reload(eng, NULL, d->registry_path, ev, sizeof ev / sizeof ev[0], err, errlen) < 0) return -1;
    cp(l->base, sizeof l->base, d->registry_path);
    return 0;
}
