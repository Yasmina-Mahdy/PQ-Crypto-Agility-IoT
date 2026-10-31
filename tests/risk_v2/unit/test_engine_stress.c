#include <pthread.h>
#include <time.h>
#include "tm.h"
/* NFR-7 / T-18: concurrent opens. Invariants: exactly one ESCALATE per session, no lost or duplicated streams. */
#define NT 8
#define SHARED 64
#define PER_THREAD 400
static rv2_engine *E; static uint64_t shared_sid[SHARED];
static int esc_count[NT][SHARED]; static long ops[NT]; static int failed[NT];
static int go;   /* start gate (no pthread barriers on macOS) */

static void *worker(void *arg) {
    int t = (int)(intptr_t)arg; rv2_open_result r;
    while (!__atomic_load_n(&go, __ATOMIC_ACQUIRE)) {}
    for (int i = 0; i < PER_THREAD; i++) {
        int s = (t * 7 + i) % SHARED;
        const char *ty = (i % 2) ? "ecg-waveform-stream" : "ppg-pleth-waveform";
        rv2_open_stream(E, shared_sid[s], (uint32_t)(t * 100000 + i), ty, RV2_INIT_DEVICE, &r); ops[t]++;
        if (r.action == RV2_ACT_ESCALATE) { esc_count[t][s]++; rv2_escalation_done(E, shared_sid[s], 1); }
        else if (r.action == RV2_ACT_REFUSE) { failed[t]++; fprintf(stderr, "  shared open refused: %s\n", rv2_reason_name(r.reason)); }
        /* private session churn */
        rv2_manifest m = mk("bedside-monitor", "SN-1", "device-heartbeat,ecg-waveform-stream", "2027-01-01", KEY);
        rv2_session_req rq; memset(&rq, 0, sizeof rq); rq.manifest = &m; rq.presented_cert_serial = "SN-1"; rq.device_pq = rq.upstream_pq = 1;
        rv2_session_result sr; rv2_open_session(E, &rq, &sr); ops[t]++;
        if (sr.reason != RV2_OK) { failed[t]++; fprintf(stderr, "  private session refused: %s\n", rv2_reason_name(sr.reason)); continue; }
        rv2_open_stream(E, sr.session_id, 1, "device-heartbeat", RV2_INIT_DEVICE, &r); ops[t]++;
        rv2_open_stream(E, sr.session_id, 2, "ecg-waveform-stream", RV2_INIT_DEVICE, &r); ops[t]++;
        if (r.action == RV2_ACT_ESCALATE) rv2_escalation_done(E, sr.session_id, 1); else { failed[t]++; fprintf(stderr, "  private ecg action=%d reason=%s\n", r.action, rv2_reason_name(r.reason)); }
        rv2_close_session(E, sr.session_id);
    }
    return NULL;
}

int main(void) {
    harness_reset(); E = mk_engine_with(ACCEPT_POLICY, CATALOGUE, 0);
    for (int i = 0; i < SHARED; i++) shared_sid[i] = open_sess(E, "bedside-monitor", "ecg-waveform-stream,ppg-pleth-waveform,device-heartbeat", "", 1, 1).session_id;
    pthread_t th[NT]; struct timespec a, z; clock_gettime(CLOCK_MONOTONIC, &a);
    for (int i = 0; i < NT; i++) pthread_create(&th[i], NULL, worker, (void *)(intptr_t)i);
    __atomic_store_n(&go, 1, __ATOMIC_RELEASE);
    for (int i = 0; i < NT; i++) pthread_join(th[i], NULL);
    clock_gettime(CLOCK_MONOTONIC, &z);
    long total = 0; int bad = 0, nfail = 0, pq = 1;
    for (int t = 0; t < NT; t++) { total += ops[t]; nfail += failed[t]; }
    for (int s = 0; s < SHARED; s++) { int sum = 0; for (int t = 0; t < NT; t++) sum += esc_count[t][s]; bad += sum != 1; rv2_mode m; rv2_session_mode(E, shared_sid[s], &m); pq &= m == RV2_MODE_PQ; }
    double secs = (double)(z.tv_sec - a.tv_sec) + (double)(z.tv_nsec - a.tv_nsec) / 1e9;
    printf("INFO NFR-7 threads=%d ops=%ld seconds=%.3f ops_per_sec=%.0f\n", NT, total, secs, (double)total / secs);
    CHECK("T-18_concurrent_opens_exactly_one_escalate_per_session", bad == 0);
    CHECK("NFR-7_no_refusals_or_errors_under_contention", nfail == 0);
    CHECK("NFR-7_all_shared_sessions_end_pq_and_streams_allowed", pq);
    rv2_engine_destroy(E);
    return tu_fail ? 1 : 0;
}
