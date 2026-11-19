/* P1-8: the whole label space against the engine and an independent oracle.
 *   24 synthetic types (horizon x reversibility x aggregation)  x  3 arrival curves (low / mid / high, decision D-1)
 *   x  y in {0, 2, 5} years  x  clock in {2026, 2030, 2035}  =  648 decisions, each checked against a from-scratch rho computation in this file.
 * The same run writes risk_v2/build/grid_sensitivity.csv, the input of the sensitivity figure. Boundary cases at the end: rho = 1 - 1e-9, 1, 1 + 1e-9.
 * Nothing here adds to the catalogue (decision D-3): the types are fixtures and only load in test mode. */
#include "risk_v2.h"
#include "tm.h"
#include <math.h>

#define GRID_REG FIX("registry_full_grid.json")
#define TMP_POL  FIX("_tmp_grid_policy.json")

static const char *HN[4] = { "ephemeral", "short-term", "long-term", "permanent" };
static const char *RN[3] = { "recoverable", "partial", "irreversible" };
static const char *AN[2] = { "one-off", "recurring" };
static const char *SHORT_H[4] = { "eph", "short", "long", "perm" };

/* ---- the oracle: no code shared with the engine except date parsing ---- */
typedef struct { double t[32], f[32]; int n; } Curve;
static int read_curve(const char *path, Curve *c) {
    FILE *fp = fopen(path, "rb"); if (!fp) return -1;
    static char b[1 << 16]; size_t n = fread(b, 1, sizeof b - 1, fp); fclose(fp); b[n] = 0;
    const char *p = strstr(b, "\"arrival_curve\""); if (!p) return -1;
    p = strchr(p, '['); if (!p) return -1; p++;                       /* the outer array */
    c->n = 0;
    for (;;) {
        const char *q = strchr(p, '['); const char *end = strchr(p, ']');
        if (!q || (end && end < q)) break;                          /* the outer array closes */
        double t, f; int used = 0;
        if (sscanf(q, "[ %lf , %lf ]%n", &t, &f, &used) != 2 || c->n >= 32) return -1;
        c->t[c->n] = t; c->f[c->n] = f; c->n++; p = q + used;
    }
    return c->n >= 2 ? 0 : -1;
}
static double F(const Curve *c, double x) {
    if (x <= 0) return 0;
    if (x >= c->t[c->n - 1]) return c->f[c->n - 1];
    for (int i = 1; i < c->n; i++) if (x <= c->t[i]) return c->f[i - 1] + (c->f[i] - c->f[i - 1]) * (x - c->t[i - 1]) / (c->t[i] - c->t[i - 1]);
    return c->f[c->n - 1];
}
static double oracle_rho(const Curve *c, int h, int r, int a, double y, double now_years, int *tier_out, double *L_out) {
    static const double HY[4] = { 0.02, 1, 10, 50 }; static const double Q[3] = { 0.50, 0.20, 0.05 };
    int tr = r == 2 ? 2 : r == 1 ? 1 : 0, ta = a == 1 ? 1 : 0, tier = tr > ta ? tr : ta;
    double L = HY[h] + y, fn = F(c, now_years), fl = F(c, now_years + L), pq;
    if (fn >= 0.99) pq = fl; else pq = (fl - fn) / (1 - fn);
    if (pq < 0) pq = 0;
    if (pq > 1) pq = 1;
    *tier_out = tier; *L_out = L;
    return pq / Q[tier];
}

static rv2_engine *grid_engine(const char *policy) {
    rv2_engine_cfg c; memset(&c, 0, sizeof c);
    c.policy_path = policy; c.registry_path = GRID_REG; c.test_mode = 1;
    c.clock = rv2_clock_fixed(&g_days);
    c.verifier.verify = stub_verify; c.verifier.ctx = (void *)KEY;
    char err[200];
    return rv2_engine_create(&c, err, sizeof err);
}

int main(void) {
    static const char *CURVE[3] = { "low", "mid", "high" };
    static const double YS[3] = { 0, 2, 5 };
    static const char *DATES[3] = { "2026-12-31", "2030-12-31", "2035-12-31" };
    char types[24][40], csv_path[300], tlist[1024] = "";
    int n = 0;
    for (int h = 0; h < 4; h++) for (int r = 0; r < 3; r++) for (int a = 0; a < 2; a++) {
        snprintf(types[n], sizeof types[n], "grid-%s-%.3s-%s", SHORT_H[h], RN[r], a ? "rec" : "one");
        strcat(tlist, n ? "," : ""); strcat(tlist, types[n]); n++;
    }
    snprintf(csv_path, sizeof csv_path, "%s/risk_v2/build/grid_sensitivity.csv", RV2_ROOT);
    FILE *csv = fopen(csv_path, "w");
    if (csv) fprintf(csv, "curve,y_years,date,stream_type,horizon,reversibility,aggregation,tier,L_years,f_now,f_nowL,p_q,q,rho,engine_mode,oracle_mode\n");

    int total = 0, agree = 0, mode_pq[3] = { 0, 0, 0 }, loaded = 0;
    for (int ci = 0; ci < 3; ci++) {
        char pol[300], file[64]; Curve cv;
        snprintf(file, sizeof file, "policy_curve_%s.json", CURVE[ci]);
        snprintf(pol, sizeof pol, "%s/tests/risk_v2/fixtures/%s", RV2_ROOT, file);
        if (read_curve(pol, &cv)) { printf("FAIL cannot read %s\n", file); tu_fail++; continue; }
        double epoch; rv2_date_to_days("2026-10-30", &epoch);
        for (int yi = 0; yi < 3; yi++) {
            char *t = NULL;
            { char want[32], to[32]; snprintf(want, sizeof want, "\"y_years\": 0"); snprintf(to, sizeof to, "\"y_years\": %g", YS[yi]);
              t = tu_replace(pol, want, to); }
            FILE *f = t ? fopen(TMP_POL, "w") : NULL; if (f) { fputs(t, f); fclose(f); } free(t);
            for (int di = 0; di < 3; di++) {
                rv2_date_to_days(DATES[di], &g_days);
                rv2_engine *e = grid_engine(TMP_POL);
                if (!e || !rv2_engine_decidable(e)) { printf("FAIL engine not decidable for %s y=%g %s\n", file, YS[yi], DATES[di]); tu_fail++; if (e) rv2_engine_destroy(e); continue; }
                loaded++;
                rv2_manifest m = mk("grid-device", "SN-1", tlist, "2040-01-01", KEY);
                rv2_session_req rq; memset(&rq, 0, sizeof rq);
                rq.manifest = &m; rq.presented_cert_serial = "SN-1"; rq.device_pq = 1; rq.upstream_pq = 1;
                rv2_session_result sr; rv2_open_session(e, &rq, &sr);
                double now_years = (g_days - epoch) / 365.25;
                for (int k = 0; k < 24; k++) {
                    int h = k / 6, r = (k % 6) / 2, a = k % 2, tier; double L;
                    double rho = oracle_rho(&cv, h, r, a, YS[yi], now_years, &tier, &L);
                    rv2_mode want = rho >= 1.0 ? RV2_MODE_PQ : RV2_MODE_CLASSICAL;
                    rv2_open_result res; rv2_open_stream(e, sr.session_id, (uint32_t)k + 1, types[k], RV2_INIT_DEVICE, &res);
                    if (res.action == RV2_ACT_ESCALATE) rv2_escalation_done(e, sr.session_id, 1);
                    rv2_explanation x; memset(&x, 0, sizeof x);
                    int q = rv2_query_stream(e, sr.session_id, (uint32_t)k + 1, &x);
                    int ok = q == 0 && x.stream_mode == want && NEAR(x.eval.rho, rho, 1e-9 * (rho > 1 ? rho : 1)) && x.eval.tier == (rv2_tier)tier;
                    total++; agree += ok; mode_pq[ci] += want == RV2_MODE_PQ;
                    if (!ok) { printf("FAIL grid %s y=%g %s %s: engine mode=%s rho=%.9g, oracle mode=%s rho=%.9g\n", CURVE[ci], YS[yi], DATES[di], types[k],
                                      rv2_mode_name(x.stream_mode), x.eval.rho, rv2_mode_name(want), rho); tu_fail++; }
                    if (csv) fprintf(csv, "%s,%g,%s,%s,%s,%s,%s,%s,%g,%.6g,%.6g,%.6g,%.4g,%.6g,%s,%s\n", CURVE[ci], YS[yi], DATES[di], types[k], HN[h], RN[r], AN[a],
                                     rv2_tier_name((rv2_tier)tier), L, x.eval.f_now, x.eval.f_now_l, x.eval.p_q, x.eval.q, x.eval.rho, rv2_mode_name(x.stream_mode), rv2_mode_name(want));
                }
                rv2_engine_destroy(e);
            }
        }
    }
    if (csv) fclose(csv);
    remove(TMP_POL);
    CHECK("grid_all_27_engines_were_decidable", loaded == 27);
    CHECK("grid_648_engine_decisions_agree_with_the_oracle", total == 648 && agree == 648);
    CHECK("grid_the_curve_matters_more_PQ_types_under_the_high_curve_than_the_low_one", mode_pq[2] > mode_pq[0]);
    CHECK("grid_csv_for_the_sensitivity_figure_was_written", csv != NULL);

    /* ---- boundaries: rho = 1 - 1e-9, exactly 1, 1 + 1e-9 (one-off/recoverable = low tier, q = 0.5; F(10) = 0.5 * rho; clock at the epoch) ---- */
    {
        static const double REL[3] = { -1e-9, 0.0, 1e-9 };
        static const rv2_mode WANT[3] = { RV2_MODE_CLASSICAL, RV2_MODE_PQ, RV2_MODE_PQ };
        for (int b = 0; b < 3; b++) {
            char pj[2048];
            snprintf(pj, sizeof pj,
                "{\"policy_version\":\"boundary\",\"curve_epoch\":\"2026-10-30\",\"arrival_curve\":[[0,0],[10,%.17g],[60,0.9999]],"
                "\"horizon_years\":{\"ephemeral\":0.02,\"short-term\":1,\"long-term\":10,\"permanent\":50},\"q\":{\"low\":0.5,\"moderate\":0.2,\"high\":0.05},"
                "\"y_years\":0,\"saturation_threshold\":0.99,\"calendar_tick_hours\":24,\"wear\":{\"bytes_limit\":4294967296,\"records_limit\":1048576},"
                "\"wear_rekey_fresh_exchange\":false}", 0.5 * (1.0 + REL[b]));
            FILE *f = fopen(TMP_POL, "w"); fputs(pj, f); fclose(f);
            rv2_date_to_days("2026-10-30", &g_days);                 /* now = epoch: F(now) = 0 */
            rv2_engine *e = grid_engine(TMP_POL);
            rv2_manifest m = mk("grid-device", "SN-1", "grid-long-rec-one", "2040-01-01", KEY);
            rv2_session_req rq; memset(&rq, 0, sizeof rq); rq.manifest = &m; rq.presented_cert_serial = "SN-1"; rq.device_pq = 1; rq.upstream_pq = 1;
            rv2_session_result sr; rv2_open_session(e, &rq, &sr);
            rv2_open_result res; rv2_open_stream(e, sr.session_id, 1, "grid-long-rec-one", RV2_INIT_DEVICE, &res);
            if (res.action == RV2_ACT_ESCALATE) rv2_escalation_done(e, sr.session_id, 1);
            rv2_explanation x; memset(&x, 0, sizeof x); int q = rv2_query_stream(e, sr.session_id, 1, &x);
            char name[96]; snprintf(name, sizeof name, "boundary_rho_%s_is_%s", b == 0 ? "1_minus_1e-9" : b == 1 ? "exactly_1" : "1_plus_1e-9", WANT[b] == RV2_MODE_PQ ? "PQ" : "Classical");
            CHECK(name, e && q == 0 && x.stream_mode == WANT[b]);
            rv2_engine_destroy(e);
        }
        remove(TMP_POL);
    }

    printf("%s\n", tu_fail ? "GRID TESTS FAILED" : "grid tests ok");
    return tu_fail ? 1 : 0;
}
