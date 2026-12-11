/*
 * rv2_core.c - the risk maths: the horizon curve, tiers, and the rho value that decides
 * whether a stream needs post-quantum. Pure C11, no I/O.
 */
#include "rv2_core.h"
#include <stdio.h>
#include <string.h>

static const char *const H_NAMES[] = { "ephemeral", "short-term", "long-term", "permanent" };
static const char *const R_NAMES[] = { "recoverable", "partial", "irreversible" };
static const char *const A_NAMES[] = { "one-off", "recurring" };
static const char *const T_NAMES[] = { "low", "moderate", "high" };

static int parse_enum(const char *s, const char *const *names, int n, int *out) {
    if (!s) return -1;
    for (int i = 0; i < n; i++) if (!strcmp(s, names[i])) { *out = i; return 0; }
    return -1;
}
int rv2_horizon_parse(const char *s, rv2_horizon *o) { int v; if (parse_enum(s, H_NAMES, 4, &v)) return -1; *o = (rv2_horizon)v; return 0; }
int rv2_reversibility_parse(const char *s, rv2_reversibility *o) { int v; if (parse_enum(s, R_NAMES, 3, &v)) return -1; *o = (rv2_reversibility)v; return 0; }
int rv2_aggregation_parse(const char *s, rv2_aggregation *o) { int v; if (parse_enum(s, A_NAMES, 2, &v)) return -1; *o = (rv2_aggregation)v; return 0; }
const char *rv2_horizon_name(rv2_horizon h) { return (unsigned)h < 4 ? H_NAMES[h] : "?"; }
const char *rv2_reversibility_name(rv2_reversibility r) { return (unsigned)r < 3 ? R_NAMES[r] : "?"; }
const char *rv2_aggregation_name(rv2_aggregation a) { return (unsigned)a < 2 ? A_NAMES[a] : "?"; }
const char *rv2_tier_name(rv2_tier t) { return (unsigned)t < 3 ? T_NAMES[t] : "?"; }
const char *rv2_mode_name(rv2_mode m) { return m == RV2_MODE_PQ ? "pq" : "classical"; }

double rv2_curve_f(const rv2_policy *p, double t, int *clamped) {
    size_t n = p->n_points;
    if (t <= 0) { if (clamped && t < 0) *clamped = 1; return 0.0; }
    if (t > p->curve_t[n - 1]) { if (clamped) *clamped = 1; return p->curve_f[n - 1]; }
    for (size_t i = 1; i < n; i++) {
        if (t == p->curve_t[i]) return p->curve_f[i];   /* exact at knots */
        if (t < p->curve_t[i]) {
            double a = p->curve_t[i - 1], b = p->curve_t[i];
            return p->curve_f[i - 1] + (p->curve_f[i] - p->curve_f[i - 1]) * (t - a) / (b - a);
        }
    }
    return p->curve_f[n - 1];
}

rv2_tier rv2_tier_of(rv2_reversibility r, rv2_aggregation a) {
    rv2_tier tr = r == RV2_R_IRREVERSIBLE ? RV2_TIER_HIGH : r == RV2_R_PARTIAL ? RV2_TIER_MODERATE : RV2_TIER_LOW;
    rv2_tier ta = a == RV2_A_RECURRING ? RV2_TIER_MODERATE : RV2_TIER_LOW;
    return tr > ta ? tr : ta;
}

rv2_tier rv2_policy_tier(const rv2_policy *p, rv2_reversibility r, rv2_aggregation a) {
    return p->tier_rule[r][a];
}

int rv2_policy_check_span(const rv2_policy *p, double now_years, char *err, size_t errlen) {
    double longest = 0;
    for (int h = 0; h < RV2_H_COUNT; h++) if (p->horizon_years[h] > longest) longest = p->horizon_years[h];
    double end = now_years + longest + p->y_years, last = p->curve_t[p->n_points - 1];
    if (end > last + RV2_CURVE_END_SLACK_YEARS) {
        if (err && errlen) snprintf(err, errlen, "policy: the arrival curve ends at year %.4g but now + longest horizon + y = %.4g: extend the curve", last, end);
        return -1;
    }
    return 0;
}

int rv2_evaluate(const rv2_policy *p, rv2_horizon h, rv2_reversibility r, rv2_aggregation a,
                 double now_years, rv2_eval *o) {
    if ((unsigned)h >= RV2_H_COUNT || (unsigned)r > RV2_R_IRREVERSIBLE || (unsigned)a > RV2_A_RECURRING) return -1;
    memset(o, 0, sizeof *o);
    memcpy(o->policy_version, p->version, sizeof o->policy_version);
    o->tier = rv2_policy_tier(p, r, a);
    o->L = p->horizon_years[h] + p->y_years;
    o->now_years = now_years;
    o->f_now = rv2_curve_f(p, now_years, &o->clamped);
    o->f_now_l = rv2_curve_f(p, now_years + o->L, &o->clamped);
    if (o->f_now >= p->saturation_threshold || o->f_now >= 1.0) { o->saturated = 1; o->p_q = o->f_now_l; }
    else o->p_q = (o->f_now_l - o->f_now) / (1.0 - o->f_now);
    if (o->p_q < 0) o->p_q = 0;
    if (o->p_q > 1) o->p_q = 1;
    o->q = p->q[o->tier];
    o->rho = o->p_q / o->q;
    o->mode = o->rho >= 1.0 ? RV2_MODE_PQ : RV2_MODE_CLASSICAL;   /* exactly rho >= 1 */
    return 0;
}

/* Howard Hinnant's days_from_civil. */
int rv2_date_to_days(const char *s, double *days) {
    int y, m, d, n = 0;
    if (!s || strlen(s) != 10 || s[4] != '-' || s[7] != '-') return -1;
    for (int i = 0; i < 10; i++) if (i != 4 && i != 7 && (s[i] < '0' || s[i] > '9')) return -1;
    y = (s[0]-'0')*1000 + (s[1]-'0')*100 + (s[2]-'0')*10 + (s[3]-'0');
    m = (s[5]-'0')*10 + (s[6]-'0'); d = (s[8]-'0')*10 + (s[9]-'0');
    static const int dim[] = { 31,28,31,30,31,30,31,31,30,31,30,31 };
    int leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    if (y < 1970 || m < 1 || m > 12) return -1;
    n = dim[m - 1] + (m == 2 && leap);
    if (d < 1 || d > n) return -1;
    int yy = y - (m <= 2);
    int era = yy / 400, yoe = yy - era * 400;
    int doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    int doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    *days = (double)(era * 146097 + doe - 719468);
    return 0;
}

double rv2_clock_years(const rv2_clock *c, const rv2_policy *p) {
    return (c->days(c->ctx) - p->epoch_days) / RV2_DAYS_PER_YEAR;
}
static double fixed_days(void *ctx) { return *(double *)ctx; }
rv2_clock rv2_clock_fixed(double *d) { rv2_clock c = { fixed_days, d }; return c; }
