#ifndef RV2_CORE_H
#define RV2_CORE_H
/* Risk v2 decision core (Phase 1): policy, arrival curve, rho rule. Plain C11, no OS calls. */
#include <stddef.h>

#define RV2_MAX_CURVE 64

/* Named constants (P1-7). The values are fixed by definition or by the wire format, not by policy. */
#define RV2_DAYS_PER_YEAR            365.25        /* Julian year: a policy year is 365.25 days */
#define RV2_SECONDS_PER_DAY          86400.0
#define RV2_WEAR_DEFAULT_BYTES       4294967296.0  /* wear limits when the policy names none (v1 placeholders): 2^32 bytes ... */
#define RV2_WEAR_DEFAULT_RECORDS     1048576.0     /* ... 2^20 records ... */
#define RV2_WEAR_DEFAULT_FRACTION    0.9           /* ... and a rekey request at 90% of either */
#define RV2_CURVE_END_SLACK_YEARS    1.0           /* a policy is refused when now + longest horizon + y passes the curve's last point by more than this */

typedef enum { RV2_H_EPHEMERAL, RV2_H_SHORT_TERM, RV2_H_LONG_TERM, RV2_H_PERMANENT, RV2_H_COUNT } rv2_horizon;
typedef enum { RV2_R_RECOVERABLE, RV2_R_PARTIAL, RV2_R_IRREVERSIBLE } rv2_reversibility;
typedef enum { RV2_A_ONE_OFF, RV2_A_RECURRING } rv2_aggregation;
typedef enum { RV2_TIER_LOW, RV2_TIER_MODERATE, RV2_TIER_HIGH, RV2_TIER_COUNT } rv2_tier;
typedef enum { RV2_MODE_CLASSICAL, RV2_MODE_PQ } rv2_mode;

/* Enum <-> string. parse returns 0 on success, -1 on unknown value. */
int rv2_horizon_parse(const char *s, rv2_horizon *out);
/* Parse a reversibility name. Returns 0 on success, -1 if unknown. */
int rv2_reversibility_parse(const char *s, rv2_reversibility *out);
/* Parse an aggregation name. Returns 0 on success, -1 if unknown. */
int rv2_aggregation_parse(const char *s, rv2_aggregation *out);
/* Name of a horizon, for logs and files. */
const char *rv2_horizon_name(rv2_horizon h);
/* Name of a reversibility value. */
const char *rv2_reversibility_name(rv2_reversibility r);
/* Name of an aggregation value. */
const char *rv2_aggregation_name(rv2_aggregation a);
/* Name of a tier. */
const char *rv2_tier_name(rv2_tier t);
/* Name of a mode ("classical" or "pq"). */
const char *rv2_mode_name(rv2_mode m);

/* Policy (config/policy.json). Every number is a PLACEHOLDER until the owner signs off. */
typedef struct {
    char   version[64];
    char   curve_epoch[11];           /* YYYY-MM-DD */
    double epoch_days;                /* days since 1970-01-01 */
    size_t n_points;
    double curve_t[RV2_MAX_CURVE];    /* years since epoch, strictly increasing, starts at 0 */
    double curve_f[RV2_MAX_CURVE];    /* cumulative arrival probability, monotone, starts at 0 */
    double horizon_years[RV2_H_COUNT];
    double q[RV2_TIER_COUNT];
    double y_years;
    double saturation_threshold;
    double calendar_tick_hours;
    double wear_bytes_limit;
    double wear_records_limit;
    double wear_request_fraction;     /* PLACEHOLDER: request a rekey at this fraction of either limit (default 0.9) */
    int    wear_rekey_fresh_exchange;
    rv2_tier tier_rule[3][2];         /* [reversibility][aggregation] -> tier. Default: the higher of the two single-axis tiers. */
    int    tier_rule_explicit;        /* 1 when policy.json carried a tier_rule table */
    char   warnings[320];             /* non-fatal findings from the loader, ';'-separated */
} rv2_policy;

/* Parse+validate. Returns 0 on success; on any error returns -1, writes a message to err
 * and leaves *out untouched (never a partial load). */
int rv2_policy_parse(const char *json, rv2_policy *out, char *err, size_t errlen);
/* Read a policy file and parse it like rv2_policy_parse. */
int rv2_policy_load(const char *path, rv2_policy *out, char *err, size_t errlen);

/* Arrival curve F(t): piecewise-linear; t<=0 -> 0; t>last -> last value. *clamped set to 1
 * when t was outside [0, last]; never cleared (caller zeroes it). */
double rv2_curve_f(const rv2_policy *p, double t, int *clamped);

/* One decision with every intermediate value (FR-5). */
typedef struct {
    char     policy_version[64];
    rv2_tier tier;
    double   L, now_years, f_now, f_now_l, p_q, q, rho;
    int      saturated;   /* F(now) >= saturation_threshold: P_Q = F(now+L) */
    int      clamped;     /* F evaluated outside the curve's range */
    rv2_mode mode;
} rv2_eval;

rv2_tier rv2_tier_of(rv2_reversibility r, rv2_aggregation a);                    /* the built-in default rule: max of the two axes */
rv2_tier rv2_policy_tier(const rv2_policy *p, rv2_reversibility r, rv2_aggregation a);   /* the policy's rule (tier_rule), else the default */
/* Refuses (-1, message in err) a policy whose curve ends before now + longest horizon + y (more than RV2_CURVE_END_SLACK_YEARS short):
 * every decision at the far end would silently use a flat tail. Returns 0 otherwise. */
int rv2_policy_check_span(const rv2_policy *p, double now_years, char *err, size_t errlen);
/* now_years = years since policy curve_epoch. Returns 0, or -1 on invalid enum value. */
int rv2_evaluate(const rv2_policy *p, rv2_horizon h, rv2_reversibility r, rv2_aggregation a,
                 double now_years, rv2_eval *out);

/* Injectable clock (NFR-10): returns days since 1970-01-01. */
typedef struct rv2_clock { double (*days)(void *ctx); void *ctx; } rv2_clock;
int    rv2_date_to_days(const char *yyyy_mm_dd, double *days);    /* 0 ok, -1 invalid */
double rv2_clock_years(const rv2_clock *c, const rv2_policy *p);  /* years since curve_epoch */
rv2_clock rv2_clock_fixed(double *days_storage);                  /* ctx points at the double */
rv2_clock rv2_clock_system(void);                                 /* adapter, src/adapters */

/* Adapter: whole file into a malloc'd NUL-terminated buffer (caller frees). 0 ok, -1 error. */
int rv2_read_file(const char *path, char **buf, size_t *len);

#endif
