#include "rv2_core.h"
#include "rv2_json.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define E(...) do { snprintf(err, errlen, __VA_ARGS__); goto done; } while (0)

static const rv2_jnode *need(const rv2_jnode *o, const char *k, rv2_jtype t) {
    const rv2_jnode *n = rv2_json_get(o, k);
    return (n && n->t == t) ? n : NULL;
}

int rv2_policy_parse(const char *json, rv2_policy *out, char *err, size_t errlen) {
    static const char *const known[] = { "policy_version", "curve_epoch", "arrival_curve", "horizon_years", "q",
        "y_years", "saturation_threshold", "calendar_tick_hours", "wear", "wear_rekey_fresh_exchange", "tier_rule" };
    rv2_policy p; memset(&p, 0, sizeof p);
    rv2_jnode *root = NULL;
    int rc = -1;
    const rv2_jnode *n, *o;
    if (err && errlen) err[0] = 0;
    root = rv2_json_parse(json, err, errlen);
    if (!root) goto done;
    if (root->t != J_OBJ) E("policy: top level must be an object");
    for (size_t i = 0; i < root->n; i++) {
        int ok = root->keys[i][0] == '_';           /* _notes etc. are comments */
        for (size_t k = 0; k < sizeof known / sizeof *known && !ok; k++) ok = !strcmp(root->keys[i], known[k]);
        if (!ok) E("policy: unknown field '%s'", root->keys[i]);
    }
    if (!(n = need(root, "policy_version", J_STR)) || !n->str[0] || strlen(n->str) >= sizeof p.version) E("policy: policy_version missing or invalid");
    strcpy(p.version, n->str);
    if (!(n = need(root, "curve_epoch", J_STR)) || rv2_date_to_days(n->str, &p.epoch_days)) E("policy: curve_epoch missing or not YYYY-MM-DD");
    strcpy(p.curve_epoch, n->str);

    if (!(n = need(root, "arrival_curve", J_ARR))) E("policy: arrival_curve missing");
    if (n->n < 2 || n->n > RV2_MAX_CURVE) E("policy: arrival_curve needs 2..%d points", RV2_MAX_CURVE);
    for (size_t i = 0; i < n->n; i++) {
        const rv2_jnode *pt = n->kids[i];
        if (pt->t != J_ARR || pt->n != 2 || pt->kids[0]->t != J_NUM || pt->kids[1]->t != J_NUM) E("policy: arrival_curve point %zu is not [t, F]", i);
        p.curve_t[i] = pt->kids[0]->num; p.curve_f[i] = pt->kids[1]->num;
        if (p.curve_f[i] < 0 || p.curve_f[i] > 1) E("policy: arrival_curve F out of [0,1] at point %zu", i);
        if (i && !(p.curve_t[i] > p.curve_t[i - 1])) E("policy: arrival_curve t not strictly increasing at point %zu", i);
        if (i && p.curve_f[i] < p.curve_f[i - 1]) E("policy: arrival_curve not monotone non-decreasing at point %zu", i);
    }
    if (p.curve_t[0] != 0 || p.curve_f[0] != 0) E("policy: arrival_curve must start at (0,0)");
    p.n_points = n->n;

    if (!(o = need(root, "horizon_years", J_OBJ))) E("policy: horizon_years missing");
    for (int h = 0; h < RV2_H_COUNT; h++) {
        if (!(n = need(o, rv2_horizon_name((rv2_horizon)h), J_NUM)) || n->num < 0) E("policy: horizon_years.%s missing or negative", rv2_horizon_name((rv2_horizon)h));
        p.horizon_years[h] = n->num;
    }
    if (!(o = need(root, "q", J_OBJ))) E("policy: q missing");
    for (int t = 0; t < RV2_TIER_COUNT; t++) {
        if (!(n = need(o, rv2_tier_name((rv2_tier)t), J_NUM)) || !(n->num > 0 && n->num <= 1)) E("policy: q.%s missing or not in (0,1]", rv2_tier_name((rv2_tier)t));
        p.q[t] = n->num;
    }
    if (!(n = need(root, "y_years", J_NUM)) || n->num < 0) E("policy: y_years missing or negative");
    p.y_years = n->num;
    if (!(n = need(root, "saturation_threshold", J_NUM)) || !(n->num > 0 && n->num <= 1)) E("policy: saturation_threshold missing or not in (0,1]");
    p.saturation_threshold = n->num;
    if (!(n = need(root, "calendar_tick_hours", J_NUM)) || !(n->num > 0)) E("policy: calendar_tick_hours missing or not > 0");
    p.calendar_tick_hours = n->num;
    if (!(o = need(root, "wear", J_OBJ))) E("policy: wear missing");
    if (!(n = need(o, "bytes_limit", J_NUM)) || !(n->num > 0)) E("policy: wear.bytes_limit missing or not > 0");
    p.wear_bytes_limit = n->num;
    if (!(n = need(o, "records_limit", J_NUM)) || !(n->num > 0)) E("policy: wear.records_limit missing or not > 0");
    p.wear_records_limit = n->num;
    if ((n = rv2_json_get(o, "key_age_seconds"))) {          /* P1-6: optional; 0 = off */
        if (n->t != J_NUM || n->num < 0) E("policy: wear.key_age_seconds must be a number >= 0 (0 = off)");
        p.wear_key_age_seconds = n->num;
    }
    p.wear_request_fraction = RV2_WEAR_DEFAULT_FRACTION;
    if ((n = rv2_json_get(o, "request_fraction"))) {
        if (n->t != J_NUM || !(n->num > 0 && n->num <= 1)) E("policy: wear.request_fraction must be a number in (0,1]");
        p.wear_request_fraction = n->num;
    }
    for (size_t i = 0; i < o->n; i++)
        if (strcmp(o->keys[i], "bytes_limit") && strcmp(o->keys[i], "records_limit") && strcmp(o->keys[i], "request_fraction") && strcmp(o->keys[i], "key_age_seconds") && o->keys[i][0] != '_') E("policy: unknown field 'wear.%s'", o->keys[i]);
    if (!(n = need(root, "wear_rekey_fresh_exchange", J_BOOL))) E("policy: wear_rekey_fresh_exchange missing or not bool");
    p.wear_rekey_fresh_exchange = n->b;

    /* tier rule: default = the higher of the two single-axis tiers; an explicit table must name all 6 cells with valid tiers */
    for (int r = 0; r < 3; r++) for (int a = 0; a < 2; a++) p.tier_rule[r][a] = rv2_tier_of((rv2_reversibility)r, (rv2_aggregation)a);
    if ((o = rv2_json_get(root, "tier_rule"))) {
        if (o->t != J_OBJ) E("policy: tier_rule must be an object {reversibility: {aggregation: tier}}");
        for (int r = 0; r < 3; r++) {
            const rv2_jnode *row = need(o, rv2_reversibility_name((rv2_reversibility)r), J_OBJ);
            if (!row) E("policy: tier_rule.%s missing", rv2_reversibility_name((rv2_reversibility)r));
            for (int a = 0; a < 2; a++) {
                const rv2_jnode *c = need(row, rv2_aggregation_name((rv2_aggregation)a), J_STR);
                int t = 0;
                for (; c && t < RV2_TIER_COUNT; t++) if (!strcmp(c->str, rv2_tier_name((rv2_tier)t))) break;
                if (!c || t == RV2_TIER_COUNT) E("policy: tier_rule.%s.%s missing or not low/moderate/high", rv2_reversibility_name((rv2_reversibility)r), rv2_aggregation_name((rv2_aggregation)a));
                p.tier_rule[r][a] = (rv2_tier)t;
            }
            if (row->n != 2) E("policy: tier_rule.%s must have exactly one-off and recurring", rv2_reversibility_name((rv2_reversibility)r));
        }
        if (o->n != 3) E("policy: tier_rule must have exactly recoverable, partial, irreversible");
        p.tier_rule_explicit = 1;
    }
    if (p.curve_f[p.n_points - 1] < p.saturation_threshold)
        snprintf(p.warnings, sizeof p.warnings, "the arrival curve's last point F=%.4g is below saturation_threshold %.4g (saturation can never trigger)", p.curve_f[p.n_points - 1], p.saturation_threshold);

    *out = p; rc = 0;
done:
    rv2_json_free(root);
    return rc;
}

int rv2_policy_load(const char *path, rv2_policy *out, char *err, size_t errlen) {
    char *buf;
    if (rv2_read_file(path, &buf, NULL)) { snprintf(err, errlen, "policy: cannot read '%s'", path); return -1; }
    int rc = rv2_policy_parse(buf, out, err, errlen);
    free(buf);
    return rc;
}
