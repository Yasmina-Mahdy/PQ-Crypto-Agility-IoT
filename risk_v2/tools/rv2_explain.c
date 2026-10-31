/* rv2_explain --policy FILE --horizon H --reversibility R --aggregation A (--date YYYY-MM-DD | --years N) */
#include "rv2_core.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    const char *pol = "config/policy.json", *hs = NULL, *rs = NULL, *as = NULL, *date = NULL, *yrs = NULL;
    for (int i = 1; i + 1 < argc; i += 2) {
        if (!strcmp(argv[i], "--policy")) pol = argv[i + 1];
        else if (!strcmp(argv[i], "--horizon")) hs = argv[i + 1];
        else if (!strcmp(argv[i], "--reversibility")) rs = argv[i + 1];
        else if (!strcmp(argv[i], "--aggregation")) as = argv[i + 1];
        else if (!strcmp(argv[i], "--date")) date = argv[i + 1];
        else if (!strcmp(argv[i], "--years")) yrs = argv[i + 1];
        else { fprintf(stderr, "unknown option %s\n", argv[i]); return 2; }
    }
    rv2_horizon h; rv2_reversibility r; rv2_aggregation a; rv2_policy p; char err[200];
    if (!hs || !rs || !as || (!date && !yrs) || rv2_horizon_parse(hs, &h) || rv2_reversibility_parse(rs, &r) || rv2_aggregation_parse(as, &a)) {
        fprintf(stderr, "usage: rv2_explain [--policy F] --horizon {ephemeral|short-term|long-term|permanent} "
                        "--reversibility {recoverable|partial|irreversible} --aggregation {one-off|recurring} "
                        "(--date YYYY-MM-DD | --years N)\n");
        return 2;
    }
    if (rv2_policy_load(pol, &p, err, sizeof err)) { fprintf(stderr, "%s\n", err); return 1; }
    double now;
    if (yrs) now = atof(yrs);
    else {
        double d;
        if (rv2_date_to_days(date, &d)) { fprintf(stderr, "bad --date\n"); return 2; }
        rv2_clock c = rv2_clock_fixed(&d);
        now = rv2_clock_years(&c, &p);
    }
    rv2_eval e;
    if (rv2_evaluate(&p, h, r, a, now, &e)) return 2;
    printf("policy_version: %s\n", e.policy_version);
    printf("labels: %s / %s / %s\n", hs, rs, as);
    printf("tier: %s\nL: %.6g years\nnow: %.6g years since %s\n", rv2_tier_name(e.tier), e.L, e.now_years, p.curve_epoch);
    printf("F(now): %.6g\nF(now+L): %.6g\nP_Q: %.6g%s\n", e.f_now, e.f_now_l, e.p_q, e.saturated ? " (saturation rule)" : "");
    printf("q: %.6g\nrho: %.6g\nmode: %s\n", e.q, e.rho, rv2_mode_name(e.mode));
    if (e.clamped) printf("note: curve clamped (evaluated outside its range)\n");
    return 0;
}
