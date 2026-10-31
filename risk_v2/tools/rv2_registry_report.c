/* rv2_registry_report --policy F --registry F (--years N | --date YYYY-MM-DD) [--today YYYY-MM-DD] [--test-mode]
 * Prints the resolved mode of every entry under the policy so reviewers see consequences before approving. */
#include "rv2_registry.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    const char *pol = "config/policy.json", *reg = "config/registry/medical_catalogue.json", *date = NULL, *yrs = NULL, *today = NULL;
    int test_mode = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--test-mode")) test_mode = 1;
        else if (i + 1 < argc && !strcmp(argv[i], "--policy")) pol = argv[++i];
        else if (i + 1 < argc && !strcmp(argv[i], "--registry")) reg = argv[++i];
        else if (i + 1 < argc && !strcmp(argv[i], "--date")) date = argv[++i];
        else if (i + 1 < argc && !strcmp(argv[i], "--years")) yrs = argv[++i];
        else if (i + 1 < argc && !strcmp(argv[i], "--today")) today = argv[++i];
        else { fprintf(stderr, "usage: rv2_registry_report [--policy F] [--registry F] (--years N | --date D) [--today D] [--test-mode]\n"); return 2; }
    }
    rv2_policy p; rv2_registry r; char err[300]; double now = 0, td = 0;
    if (!date && !yrs) { fprintf(stderr, "need --years or --date\n"); return 2; }
    if (rv2_policy_load(pol, &p, err, sizeof err)) { fprintf(stderr, "%s\n", err); return 1; }
    if (date) { double d; if (rv2_date_to_days(date, &d)) return 2; rv2_clock c = rv2_clock_fixed(&d); now = rv2_clock_years(&c, &p); td = d; }
    else { now = atof(yrs); td = p.epoch_days + now * 365.25; }
    if (today && rv2_date_to_days(today, &td)) return 2;
    if (rv2_registry_load(reg, test_mode, td, &r, err, sizeof err)) { fprintf(stderr, "%s\n", err); return 1; }
    size_t npq = 0;
    printf("policy %s | registry %s | now %.4g years\n", p.version, r.version, now);
    printf("%-34s %-10s %-12s %-9s %-8s %-9s %s\n", "stream_type", "horizon", "reversib.", "aggreg.", "tier", "rho", "mode");
    for (size_t i = 0; i < r.n; i++) {
        rv2_eval e; rv2_entry_eval(&p, &r.e[i], now, &e);
        npq += e.mode == RV2_MODE_PQ;
        printf("%-34s %-10s %-12s %-9s %-8s %-9.4g %s%s\n", r.e[i].stream_type, rv2_horizon_name(r.e[i].horizon), rv2_reversibility_name(r.e[i].reversibility),
               rv2_aggregation_name(r.e[i].aggregation), rv2_tier_name(e.tier), e.rho, rv2_mode_name(e.mode), r.e[i].fixture ? " (fixture)" : "");
    }
    printf("total %zu: %zu pq, %zu classical\n", r.n, npq, r.n - npq);
    if (r.n_warnings) printf("WARNINGS (%zu): %s\n", r.n_warnings, r.warnings);
    rv2_registry_free(&r);
    return 0;
}
