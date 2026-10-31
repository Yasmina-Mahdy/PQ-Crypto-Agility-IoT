#include "tu.h"
/* rv2_explain end to end: T-4 at year 0 is Classical, at 2031-10-29 is PQ. */
static int run(const char *args, const char *want) {
    char cmd[600], line[256]; int found = 0;
    snprintf(cmd, sizeof cmd, "%s/risk_v2/build/rv2_explain --policy " FIX("policy_acceptance.json") " %s 2>&1", RV2_ROOT, args);
    FILE *p = popen(cmd, "r"); if (!p) return 0;
    while (fgets(line, sizeof line, p)) if (strstr(line, want)) found = 1;
    pclose(p); return found;
}
int main(void) {
    const char *l = "--horizon long-term --reversibility recoverable --aggregation one-off";
    char a[200];
    snprintf(a, sizeof a, "%s --years 0", l);
    CHECK("explain_cli_T4_year0_classical", run(a, "mode: classical"));
    snprintf(a, sizeof a, "%s --date 2031-10-29", l);
    CHECK("explain_cli_T4_date_2031_pq", run(a, "mode: pq"));
    CHECK("explain_cli_prints_policy_version", run(a, "policy_version: 2026-10-29-placeholder"));
    CHECK("explain_cli_bad_label_fails", !run("--horizon nope --reversibility partial --aggregation one-off --years 0", "mode:"));
    { char cmd[600], line[256]; int pq = 0, total = 0;
      snprintf(cmd, sizeof cmd, "%s/risk_v2/build/rv2_registry_report --policy " FIX("policy_acceptance.json") " --registry " CFG("registry/medical_catalogue.json") " --years 0", RV2_ROOT);
      FILE *p = popen(cmd, "r");
      while (p && fgets(line, sizeof line, p)) { if (strstr(line, "ecg-waveform-stream") && strstr(line, " pq")) pq = 1; if (strstr(line, "total ")) total = 1; }
      if (p) pclose(p);
      CHECK("registry_report_cli_lists_modes_and_total", pq && total); }
    return tu_fail ? 1 : 0;
}
