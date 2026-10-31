/* T-31 / NFR-8: hospital trace evaluation with the REAL Crypto API. Asserts identities (counts, bytes, two exchanges per escalated
 * session) computed from device_profiles.json and the crypto headers; it asserts NO policy number and NO timing threshold. */
#define RV2_REPLAY_AS_LIB
#include "../../../risk_v2/tools/rv2_replay.c"

static const char *S(const rv2_jnode *o, const char *k) { const rv2_jnode *n = rv2_json_get(o, k); return n && n->t == J_STR ? n->str : ""; }
static const rv2_jnode *prof(const rv2_jnode *root, const char *name) {
    for (size_t i = 0; i < root->n; i++) if (!strcmp(S(root->kids[i], "name"), name)) return root->kids[i];
    return NULL;
}

int main(void) {
    if (sodium_init() < 0) { puts("FAIL sodium_init"); return 1; }
    char err[300] = "", *txt; rv2_read_file(RV2_ROOT "/tests/risk_v2/device_profiles.json", &txt, NULL);
    rv2_jnode *root = rv2_json_parse(txt, err, sizeof err);
    static const rr_mix MIX[] = { {"Room sensor", 7}, {"Fridge sensor", 3}, {"Bedside monitor", 5}, {"Infusion pump", 4}, {"Server push", 2}, {"Imaging modality", 1} };
    rr_cfg c = { MIX, sizeof MIX / sizeof *MIX, RV2_ROOT "/tests/risk_v2/device_profiles.json", CFG("policy.json"), CFG("registry/medical_catalogue.json"), 10 };
    long n = 0, want_esc = 0, want_pq = 0, streams = 0;
    for (size_t i = 0; i < c.n_mix; i++) {
        const rv2_jnode *p = prof(root, MIX[i].name); if (!p) { printf("FAIL no profile %s\n", MIX[i].name); return 1; }
        const rv2_jnode *esc = rv2_json_get(p, "expect_escalations"), *st = rv2_json_get(p, "steps"), *dc = rv2_json_get(p, "declared");
        n += MIX[i].count; streams += (long)MIX[i].count * (long)(dc->n + st->n);
        if (esc && esc->num >= 1) want_esc += MIX[i].count;
        if (!strcmp(S(p, "expect_initial_mode"), "pq")) want_pq += MIX[i].count;
    }
    rr_tot v2, ac, ap, again;
    int r1 = replay_run(&c, RR_V2, &v2, err, sizeof err), r2 = replay_run(&c, RR_ALL_CLASSICAL, &ac, err, sizeof err), r3 = replay_run(&c, RR_ALL_PQ, &ap, err, sizeof err);
    CHECK("T-31_all_three_scenarios_run_with_real_crypto", r1 == 0 && r2 == 0 && r3 == 0);
    CHECK("T-31_same_population_in_every_scenario", v2.sessions == n && ac.sessions == n && ap.sessions == n && v2.streams == streams && ac.streams == streams);
    CHECK("T-31_nothing_refused_for_valid_profiles", v2.refused_sessions == 0 && v2.refused_streams == 0);
    CHECK("T-31_escalated_sessions_match_profile_expectations", v2.escalated == want_esc && v2.started_pq == want_pq);
    CHECK("NFR-8_escalated_session_does_two_exchanges_one_classical_one_pq",
          v2.exchanges_classical == n - want_pq && v2.exchanges_pq == want_pq + want_esc && v2.exchanges_classical + v2.exchanges_pq == n + want_esc);
    CHECK("T-31_baselines_do_exactly_one_exchange_per_session", ac.exchanges_classical == n && ac.exchanges_pq == 0 && ap.exchanges_pq == n && ap.exchanges_classical == 0);
    long long bc = X25519_PK_SIZE + X25519_CT_SIZE, bp = KYBER768_PK_SIZE + KYBER768_CT_SIZE;
    CHECK("NFR-8_kex_bytes_equal_exchange_counts_times_sizes", v2.kex_bytes == v2.exchanges_classical * bc + v2.exchanges_pq * bp && ac.kex_bytes == n * bc && ap.kex_bytes == n * bp);
    CHECK("T-31_stream_id_cost_is_4_bytes_per_record_in_v2_only", v2.stream_id_bytes == 4LL * streams * c.records_per_stream && ac.stream_id_bytes == 0 && ap.stream_id_bytes == 0);
    CHECK("NFR-8_latency_measured_once_per_escalation_and_positive", v2.lat_n == v2.escalated && (v2.lat_n == 0 || (v2.lat_sum_ms > 0 && v2.lat_max_ms > 0)));
    CHECK("NFR-8_cpu_time_measured_on_both_sides", v2.cpu_gw_ms > 0 && v2.cpu_peer_ms > 0 && ac.cpu_gw_ms > 0 && ap.cpu_peer_ms > 0);
    replay_run(&c, RR_V2, &again, err, sizeof err);
    CHECK("T-31_replay_is_deterministic_in_counts", again.escalated == v2.escalated && again.started_pq == v2.started_pq && again.kex_bytes == v2.kex_bytes && again.exchanges_pq == v2.exchanges_pq);
    { static const rr_mix CL[] = { {"Room sensor", 5}, {"Asset tag", 5} }; rr_cfg k = c; k.mix = CL; k.n_mix = 2; rr_tot t, a;
      replay_run(&k, RR_V2, &t, err, sizeof err); replay_run(&k, RR_ALL_CLASSICAL, &a, err, sizeof err);
      CHECK("T-31_classical_only_population_costs_the_same_bytes_as_all_classical", t.escalated == 0 && t.exchanges_pq == 0 && t.kex_bytes == a.kex_bytes); }
    { static const rr_mix BAD[] = { {"No such profile", 1} }; rr_cfg k = c; k.mix = BAD; k.n_mix = 1; rr_tot t; err[0] = 0;
      CHECK("T-31_unknown_profile_in_mix_is_an_error_not_silently_skipped", replay_run(&k, RR_V2, &t, err, sizeof err) == -1 && strstr(err, "No such profile")); }
    printf("  INFO (this machine, placeholder mix): v2 escalated %ld/%ld sessions; kex bytes v2 %lld vs classical %lld vs PQ %lld; avg latency %.3f ms (CPU only)\n",
           v2.escalated, n, v2.kex_bytes, ac.kex_bytes, ap.kex_bytes, v2.lat_n ? v2.lat_sum_ms / (double)v2.lat_n : 0);
    return tu_fail ? 1 : 0;
}
