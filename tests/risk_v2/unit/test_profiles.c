#include "tm.h"
#include "rv2_json.h"

static const char *S(const rv2_jnode *o, const char *k) { const rv2_jnode *n = rv2_json_get(o, k); return n && n->t == J_STR ? n->str : ""; }
static int NUM(const rv2_jnode *o, const char *k) { const rv2_jnode *n = rv2_json_get(o, k); return n && n->t == J_NUM ? (int)n->num : -1; }

/* Run one profile with the given initiator for the (single) variant step. Returns 1 on success. */
static int run(const rv2_jnode *p, const char *variant_who, char *why) {
    char types[1024] = "", declared[512] = "";
    const rv2_jnode *dec = rv2_json_get(p, "declared"), *steps = rv2_json_get(p, "steps");
    for (size_t i = 0; i < dec->n; i++) { strcat(declared, i ? "," : ""); strcat(declared, dec->kids[i]->str); strcat(types, i ? "," : ""); strcat(types, dec->kids[i]->str); }
    for (size_t i = 0; i < steps->n; i++) { strcat(types, ","); strcat(types, S(steps->kids[i], "open")); }
    harness_reset(); g_escalations = 0;
    rv2_engine *e = mk_engine();
    rv2_session_result sr = open_sess(e, S(p, "device_class"), types, declared, 1, 1);
    int ok = 1;
    if (sr.reason != RV2_OK) { sprintf(why, "session refused"); ok = 0; }
    for (size_t i = 0; ok && i < dec->n; i++) if (sr.streams[i].action == RV2_ACT_REFUSE) { sprintf(why, "declared %s refused: %s", dec->kids[i]->str, rv2_reason_name(sr.streams[i].reason)); ok = 0; }
    if (ok && strcmp(rv2_mode_name(sr.session_mode), S(p, "expect_initial_mode"))) { sprintf(why, "initial mode %s", rv2_mode_name(sr.session_mode)); ok = 0; }
    double last = 0;
    for (size_t i = 0; ok && i < steps->n; i++) {
        const rv2_jnode *st = steps->kids[i], *w = rv2_json_get(st, "who");
        const char *who = w->t == J_STR ? w->str : variant_who;
        g_days += (NUM(st, "t") - last) / 86400.0; last = NUM(st, "t");
        rv2_open_result r; rv2_open_stream(e, sr.session_id, 100 + (uint32_t)i, S(st, "open"), !strcmp(who, "server") ? RV2_INIT_SERVER : RV2_INIT_DEVICE, &r);
        const char *want = S(st, "expect_action");
        if ((!strcmp(want, "escalate")) != (r.action == RV2_ACT_ESCALATE) || r.action == RV2_ACT_REFUSE) { sprintf(why, "step %zu %s: action %d (reason %s)", i, S(st, "open"), r.action, rv2_reason_name(r.reason)); ok = 0; break; }
        if (r.action == RV2_ACT_ESCALATE) {
            if (r.data_allowed) { sprintf(why, "data allowed before switch"); ok = 0; break; }
            g_escalations++; rv2_escalation_done(e, sr.session_id, 1);
        }
        for (uint32_t k = 1; k <= dec->n; k++) if (rv2_stream_data_allowed(e, sr.session_id, k) != 1) { sprintf(why, "declared stream %u stopped flowing", k); ok = 0; }
        if (ok && rv2_stream_data_allowed(e, sr.session_id, 100 + (uint32_t)i) != 1) { sprintf(why, "step stream not released"); ok = 0; }
    }
    rv2_mode m = RV2_MODE_CLASSICAL; rv2_session_mode(e, sr.session_id, &m);
    if (ok && g_escalations != NUM(p, "expect_escalations")) { sprintf(why, "escalations %d", g_escalations); ok = 0; }
    if (ok && strcmp(rv2_mode_name(m), S(p, "expect_final_mode"))) { sprintf(why, "final mode %s", rv2_mode_name(m)); ok = 0; }
    rv2_engine_destroy(e);
    return ok;
}

int main(void) {
    char err[200], why[300] = "", name[200];
    char *txt; rv2_read_file(FIX("../device_profiles.json"), &txt, NULL);
    rv2_jnode *root = rv2_json_parse(txt, err, sizeof err);
    CHECK("PROF-1_profile_file_has_ten_profiles", root && root->t == J_ARR && root->n == 10);
    for (size_t i = 0; root && i < root->n; i++) {
        const rv2_jnode *p = root->kids[i], *steps = rv2_json_get(p, "steps");
        int variants = 0;
        for (size_t k = 0; k < steps->n; k++) { const rv2_jnode *w = rv2_json_get(steps->kids[k], "who"); if (w->t == J_ARR) variants = (int)w->n; }
        for (int v = 0; v < (variants ? variants : 1); v++) {
            const char *vw = "device";
            for (size_t k = 0; variants && k < steps->n; k++) { const rv2_jnode *w = rv2_json_get(steps->kids[k], "who"); if (w->t == J_ARR) vw = w->kids[v]->str; }
            why[0] = 0;
            snprintf(name, sizeof name, "PROF-1_%s%s%s", S(p, "name"), variants ? "_opened_by_" : "", variants ? vw : "");
            for (char *c = name; *c; c++) if (*c == ' ') *c = '_';
            int ok = run(p, vw, why);
            if (!ok) fprintf(stderr, "  [%s] %s\n", name, why);
            CHECK(name, ok);
        }
    }
    rv2_json_free(root); free(txt);
    return tu_fail ? 1 : 0;
}
