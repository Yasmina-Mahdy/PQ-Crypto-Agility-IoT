/*
 * rv2_registry.c - loads the registry of stream types (horizon, reversibility,
 * aggregation, status) and looks entries up by name.
 */
#include "rv2_registry.h"
#include "../core/rv2_json.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define E(...) do { snprintf(err, errlen, __VA_ARGS__); goto done; } while (0)

static const char *const DC[] = { "waveform", "numeric", "event", "spot-reading", "imaging", "config", "firmware", "telemetry", "log" };
static const char *const INIT[] = { "device", "server", "either" };
static const char *const ST[] = { "active", "deprecated", "withdrawn" };

static int enum_of(const char *s, const char *const *names, int n) {
    for (int i = 0; i < n; i++) if (!strcmp(s, names[i])) return i;
    return -1;
}
static int valid_type_name(const char *s) {
    size_t n = strlen(s);
    if (n == 0 || n >= 64 || s[0] == '-' || s[n - 1] == '-') return 0;
    for (size_t i = 0; i < n; i++) {
        if (!(islower((unsigned char)s[i]) || isdigit((unsigned char)s[i]) || s[i] == '-')) return 0;
        if (s[i] == '-' && s[i + 1] == '-') return 0;
    }
    return 1;
}
static int ci_has(const char *hay, const char *needle) {
    size_t n = strlen(needle);
    for (; *hay; hay++) {
        size_t i = 0;
        while (i < n && hay[i] && tolower((unsigned char)hay[i]) == tolower((unsigned char)needle[i])) i++;
        if (i == n) return 1;
    }
    return 0;
}
static const rv2_jnode *get(const rv2_jnode *o, const char *k, rv2_jtype t) {
    const rv2_jnode *n = rv2_json_get(o, k);
    return (n && n->t == t) ? n : NULL;
}
static int cpy(char *dst, size_t cap, const rv2_jnode *s) {
    if (strlen(s->str) >= cap) return -1;
    strcpy(dst, s->str); return 0;
}

static int parse_entry(const rv2_jnode *o, int test_mode, double today, rv2_entry *e, rv2_registry *reg, char *err, size_t errlen) {
    static const char *const known[] = { "stream_type", "version", "title", "description", "data_class", "horizon", "reversibility",
        "aggregation", "contains_patient_identifiers", "label_rationale", "approved_by", "approved_on", "review_by", "allowed_classes",
        "initiator", "standard_ref", "indicative_rate", "indicative_bytes", "status", "fixture" };
    const rv2_jnode *n;
    int rc = -1, v;
    double d, rev;
    char name[64] = "?";
    memset(e, 0, sizeof *e);
    e->indicative_rate = e->indicative_bytes = -1;
    if (o->t != J_OBJ) E("registry: entry is not an object");
    if ((n = get(o, "stream_type", J_STR)) && strlen(n->str) < sizeof name) strcpy(name, n->str);
    for (size_t i = 0; i < o->n; i++) {
        int ok = 0;
        for (size_t k = 0; k < sizeof known / sizeof *known && !ok; k++) ok = !strcmp(o->keys[i], known[k]);
        if (!ok) E("registry: entry '%s': unknown field '%s'", name, o->keys[i]);
    }
    if (!(n = get(o, "stream_type", J_STR)) || !valid_type_name(n->str)) E("registry: entry '%s': stream_type missing or not lowercase-hyphenated", name);
    strcpy(e->stream_type, n->str);
    if (!(n = get(o, "version", J_NUM)) || n->num < 1 || n->num != (int)n->num) E("registry: '%s': version missing or not a positive integer", name);
    e->version = (int)n->num;
#define REQ_STR(field, key) do { if (!(n = get(o, key, J_STR)) || !n->str[0] || cpy(e->field, sizeof e->field, n)) E("registry: '%s': %s missing, empty or too long", name, key); } while (0)
    REQ_STR(title, "title"); REQ_STR(description, "description"); REQ_STR(label_rationale, "label_rationale");
    REQ_STR(approved_by, "approved_by");
    if (!(n = get(o, "data_class", J_STR)) || (v = enum_of(n->str, DC, RV2_DC_COUNT)) < 0) E("registry: '%s': data_class missing or unknown", name);
    e->data_class = (rv2_data_class)v;
    if (!(n = get(o, "horizon", J_STR)) || rv2_horizon_parse(n->str, &e->horizon)) E("registry: '%s': horizon missing or unknown", name);
    if (!(n = get(o, "reversibility", J_STR)) || rv2_reversibility_parse(n->str, &e->reversibility)) E("registry: '%s': reversibility missing or unknown", name);
    if (!(n = get(o, "aggregation", J_STR)) || rv2_aggregation_parse(n->str, &e->aggregation)) E("registry: '%s': aggregation missing or unknown", name);
    if (!(n = get(o, "contains_patient_identifiers", J_BOOL))) E("registry: '%s': contains_patient_identifiers missing or not bool", name);
    e->contains_patient_identifiers = n->b;
    if (!(n = get(o, "approved_on", J_STR)) || rv2_date_to_days(n->str, &d)) E("registry: '%s': approved_on missing or not YYYY-MM-DD", name);
    strcpy(e->approved_on, n->str);
    if (!(n = get(o, "review_by", J_STR)) || rv2_date_to_days(n->str, &rev)) E("registry: '%s': review_by missing or not YYYY-MM-DD", name);
    strcpy(e->review_by, n->str);
    if (!(n = get(o, "allowed_classes", J_ARR)) || n->n == 0 || n->n > RV2_MAX_CLASSES) E("registry: '%s': allowed_classes missing or empty", name);
    for (size_t i = 0; i < n->n; i++) {
        if (n->kids[i]->t != J_STR || !n->kids[i]->str[0] || cpy(e->allowed_classes[i], sizeof e->allowed_classes[i], n->kids[i])) E("registry: '%s': bad allowed_classes item", name);
        if (!strcmp(n->kids[i]->str, "*") && n->n != 1) E("registry: '%s': '*' must be the only allowed_classes item", name);
    }
    e->n_classes = n->n;
    if (!(n = get(o, "initiator", J_STR)) || (v = enum_of(n->str, INIT, 3)) < 0) E("registry: '%s': initiator missing or unknown", name);
    e->initiator = (rv2_initiator)v;
    if (!(n = get(o, "status", J_STR)) || (v = enum_of(n->str, ST, 3)) < 0) E("registry: '%s': status missing or unknown", name);
    e->status = (rv2_status)v;
    if ((n = rv2_json_get(o, "standard_ref")) && n->t != J_NULL) { if (n->t != J_STR || cpy(e->standard_ref, sizeof e->standard_ref, n)) E("registry: '%s': bad standard_ref", name); }
    if ((n = rv2_json_get(o, "indicative_rate")) && n->t != J_NULL) { if (n->t != J_NUM || n->num < 0) E("registry: '%s': bad indicative_rate", name); e->indicative_rate = n->num; }
    if ((n = rv2_json_get(o, "indicative_bytes")) && n->t != J_NULL) { if (n->t != J_NUM || n->num < 0) E("registry: '%s': bad indicative_bytes", name); e->indicative_bytes = n->num; }
    if ((n = rv2_json_get(o, "fixture"))) { if (n->t != J_BOOL) E("registry: '%s': fixture not bool", name); e->fixture = n->b; }
    if (e->fixture && !test_mode) E("registry: '%s': fixture:true entry rejected outside test mode", name);
    /* Strong labels without patient identifiers must say why (interpretation: text contains "because" or "reason"). */
    if ((e->horizon == RV2_H_PERMANENT || e->reversibility == RV2_R_IRREVERSIBLE) && !e->contains_patient_identifiers &&
        !(ci_has(e->label_rationale, "because") || ci_has(e->label_rationale, "reason")))
        E("registry: '%s': permanent/irreversible without patient identifiers needs a label_rationale stating the reason", name);
    if (rev < today && reg->n_warnings < 1000) {
        size_t used = strlen(reg->warnings);
        snprintf(reg->warnings + used, sizeof reg->warnings - used, "review_by %s passed for '%s'; ", e->review_by, e->stream_type);
        reg->n_warnings++;
    }
    rc = 0;
done:
    return rc;
}

int rv2_registry_parse(const char *json, int test_mode, double today, rv2_registry *out, char *err, size_t errlen) {
    rv2_jnode *root = NULL;
    rv2_registry r; memset(&r, 0, sizeof r);
    const rv2_jnode *n, *arr;
    int rc = -1;
    if (err && errlen) err[0] = 0;
    root = rv2_json_parse(json, err, errlen);
    if (!root) goto done;
    if (root->t != J_OBJ) E("registry: top level must be an object");
    for (size_t i = 0; i < root->n; i++)
        if (strcmp(root->keys[i], "registry_version") && strcmp(root->keys[i], "entries") && root->keys[i][0] != '_') E("registry: unknown field '%s'", root->keys[i]);
    if (!(n = get(root, "registry_version", J_STR)) || !n->str[0] || strlen(n->str) >= sizeof r.version) E("registry: registry_version missing or invalid");
    strcpy(r.version, n->str);
    if (!(arr = get(root, "entries", J_ARR)) || arr->n == 0) E("registry: entries missing or empty");
    r.e = calloc(arr->n, sizeof *r.e);
    if (!r.e) E("registry: out of memory");
    for (size_t i = 0; i < arr->n; i++) {
        if (parse_entry(arr->kids[i], test_mode, today, &r.e[i], &r, err, errlen)) goto done;
        for (size_t j = 0; j < i; j++) if (!strcmp(r.e[j].stream_type, r.e[i].stream_type)) E("registry: duplicate stream_type '%s'", r.e[i].stream_type);
        r.n = i + 1;
    }
    *out = r; r.e = NULL; rc = 0;
done:
    free(r.e);
    rv2_json_free(root);
    return rc;
}

int rv2_registry_load(const char *path, int test_mode, double today, rv2_registry *out, char *err, size_t errlen) {
    char *buf;
    if (rv2_read_file(path, &buf, NULL)) { snprintf(err, errlen, "registry: cannot read '%s'", path); return -1; }
    int rc = rv2_registry_parse(buf, test_mode, today, out, err, errlen);
    free(buf);
    return rc;
}
void rv2_registry_free(rv2_registry *r) { if (r) { free(r->e); r->e = NULL; r->n = 0; } }

const rv2_entry *rv2_registry_find(const rv2_registry *r, const char *t) {
    if (!r || !t) return NULL;
    for (size_t i = 0; i < r->n; i++) if (!strcmp(r->e[i].stream_type, t)) return &r->e[i];
    return NULL;
}
int rv2_entry_class_allowed(const rv2_entry *e, const char *cls) {
    for (size_t i = 0; i < e->n_classes; i++) if (!strcmp(e->allowed_classes[i], "*") || (cls && !strcmp(e->allowed_classes[i], cls))) return 1;
    return 0;
}
rv2_mode rv2_entry_eval(const rv2_policy *p, const rv2_entry *e, double now, rv2_eval *out) {
    rv2_evaluate(p, e->horizon, e->reversibility, e->aggregation, now, out);
    return out->mode;
}

int rv2_registry_holder_reload(rv2_registry_holder *h, const char *path, int test_mode, double today, char *err, size_t errlen) {
    rv2_registry *n = calloc(1, sizeof *n);
    if (!n) { snprintf(err, errlen, "registry: out of memory"); return -1; }
    if (rv2_registry_load(path, test_mode, today, n, err, errlen)) { free(n); return -1; }   /* old stays active */
    if (h->cur) { rv2_registry_free(h->cur); free(h->cur); }
    h->cur = n;
    return 0;
}
void rv2_registry_holder_free(rv2_registry_holder *h) { if (h->cur) { rv2_registry_free(h->cur); free(h->cur); h->cur = NULL; } }

const char *rv2_reason_name(rv2_reason r) {
    switch (r) {
    case RV2_OK: return "ok"; case RV2_REJ_TYPE_UNDEFINED: return "type_undefined"; case RV2_REJ_TYPE_WITHDRAWN: return "type_withdrawn";
    case RV2_REJ_TYPE_NOT_IN_MANIFEST: return "type_not_in_manifest"; case RV2_REJ_TYPE_NOT_ALLOWED_FOR_CLASS: return "type_not_allowed_for_class";
    case RV2_REJ_WRONG_INITIATOR: return "wrong_initiator"; case RV2_REJ_MANIFEST_INVALID: return "manifest_invalid";
    case RV2_REJ_MANIFEST_EXPIRED: return "manifest_expired";
    case RV2_REJ_PEER_CANNOT_PQ: return "peer_cannot_pq"; case RV2_REJ_STREAM_ID_IN_USE: return "stream_id_in_use";
    case RV2_REJ_BAD_SESSION: return "bad_session"; case RV2_REJ_ESCALATION_FAILED: return "escalation_failed";
    }
    return "?";
}

rv2_reason rv2_lookup_stream(const rv2_registry *reg, const rv2_manifest *m, const char *cls, const char *type,
                             rv2_initiator opener, const rv2_entry **out, int *alert) {
    const rv2_entry *e = rv2_registry_find(reg, type);
    rv2_reason r = RV2_OK;
    if (out) *out = NULL;
    if (alert) *alert = 0;
    if (!e) r = RV2_REJ_TYPE_UNDEFINED;
    else if (e->status == RV2_ST_WITHDRAWN) r = RV2_REJ_TYPE_WITHDRAWN;
    else if (opener == RV2_INIT_DEVICE) {
        int in = 0;
        for (size_t i = 0; m && i < m->n_types; i++) if (!strcmp(m->stream_types[i], type)) in = 1;
        if (!in) r = RV2_REJ_TYPE_NOT_IN_MANIFEST;
    }
    if (r == RV2_OK && !rv2_entry_class_allowed(e, cls)) r = RV2_REJ_TYPE_NOT_ALLOWED_FOR_CLASS;
    if (r == RV2_OK && e->initiator != RV2_INIT_EITHER && e->initiator != opener) r = RV2_REJ_WRONG_INITIATOR;
    if (r != RV2_OK) { if (alert) *alert = 1; return r; }
    if (e->status == RV2_ST_DEPRECATED && alert) *alert = 1;
    if (out) *out = e;
    return RV2_OK;
}
