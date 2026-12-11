/*
 * rv2_manifest.c - parses a device's signed manifest and checks it: the signature, the
 * certificate name and the expiry date.
 */
#include "rv2_registry.h"
#include "../core/rv2_json.h"
#include <stdio.h>
#include <string.h>

#define E(...) do { snprintf(err, errlen, __VA_ARGS__); goto done; } while (0)

static int field(const rv2_jnode *o, const char *k, char *dst, size_t cap) {
    const rv2_jnode *n = rv2_json_get(o, k);
    if (!n || n->t != J_STR || !n->str[0] || strlen(n->str) >= cap) return -1;
    strcpy(dst, n->str); return 0;
}

int rv2_manifest_parse(const char *json, rv2_manifest *out, char *err, size_t errlen) {
    static const char *const known[] = { "device_id", "device_class", "certificate_serial", "stream_types", "registry_version",
                                         "issued_by", "issued_on", "expires_on", "signature" };
    rv2_manifest m; memset(&m, 0, sizeof m);
    double d; int rc = -1;
    const rv2_jnode *n;
    rv2_jnode *root = rv2_json_parse(json, err, errlen);
    if (!root) return -1;
    if (root->t != J_OBJ) E("manifest: top level must be an object");
    for (size_t i = 0; i < root->n; i++) {      /* labels/sensitivity are NOT allowed here: unknown fields fail */
        int ok = 0;
        for (size_t k = 0; k < sizeof known / sizeof *known && !ok; k++) ok = !strcmp(root->keys[i], known[k]);
        if (!ok) E("manifest: unknown field '%s' (manifests never carry sensitivity)", root->keys[i]);
    }
    if (field(root, "device_id", m.device_id, sizeof m.device_id)) E("manifest: device_id missing or invalid");
    if (field(root, "device_class", m.device_class, sizeof m.device_class)) E("manifest: device_class missing or invalid");
    if (field(root, "certificate_serial", m.certificate_serial, sizeof m.certificate_serial)) E("manifest: certificate_serial missing or invalid");
    if (field(root, "registry_version", m.registry_version, sizeof m.registry_version)) E("manifest: registry_version missing or invalid");
    if (field(root, "issued_by", m.issued_by, sizeof m.issued_by)) E("manifest: issued_by missing or invalid");
    if (field(root, "issued_on", m.issued_on, sizeof m.issued_on) || rv2_date_to_days(m.issued_on, &d)) E("manifest: issued_on missing or not YYYY-MM-DD");
    if (field(root, "expires_on", m.expires_on, sizeof m.expires_on) || rv2_date_to_days(m.expires_on, &d)) E("manifest: expires_on missing or not YYYY-MM-DD");
    if (field(root, "signature", m.signature, sizeof m.signature)) E("manifest: signature missing or invalid");
    n = rv2_json_get(root, "stream_types");
    if (!n || n->t != J_ARR || n->n > RV2_MAX_MTYPES) E("manifest: stream_types missing or too long");
    for (size_t i = 0; i < n->n; i++) {
        if (n->kids[i]->t != J_STR || !n->kids[i]->str[0] || strlen(n->kids[i]->str) >= sizeof m.stream_types[0]) E("manifest: bad stream_types item");
        strcpy(m.stream_types[i], n->kids[i]->str);
    }
    m.n_types = n->n;
    *out = m; rc = 0;
done:
    rv2_json_free(root);
    return rc;
}

size_t rv2_manifest_signed_bytes(const rv2_manifest *m, char *buf, size_t cap) {
    int w = snprintf(buf, cap, "rv2-manifest-v1\n%s\n%s\n%s\n", m->device_id, m->device_class, m->certificate_serial);
    size_t n = w < 0 ? cap : (size_t)w;
    for (size_t i = 0; i < m->n_types && n < cap; i++) { w = snprintf(buf + n, cap - n, "%s%s", i ? "," : "", m->stream_types[i]); n += w < 0 ? cap : (size_t)w; }
    if (n < cap) { w = snprintf(buf + n, cap - n, "\n%s\n%s\n%s\n%s\n", m->registry_version, m->issued_by, m->issued_on, m->expires_on); n += w < 0 ? cap : (size_t)w; }
    return n < cap ? n : 0;
}

rv2_reason rv2_manifest_check(const rv2_manifest *m, const rv2_manifest_verifier *v, const char *cert, double today, int *alert) {
    char msg[8192]; double exp;
    rv2_reason r = RV2_OK;
    size_t n = rv2_manifest_signed_bytes(m, msg, sizeof msg);
    if (!n || !v || !v->verify || !v->verify(v->ctx, msg, n, m->signature, m->issued_by)) r = RV2_REJ_MANIFEST_INVALID;
    else if (!cert || strcmp(cert, m->certificate_serial)) r = RV2_REJ_MANIFEST_INVALID;   /* signed for another certificate */
    else if (rv2_date_to_days(m->expires_on, &exp) || today > exp) r = RV2_REJ_MANIFEST_EXPIRED;  /* valid through expires_on */
    if (alert) *alert = r != RV2_OK;
    return r;
}
