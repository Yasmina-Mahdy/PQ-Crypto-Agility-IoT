/*
 * rv2_json.c - a small JSON parser for the policy, registry and manifest files.
 */
#include "rv2_json.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_DEPTH 32

typedef struct { const char *s; const char *p; char *err; size_t errlen; } P;

static int fail(P *x, const char *m) {
    if (x->err && x->errlen && !x->err[0]) snprintf(x->err, x->errlen, "json: %s at offset %ld", m, (long)(x->p - x->s));
    return -1;
}
static void ws(P *x) { while (*x->p == ' ' || *x->p == '\t' || *x->p == '\n' || *x->p == '\r') x->p++; }

void rv2_json_free(rv2_jnode *n) {
    if (!n) return;
    for (size_t i = 0; i < n->n; i++) { rv2_json_free(n->kids[i]); if (n->keys) free(n->keys[i]); }
    free(n->kids); free(n->keys); free(n->str); free(n);
}

static int push(rv2_jnode *o, rv2_jnode *kid, char *key) {
    rv2_jnode **k = realloc(o->kids, (o->n + 1) * sizeof *k);
    if (!k) return -1;
    o->kids = k;
    if (o->t == J_OBJ) {
        char **ks = realloc(o->keys, (o->n + 1) * sizeof *ks);
        if (!ks) return -1;
        o->keys = ks; ks[o->n] = key;
    }
    k[o->n++] = kid;
    return 0;
}

static int put_utf8(char **w, unsigned c) {
    if (c < 0x80) *(*w)++ = (char)c;
    else if (c < 0x800) { *(*w)++ = (char)(0xC0 | c >> 6); *(*w)++ = (char)(0x80 | (c & 63)); }
    else { *(*w)++ = (char)(0xE0 | c >> 12); *(*w)++ = (char)(0x80 | ((c >> 6) & 63)); *(*w)++ = (char)(0x80 | (c & 63)); }
    return 0;
}

static char *pstr(P *x) {
    if (*x->p != '"') { fail(x, "expected string"); return NULL; }
    x->p++;
    const char *q = x->p;
    while (*q && *q != '"') q += (*q == '\\' && q[1]) ? 2 : 1;
    if (*q != '"') { fail(x, "unterminated string"); return NULL; }
    char *out = malloc((size_t)(q - x->p) + 1), *w = out;
    if (!out) { fail(x, "out of memory"); return NULL; }
    while (x->p < q) {
        unsigned char c = (unsigned char)*x->p++;
        if (c < 0x20) { free(out); fail(x, "control char in string"); return NULL; }
        if (c != '\\') { *w++ = (char)c; continue; }
        c = (unsigned char)*x->p++;
        switch (c) {
        case '"': case '\\': case '/': *w++ = (char)c; break;
        case 'n': *w++ = '\n'; break; case 't': *w++ = '\t'; break; case 'r': *w++ = '\r'; break;
        case 'b': *w++ = '\b'; break;  case 'f': *w++ = '\f'; break;
        case 'u': {
            unsigned v = 0;
            for (int i = 0; i < 4; i++) {
                char h = x->p[i]; v <<= 4;
                if (h >= '0' && h <= '9') v |= (unsigned)(h - '0');
                else if (h >= 'a' && h <= 'f') v |= (unsigned)(h - 'a' + 10);
                else if (h >= 'A' && h <= 'F') v |= (unsigned)(h - 'A' + 10);
                else { free(out); fail(x, "bad \\u escape"); return NULL; }
            }
            if (v >= 0xD800 && v <= 0xDFFF) { free(out); fail(x, "surrogate escapes unsupported"); return NULL; }
            x->p += 4; put_utf8(&w, v); break;
        }
        default: free(out); fail(x, "bad escape"); return NULL;
        }
    }
    x->p = q + 1; *w = 0;
    return out;
}

static rv2_jnode *pval(P *x, int depth);

static rv2_jnode *pcontainer(P *x, int depth, int obj) {
    char close = obj ? '}' : ']';
    rv2_jnode *n = calloc(1, sizeof *n);
    if (!n) { fail(x, "out of memory"); return NULL; }
    n->t = obj ? J_OBJ : J_ARR;
    x->p++; ws(x);
    if (*x->p == close) { x->p++; return n; }
    for (;;) {
        char *key = NULL;
        ws(x);
        if (obj) {
            key = pstr(x);
            if (!key) goto bad;
            for (size_t i = 0; i < n->n; i++) if (!strcmp(n->keys[i], key)) { free(key); fail(x, "duplicate key"); goto bad; }
            ws(x);
            if (*x->p != ':') { free(key); fail(x, "expected ':'"); goto bad; }
            x->p++;
        }
        rv2_jnode *v = pval(x, depth + 1);
        if (!v) { free(key); goto bad; }
        if (push(n, v, key)) { rv2_json_free(v); free(key); fail(x, "out of memory"); goto bad; }
        ws(x);
        if (*x->p == ',') { x->p++; continue; }
        if (*x->p == close) { x->p++; return n; }
        fail(x, "expected ',' or close bracket");
        goto bad;
    }
bad:
    rv2_json_free(n);
    return NULL;
}

static rv2_jnode *pval(P *x, int depth) {
    ws(x);
    if (depth > MAX_DEPTH) { fail(x, "nesting too deep"); return NULL; }
    if (*x->p == '{') return pcontainer(x, depth, 1);
    if (*x->p == '[') return pcontainer(x, depth, 0);
    rv2_jnode *n = calloc(1, sizeof *n);
    if (!n) { fail(x, "out of memory"); return NULL; }
    if (*x->p == '"') { n->t = J_STR; n->str = pstr(x); if (!n->str) { free(n); return NULL; } return n; }
    if (!strncmp(x->p, "true", 4))  { n->t = J_BOOL; n->b = 1; x->p += 4; return n; }
    if (!strncmp(x->p, "false", 5)) { n->t = J_BOOL; x->p += 5; return n; }
    if (!strncmp(x->p, "null", 4))  { n->t = J_NULL; x->p += 4; return n; }
    if (*x->p == '-' || (*x->p >= '0' && *x->p <= '9')) {
        char *end;
        n->t = J_NUM; n->num = strtod(x->p, &end);
        if (end == x->p || (*x->p == '0' && x->p[1] >= '0' && x->p[1] <= '9')) { free(n); fail(x, "bad number"); return NULL; }
        x->p = end; return n;
    }
    free(n); fail(x, "unexpected character");
    return NULL;
}

rv2_jnode *rv2_json_parse(const char *s, char *err, size_t errlen) {
    P x = { s, s, err, errlen };
    if (err && errlen) err[0] = 0;
    rv2_jnode *n = pval(&x, 0);
    if (!n) return NULL;
    ws(&x);
    if (*x.p) { rv2_json_free(n); fail(&x, "trailing data"); return NULL; }
    return n;
}

const rv2_jnode *rv2_json_get(const rv2_jnode *o, const char *key) {
    if (!o || o->t != J_OBJ) return NULL;
    for (size_t i = 0; i < o->n; i++) if (!strcmp(o->keys[i], key)) return o->kids[i];
    return NULL;
}
