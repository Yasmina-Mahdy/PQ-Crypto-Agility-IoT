/*
 * der_min.c - a minimal DER reader for X.509 certificates: finds the issuer, subject, public key and signature without a full ASN.1 library.
 */
#include <stdio.h>
#include <string.h>

#include "trust/include/der_min.h"

#define TAG_INTEGER   0x02
#define TAG_BITSTRING 0x03
#define TAG_OID       0x06
#define TAG_SEQUENCE  0x30
#define TAG_SET       0x31
#define TAG_VERSION   0xA0   /* [0] EXPLICIT, present for v2/v3 certs */

int der_read_tlv(const uint8_t *p, const uint8_t *end,
                 uint8_t *tag_out,
                 const uint8_t **content_out, size_t *content_len_out,
                 const uint8_t **next_out)
{
    if (p >= end) return -1;
    uint8_t tag = *p++;
    if (p >= end) return -1;
    size_t len;
    uint8_t first_len = *p++;
    if (first_len & 0x80) {
        size_t n = first_len & 0x7F;
        if (n == 0 || n > sizeof(size_t)) return -1; /* indefinite length, or too big */
        if ((size_t)(end - p) < n) return -1;
        len = 0;
        for (size_t i = 0; i < n; i++) len = (len << 8) | p[i];
        p += n;
    } else {
        len = first_len;
    }
    if ((size_t)(end - p) < len) return -1;
    *tag_out = tag;
    *content_out = p;
    *content_len_out = len;
    *next_out = p + len;
    return 0;
}

/* Reads one TLV that must carry `want_tag`. */
static int read_expect(const uint8_t **p, const uint8_t *end, uint8_t want_tag,
                       const uint8_t **content, size_t *content_len)
{
    uint8_t tag;
    const uint8_t *next;
    if (der_read_tlv(*p, end, &tag, content, content_len, &next) < 0) return -1;
    if (tag != want_tag) return -1;
    *p = next;
    return 0;
}

int der_cert_parts(const uint8_t *der, size_t der_len,
                   const uint8_t **tbs_out, size_t *tbs_len_out,
                   const uint8_t **sig_out, size_t *sig_len_out)
{
    const uint8_t *end = der + der_len;
    uint8_t tag;
    const uint8_t *content, *next;
    size_t content_len;

    /* outer Certificate SEQUENCE — must be the whole buffer */
    if (der_read_tlv(der, end, &tag, &content, &content_len, &next) < 0 || tag != TAG_SEQUENCE)
        return -1;
    if (next != end) return -1;
    const uint8_t *p = content;
    const uint8_t *outer_end = content + content_len;

    /* tbsCertificate — capture the FULL TLV (tag+len+content); that's
     * exactly what got signed. */
    const uint8_t *tbs_start = p;
    if (der_read_tlv(p, outer_end, &tag, &content, &content_len, &next) < 0 || tag != TAG_SEQUENCE)
        return -1;
    *tbs_out = tbs_start;
    *tbs_len_out = (size_t)(next - tbs_start);
    p = next;

    /* signatureAlgorithm SEQUENCE — skip */
    if (read_expect(&p, outer_end, TAG_SEQUENCE, &content, &content_len) < 0) return -1;

    /* signatureValue BIT STRING */
    if (read_expect(&p, outer_end, TAG_BITSTRING, &content, &content_len) < 0) return -1;
    if (content_len < 1) return -1;
    if (content[0] != 0) return -1; /* our sigs are always byte-aligned */
    *sig_out = content + 1;
    *sig_len_out = content_len - 1;
    return (p == outer_end) ? 0 : -1;
}

/* The pieces of a TBSCertificate this module cares about (all aliasing the
 * input). Name fields are the SEQUENCE *content* (a list of RDN SETs). */
typedef struct {
    const uint8_t *serial;   size_t serial_len;
    const uint8_t *validity; size_t validity_len;
    const uint8_t *issuer;  size_t issuer_len;
    const uint8_t *subject; size_t subject_len;
    const uint8_t *spki;    size_t spki_len;
} tbs_view_t;

/* TBSCertificate ::= SEQUENCE { [0] version, serialNumber, signature,
 * issuer, validity, subject, subjectPublicKeyInfo, ... } */
static int tbs_walk(const uint8_t *der, size_t der_len, tbs_view_t *v)
{
    const uint8_t *tbs, *sig;
    size_t tbs_len, sig_len;
    if (der_cert_parts(der, der_len, &tbs, &tbs_len, &sig, &sig_len) < 0) return -1;

    uint8_t tag;
    const uint8_t *content, *next;
    size_t content_len;
    if (der_read_tlv(tbs, tbs + tbs_len, &tag, &content, &content_len, &next) < 0) return -1;

    const uint8_t *p = content;
    const uint8_t *end = content + content_len;

    /* optional [0] version */
    if (p < end && *p == TAG_VERSION) {
        if (der_read_tlv(p, end, &tag, &content, &content_len, &next) < 0) return -1;
        p = next;
    }
    if (read_expect(&p, end, TAG_INTEGER,  &v->serial, &v->serial_len) < 0) return -1;
    if (read_expect(&p, end, TAG_SEQUENCE, &content, &content_len) < 0) return -1; /* signature alg */
    if (read_expect(&p, end, TAG_SEQUENCE, &v->issuer,  &v->issuer_len)  < 0) return -1;
    if (read_expect(&p, end, TAG_SEQUENCE, &v->validity, &v->validity_len) < 0) return -1;
    if (read_expect(&p, end, TAG_SEQUENCE, &v->subject, &v->subject_len) < 0) return -1;
    if (read_expect(&p, end, TAG_SEQUENCE, &v->spki,    &v->spki_len)    < 0) return -1;
    return 0;
}

/* Name ::= SEQUENCE OF RelativeDistinguishedName (SET OF AttributeTypeAndValue) */
static int name_get_cn(const uint8_t *name, size_t name_len, char *out, size_t cap)
{
    static const uint8_t oid_cn[] = { 0x55, 0x04, 0x03 }; /* 2.5.4.3 */
    const uint8_t *p = name, *end = name + name_len;

    while (p < end) {
        const uint8_t *set;
        size_t set_len;
        if (read_expect(&p, end, TAG_SET, &set, &set_len) < 0) return -1;

        const uint8_t *q = set, *set_end = set + set_len;
        while (q < set_end) {
            const uint8_t *atv;
            size_t atv_len;
            if (read_expect(&q, set_end, TAG_SEQUENCE, &atv, &atv_len) < 0) return -1;

            const uint8_t *r = atv, *atv_end = atv + atv_len;
            const uint8_t *oid, *val;
            size_t oid_len, val_len;
            uint8_t val_tag;
            const uint8_t *val_next;
            if (read_expect(&r, atv_end, TAG_OID, &oid, &oid_len) < 0) return -1;
            if (der_read_tlv(r, atv_end, &val_tag, &val, &val_len, &val_next) < 0) return -1;

            if (oid_len == sizeof(oid_cn) && memcmp(oid, oid_cn, sizeof(oid_cn)) == 0) {
                if (val_len + 1 > cap || memchr(val, 0, val_len) != NULL) return -1;
                memcpy(out, val, val_len);
                out[val_len] = '\0';
                return 0;
            }
        }
    }
    return -1;
}

int der_cert_issuer_cn(const uint8_t *der, size_t der_len, char *out, size_t cap)
{
    tbs_view_t v;
    if (!out || cap == 0 || tbs_walk(der, der_len, &v) < 0) return -1;
    return name_get_cn(v.issuer, v.issuer_len, out, cap);
}

int der_cert_subject_cn(const uint8_t *der, size_t der_len, char *out, size_t cap)
{
    tbs_view_t v;
    if (!out || cap == 0 || tbs_walk(der, der_len, &v) < 0) return -1;
    return name_get_cn(v.subject, v.subject_len, out, cap);
}

int der_cert_spki_raw_pk(const uint8_t *der, size_t der_len,
                         const uint8_t **pk_out, size_t *pk_len_out)
{
    tbs_view_t v;
    if (tbs_walk(der, der_len, &v) < 0) return -1;

    /* SubjectPublicKeyInfo ::= SEQUENCE { algorithm SEQUENCE, subjectPublicKey BIT STRING } */
    const uint8_t *p = v.spki, *end = v.spki + v.spki_len;
    const uint8_t *content;
    size_t content_len;
    if (read_expect(&p, end, TAG_SEQUENCE, &content, &content_len) < 0) return -1;
    if (read_expect(&p, end, TAG_BITSTRING, &content, &content_len) < 0) return -1;
    if (p != end || content_len < 1 || content[0] != 0) return -1;
    *pk_out = content + 1;
    *pk_len_out = content_len - 1;
    return 0;
}

/* ── descriptive fields (logging only) ─────────────────────────────────── */

int der_cert_serial(const uint8_t *der, size_t der_len,
                    const uint8_t **serial_out, size_t *serial_len_out)
{
    tbs_view_t v;
    if (tbs_walk(der, der_len, &v) < 0) return -1;
    *serial_out = v.serial;
    *serial_len_out = v.serial_len;
    return 0;
}

typedef struct { int year, mon, day, hour, min, sec; } der_time_t;

/* UTCTime YYMMDDHHMMSSZ / GeneralizedTime YYYYMMDDHHMMSSZ (RFC 5280 4.1.2.5: UTC, seconds, no fractions).
 * Rejects anything else, including impossible dates (month 13, 31 April, 29 February of a non-leap year). */
static int parse_time(uint8_t tag, const uint8_t *t, size_t n, der_time_t *out)
{
    static const int MDAYS[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    size_t year_digits = (tag == 0x17) ? 2 : (tag == 0x18) ? 4 : 0;
    if (!year_digits || n != year_digits + 11 || t[n - 1] != 'Z') return -1;
    for (size_t i = 0; i + 1 < n; i++)
        if (t[i] < '0' || t[i] > '9') return -1;
    int d[14], k = 0;
    for (size_t i = 0; i + 1 < n; i++) d[k++] = t[i] - '0';
    int year = (year_digits == 2) ? d[0] * 10 + d[1] : d[0] * 1000 + d[1] * 100 + d[2] * 10 + d[3];
    if (year_digits == 2) year += (year < 50) ? 2000 : 1900;     /* RFC 5280: YY >= 50 is 19YY */
    const int *r = d + year_digits;
    der_time_t tm = { year, r[0] * 10 + r[1], r[2] * 10 + r[3], r[4] * 10 + r[5], r[6] * 10 + r[7], r[8] * 10 + r[9] };
    int leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    if (tm.mon < 1 || tm.mon > 12 || tm.day < 1 || tm.day > MDAYS[tm.mon - 1] + (tm.mon == 2 && leap) ||
        tm.hour > 23 || tm.min > 59 || tm.sec > 59) return -1;
    *out = tm;
    return 0;
}

/* Seconds since 1970-01-01 00:00:00 UTC (proleptic Gregorian, no leap seconds, like time()). */
static int64_t time_to_epoch(const der_time_t *t)
{
    int64_t y = t->year - (t->mon <= 2);
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    int64_t yoe = y - era * 400;
    int64_t doy = (153 * (t->mon + (t->mon > 2 ? -3 : 9)) + 2) / 5 + t->day - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    int64_t days = era * 146097 + doe - 719468;
    return days * 86400 + t->hour * 3600 + t->min * 60 + t->sec;
}

/* Validity ::= SEQUENCE { notBefore Time, notAfter Time } */
static int read_validity(const uint8_t *der, size_t der_len, der_time_t *nb, der_time_t *na)
{
    tbs_view_t v;
    if (tbs_walk(der, der_len, &v) < 0) return -1;

    const uint8_t *p = v.validity, *end = v.validity + v.validity_len, *next;
    const uint8_t *val;
    size_t val_len;
    uint8_t tag;
    if (der_read_tlv(p, end, &tag, &val, &val_len, &next) < 0 || parse_time(tag, val, val_len, nb) < 0) return -1;
    if (der_read_tlv(next, end, &tag, &val, &val_len, &p) < 0 || parse_time(tag, val, val_len, na) < 0) return -1;
    return (p == end) ? 0 : -1;
}

static int format_time(const der_time_t *t, char *out, size_t cap)
{
    int n_out = snprintf(out, cap, "%04d-%02d-%02d %02d:%02d:%02d UTC",
                         t->year, t->mon, t->day, t->hour, t->min, t->sec);
    return (n_out < 0 || (size_t)n_out >= cap) ? -1 : 0;
}

int der_cert_validity(const uint8_t *der, size_t der_len,
                      char *not_before, size_t nb_cap, char *not_after, size_t na_cap)
{
    der_time_t nb, na;
    if (read_validity(der, der_len, &nb, &na) < 0) return -1;
    return (format_time(&nb, not_before, nb_cap) < 0 || format_time(&na, not_after, na_cap) < 0) ? -1 : 0;
}

int der_cert_validity_epoch(const uint8_t *der, size_t der_len, int64_t *not_before, int64_t *not_after)
{
    der_time_t nb, na;
    if (read_validity(der, der_len, &nb, &na) < 0) return -1;
    *not_before = time_to_epoch(&nb);
    *not_after = time_to_epoch(&na);
    return 0;
}

/* AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL } */
static int algid_oid(const uint8_t *seq_content, size_t len, const uint8_t **oid, size_t *oid_len)
{
    const uint8_t *p = seq_content;
    return read_expect(&p, seq_content + len, TAG_OID, oid, oid_len);
}

int der_cert_sig_alg_consistent(const uint8_t *der, size_t der_len)
{
    const uint8_t *tbs, *sig;
    size_t tbs_len, sig_len;
    if (der_cert_parts(der, der_len, &tbs, &tbs_len, &sig, &sig_len) < 0) return -1;

    /* outer signatureAlgorithm: the whole TLV, right after the TBS */
    const uint8_t *op = tbs + tbs_len, *oend = der + der_len, *o_start = op;
    const uint8_t *content;
    size_t content_len;
    if (read_expect(&op, oend, TAG_SEQUENCE, &content, &content_len) < 0) return -1;
    size_t o_total = (size_t)(op - o_start);

    /* TBSCertificate.signature: the AlgorithmIdentifier after the serial number */
    uint8_t tag;
    const uint8_t *next;
    if (der_read_tlv(tbs, tbs + tbs_len, &tag, &content, &content_len, &next) < 0) return -1;
    const uint8_t *p = content, *end = content + content_len;
    if (p < end && *p == TAG_VERSION) {
        if (der_read_tlv(p, end, &tag, &content, &content_len, &next) < 0) return -1;
        p = next;
    }
    const uint8_t *serial;
    size_t serial_len;
    if (read_expect(&p, end, TAG_INTEGER, &serial, &serial_len) < 0) return -1;
    const uint8_t *i_start = p;
    if (read_expect(&p, end, TAG_SEQUENCE, &content, &content_len) < 0) return -1;
    size_t i_total = (size_t)(p - i_start);

    return (i_total == o_total && memcmp(i_start, o_start, o_total) == 0) ? 0 : -1;
}

int der_cert_sig_oid(const uint8_t *der, size_t der_len,
                     const uint8_t **oid_out, size_t *oid_len_out)
{
    const uint8_t *tbs, *sig;
    size_t tbs_len, sig_len;
    if (der_cert_parts(der, der_len, &tbs, &tbs_len, &sig, &sig_len) < 0) return -1;

    /* outer signatureAlgorithm sits right after the TBS */
    const uint8_t *p = tbs + tbs_len, *end = der + der_len;
    const uint8_t *content;
    size_t content_len;
    if (read_expect(&p, end, TAG_SEQUENCE, &content, &content_len) < 0) return -1;
    return algid_oid(content, content_len, oid_out, oid_len_out);
}

int der_cert_spki_oid(const uint8_t *der, size_t der_len,
                      const uint8_t **oid_out, size_t *oid_len_out)
{
    tbs_view_t v;
    if (tbs_walk(der, der_len, &v) < 0) return -1;
    const uint8_t *p = v.spki, *end = v.spki + v.spki_len;
    const uint8_t *content;
    size_t content_len;
    if (read_expect(&p, end, TAG_SEQUENCE, &content, &content_len) < 0) return -1;
    return algid_oid(content, content_len, oid_out, oid_len_out);
}

int der_oid_to_string(const uint8_t *oid, size_t oid_len, char *out, size_t cap)
{
    if (oid_len == 0 || cap == 0) return -1;
    size_t n = 0;
    int w = snprintf(out, cap, "%u.%u", (unsigned)(oid[0] / 40), (unsigned)(oid[0] % 40));
    if (w < 0 || (size_t)w >= cap) return -1;
    n = (size_t)w;
    uint32_t arc = 0;
    for (size_t i = 1; i < oid_len; i++) {
        arc = (arc << 7) | (oid[i] & 0x7F);
        if (oid[i] & 0x80) continue;
        w = snprintf(out + n, cap - n, ".%lu", (unsigned long)arc);
        if (w < 0 || (size_t)w >= cap - n) return -1;
        n += (size_t)w;
        arc = 0;
    }
    return 0;
}
