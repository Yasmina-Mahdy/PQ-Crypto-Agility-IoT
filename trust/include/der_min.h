#ifndef DER_MIN_H
#define DER_MIN_H

/*
 * der_min.h — minimal ASN.1 DER reader (not a real library).
 *
 * Just enough of RFC 5280 / X.690 to take apart the certificates this project
 * issues (Ed25519 and ML-DSA-65, CN-only subject/issuer) without linking an
 * X.509 library: split a Certificate into TBSCertificate + signatureValue,
 * read the issuer/subject CN, and pull the raw public key out of the
 * SubjectPublicKeyInfo. Shared by server, gateway, ca_tool and client.
 *
 * All returned pointers alias the input buffer. Every function returns 0 on
 * success and -1 on any malformed / unexpected input.
 */

#include <stdint.h>
#include <stddef.h>

/* Reads one TLV at p. On success content_out / content_len_out describe the
 * value bytes and next_out points just past this TLV. Handles definite
 * lengths only (all DER). */
int der_read_tlv(const uint8_t *p, const uint8_t *end,
                 uint8_t *tag_out,
                 const uint8_t **content_out, size_t *content_len_out,
                 const uint8_t **next_out);

/* Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
 * tbs_out covers the FULL tbsCertificate TLV (tag+len+content) — exactly the
 * bytes the CA signed. sig_out is the raw signatureValue (BIT STRING content,
 * unused-bits byte stripped). The outer SEQUENCE must span all of der. */
int der_cert_parts(const uint8_t *der, size_t der_len,
                   const uint8_t **tbs_out, size_t *tbs_len_out,
                   const uint8_t **sig_out, size_t *sig_len_out);

/* Copies the first commonName (2.5.4.3) of the issuer / subject as a
 * NUL-terminated string. Fails if none is present or it doesn't fit in cap. */
int der_cert_issuer_cn(const uint8_t *der, size_t der_len, char *out, size_t cap);
/* Copy the subject common name of a certificate into out. */
int der_cert_subject_cn(const uint8_t *der, size_t der_len, char *out, size_t cap);

/* Raw public key from the SubjectPublicKeyInfo BIT STRING (unused-bits byte
 * stripped) — the same bytes sig_keygen() produces for Ed25519 / ML-DSA-65. */
int der_cert_spki_raw_pk(const uint8_t *der, size_t der_len,
                         const uint8_t **pk_out, size_t *pk_len_out);

/* Descriptive fields, for logging only — nothing security-relevant depends on them. */

/* serialNumber INTEGER content bytes. */
int der_cert_serial(const uint8_t *der, size_t der_len,
                    const uint8_t **serial_out, size_t *serial_len_out);

/* notBefore / notAfter as "YYYY-MM-DD HH:MM:SS UTC" (UTCTime and GeneralizedTime). */
int der_cert_validity(const uint8_t *der, size_t der_len,
                      char *not_before, size_t nb_cap, char *not_after, size_t na_cap);

/* The same two dates as Unix time (seconds since 1970-01-01 UTC). Security-relevant: the certificate
 * check enforces them. Fails on a malformed or impossible date. */
int der_cert_validity_epoch(const uint8_t *der, size_t der_len, int64_t *not_before, int64_t *not_after);

/* OID content bytes of the cert's outer signatureAlgorithm / of the
 * SubjectPublicKeyInfo algorithm. */
int der_cert_sig_oid(const uint8_t *der, size_t der_len,
                     const uint8_t **oid_out, size_t *oid_len_out);
/* Read the public key algorithm identifier of a certificate. */
int der_cert_spki_oid(const uint8_t *der, size_t der_len,
                      const uint8_t **oid_out, size_t *oid_len_out);

/* RFC 5280 4.1.1.2: the outer signatureAlgorithm (which the CA's signature does NOT cover) must be the same
 * AlgorithmIdentifier as the one inside the signed TBSCertificate. Returns 0 if the two encodings are
 * byte-identical, -1 if they differ or the certificate is malformed. */
int der_cert_sig_alg_consistent(const uint8_t *der, size_t der_len);

/* OID content bytes -> dotted decimal ("1.3.101.112"). */
int der_oid_to_string(const uint8_t *oid, size_t oid_len, char *out, size_t cap);

#endif /* DER_MIN_H */
