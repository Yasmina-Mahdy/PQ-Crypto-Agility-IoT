/*
 * test_lookup.c - tests manifest checks and registry lookups: valid, tampered, unknown signer, expired, withdrawn and deprecated types.
 */
#include "rv2_registry.h"
#include "tm.h"
#include "tu.h"


static double TODAY;

static void to_json(const rv2_manifest *m, char *out, size_t cap, const char *extra) {
    int w = snprintf(out, cap, "{\"device_id\":\"%s\",\"device_class\":\"%s\",\"certificate_serial\":\"%s\",\"stream_types\":[", m->device_id, m->device_class, m->certificate_serial);
    for (size_t i = 0; i < m->n_types; i++) w += snprintf(out + w, cap - (size_t)w, "%s\"%s\"", i ? "," : "", m->stream_types[i]);
    snprintf(out + w, cap - (size_t)w, "],\"registry_version\":\"%s\",\"issued_by\":\"%s\",\"issued_on\":\"%s\",\"expires_on\":\"%s\",\"signature\":\"%s\"%s}",
             m->registry_version, m->issued_by, m->issued_on, m->expires_on, m->signature, extra);
}
static rv2_reason look(const rv2_registry *r, const rv2_manifest *m, const char *type, rv2_initiator who, int *alert, const rv2_entry **e) {
    return rv2_lookup_stream(r, m, m->device_class, type, who, e, alert);
}

int main(void) {
    char err[300]; rv2_date_to_days("2026-10-29", &TODAY);
    rv2_manifest_verifier V = { stub_verify, (void *)KEY };
    rv2_registry cat; rv2_registry_load(CATALOGUE, 0, TODAY, &cat, err, sizeof err);
    int alert; const rv2_entry *e;

    /* ---- manifest session-open checks ---- */
    rv2_manifest ok = mk("bedside-monitor", "SN-1", "device-heartbeat,ecg-waveform-stream", "2027-01-01", KEY);
    CHECK("manifest_valid_accepted", rv2_manifest_check(&ok, &V, "SN-1", TODAY, &alert) == RV2_OK && !alert);
    CHECK("manifest_bad_signature_rejected", ({ rv2_manifest m = ok; m.signature[6] ^= 1; rv2_manifest_check(&m, &V, "SN-1", TODAY, &alert) == RV2_REJ_MANIFEST_INVALID && alert; }));
    CHECK("manifest_signed_by_unknown_key_rejected", ({ rv2_manifest m = mk("bedside-monitor", "SN-1", "device-heartbeat", "2027-01-01", "other-key"); rv2_manifest_check(&m, &V, "SN-1", TODAY, &alert) == RV2_REJ_MANIFEST_INVALID; }));
    CHECK("manifest_tampered_type_list_rejected", ({ rv2_manifest m = ok; strcpy(m.stream_types[m.n_types++], "genomic-sequence-upload"); rv2_manifest_check(&m, &V, "SN-1", TODAY, &alert) == RV2_REJ_MANIFEST_INVALID; }));
    CHECK("manifest_for_another_certificate_rejected", rv2_manifest_check(&ok, &V, "SN-OTHER", TODAY, &alert) == RV2_REJ_MANIFEST_INVALID && alert);
    CHECK("manifest_no_presented_certificate_rejected", rv2_manifest_check(&ok, &V, NULL, TODAY, &alert) == RV2_REJ_MANIFEST_INVALID);
    CHECK("manifest_no_verifier_rejected", rv2_manifest_check(&ok, NULL, "SN-1", TODAY, &alert) == RV2_REJ_MANIFEST_INVALID);
    { double d; rv2_manifest ex = mk("bedside-monitor", "SN-1", "device-heartbeat", "2026-10-28", KEY);
      CHECK("manifest_expired_rejected", rv2_manifest_check(&ex, &V, "SN-1", TODAY, &alert) == RV2_REJ_MANIFEST_EXPIRED && alert);
      rv2_manifest last = mk("bedside-monitor", "SN-1", "device-heartbeat", "2026-10-29", KEY); (void)d;
      CHECK("manifest_valid_through_expiry_day", rv2_manifest_check(&last, &V, "SN-1", TODAY, &alert) == RV2_OK); }
    { char js[8192]; rv2_manifest p;
      to_json(&ok, js, sizeof js, "");
      CHECK("manifest_json_roundtrip_verifies", rv2_manifest_parse(js, &p, err, sizeof err) == 0 && p.n_types == 2 && rv2_manifest_check(&p, &V, "SN-1", TODAY, &alert) == RV2_OK);
      to_json(&ok, js, sizeof js, ",\"horizon\":\"permanent\"");
      CHECK("manifest_with_sensitivity_label_rejected", rv2_manifest_parse(js, &p, err, sizeof err) == -1 && strstr(err, "sensitivity"));
      to_json(&ok, js, sizeof js, ""); char *at = strstr(js, "2027-01-01"); memcpy(at, "2027-13-01", 10);
      CHECK("manifest_bad_date_rejected", rv2_manifest_parse(js, &p, err, sizeof err) == -1);
      to_json(&ok, js, sizeof js, ""); at = strstr(js, "\"signature\""); memcpy(at, "\"sig_nature\"", 12);
      CHECK("manifest_missing_signature_rejected", rv2_manifest_parse(js, &p, err, sizeof err) == -1);
      CHECK("manifest_garbage_rejected", rv2_manifest_parse("[1,2", &p, err, sizeof err) == -1); }

    /* ---- lookup: rejection reasons ---- */
    rv2_manifest hb = mk("room-sensor", "SN-2", "device-heartbeat", "2027-01-01", KEY);
    CHECK("T-9_undefined_type_rejected_with_alert", ({ rv2_manifest m = mk("room-sensor", "SN-2", "device-heartbeat,mystery-stream", "2027-01-01", KEY);
        look(&cat, &m, "mystery-stream", RV2_INIT_DEVICE, &alert, &e) == RV2_REJ_TYPE_UNDEFINED && alert && !e; }));
    CHECK("T-9_undefined_type_not_in_manifest_still_undefined", look(&cat, &hb, "mystery-stream", RV2_INIT_DEVICE, &alert, &e) == RV2_REJ_TYPE_UNDEFINED);
    CHECK("T-19_heartbeat_only_device_declares_ecg_refused", look(&cat, &hb, "ecg-waveform-stream", RV2_INIT_DEVICE, &alert, &e) == RV2_REJ_TYPE_NOT_IN_MANIFEST && alert && !e);
    CHECK("lookup_accepts_allowed_stream", look(&cat, &hb, "device-heartbeat", RV2_INIT_DEVICE, &alert, &e) == RV2_OK && !alert && e && !strcmp(e->stream_type, "device-heartbeat"));
    CHECK("lookup_class_not_allowed", ({ rv2_manifest m = mk("room-sensor", "SN-2", "ecg-waveform-stream", "2027-01-01", KEY);
        look(&cat, &m, "ecg-waveform-stream", RV2_INIT_DEVICE, &alert, &e) == RV2_REJ_TYPE_NOT_ALLOWED_FOR_CLASS && alert; }));
    CHECK("lookup_wrong_initiator_device_opens_server_type", ({ rv2_manifest m = mk("room-sensor", "SN-2", "firmware-image-download", "2027-01-01", KEY);
        look(&cat, &m, "firmware-image-download", RV2_INIT_DEVICE, &alert, &e) == RV2_REJ_WRONG_INITIATOR && alert; }));
    CHECK("lookup_wrong_initiator_server_opens_device_type", look(&cat, &hb, "device-heartbeat", RV2_INIT_SERVER, &alert, &e) == RV2_REJ_WRONG_INITIATOR);
    CHECK("T-20b_server_opens_firmware_download_accepted_without_manifest_entry", look(&cat, &hb, "firmware-image-download", RV2_INIT_SERVER, &alert, &e) == RV2_OK && e);
    CHECK("T-20b_server_opens_undefined_type_rejected", look(&cat, &hb, "mystery-stream", RV2_INIT_SERVER, &alert, &e) == RV2_REJ_TYPE_UNDEFINED && alert);
    CHECK("lookup_server_open_respects_class", ({ rv2_manifest m = mk("room-sensor", "SN-2", "device-heartbeat", "2027-01-01", KEY);
        look(&cat, &m, "drug-library-update", RV2_INIT_SERVER, &alert, &e) == RV2_REJ_TYPE_NOT_ALLOWED_FOR_CLASS; }));
    CHECK("lookup_either_initiator_works_both_sides", ({ rv2_manifest m = mk("room-sensor", "SN-2", "time-sync", "2027-01-01", KEY);
        look(&cat, &m, "time-sync", RV2_INIT_DEVICE, &alert, &e) == RV2_OK && look(&cat, &m, "time-sync", RV2_INIT_SERVER, &alert, &e) == RV2_OK; }));
    CHECK("lookup_star_class_allows_any_device_class", ({ rv2_manifest m = mk("never-heard-of-it", "SN-3", "device-heartbeat", "2027-01-01", KEY);
        look(&cat, &m, "device-heartbeat", RV2_INIT_DEVICE, &alert, &e) == RV2_OK; }));
    CHECK("lookup_null_registry_or_type_is_undefined", rv2_lookup_stream(&cat, &hb, "room-sensor", NULL, RV2_INIT_DEVICE, &e, &alert) == RV2_REJ_TYPE_UNDEFINED);

    /* withdrawn / deprecated via edited registry text */
    { rv2_registry w, d; char *t = tu_replace(CATALOGUE, "\"status\": \"active\"", "\"status\": \"withdrawn\"");
      rv2_registry_parse(t, 0, TODAY, &w, err, sizeof err); free(t);
      rv2_manifest m = mk("bedside-monitor", "SN-4", "ecg-waveform-stream", "2027-01-01", KEY);
      CHECK("lookup_withdrawn_rejected", look(&w, &m, "ecg-waveform-stream", RV2_INIT_DEVICE, &alert, &e) == RV2_REJ_TYPE_WITHDRAWN && alert && !e);
      t = tu_replace(CATALOGUE, "\"status\": \"active\"", "\"status\": \"deprecated\"");
      rv2_registry_parse(t, 0, TODAY, &d, err, sizeof err); free(t);
      CHECK("lookup_deprecated_accepted_with_alert", look(&d, &m, "ecg-waveform-stream", RV2_INIT_DEVICE, &alert, &e) == RV2_OK && alert && e && e->status == RV2_ST_DEPRECATED);
      rv2_registry_free(&w); rv2_registry_free(&d); }

    CHECK("reason_names_are_the_spec_codes", !strcmp(rv2_reason_name(RV2_REJ_TYPE_UNDEFINED), "type_undefined") && !strcmp(rv2_reason_name(RV2_REJ_TYPE_WITHDRAWN), "type_withdrawn") &&
          !strcmp(rv2_reason_name(RV2_REJ_TYPE_NOT_IN_MANIFEST), "type_not_in_manifest") && !strcmp(rv2_reason_name(RV2_REJ_TYPE_NOT_ALLOWED_FOR_CLASS), "type_not_allowed_for_class") &&
          !strcmp(rv2_reason_name(RV2_REJ_WRONG_INITIATOR), "wrong_initiator") && !strcmp(rv2_reason_name(RV2_REJ_MANIFEST_INVALID), "manifest_invalid") &&
          !strcmp(rv2_reason_name(RV2_REJ_MANIFEST_EXPIRED), "manifest_expired"));

    rv2_registry_free(&cat);
    return tu_fail ? 1 : 0;
}
