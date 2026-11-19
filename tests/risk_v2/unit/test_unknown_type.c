/* Phase 7: unknown stream type at open (engine pending state + wire description). JEV is never called here: the "labelling"
 * is simulated by reloading a registry file that contains the new entry, exactly what the adapter does after enroll_type.py. */
#include "risk_v2.h"
#include "rv2_wire.h"
#include "tm.h"

typedef struct { int calls; int rc; uint32_t last; } Esc;
static int esc_fn(void *ctx, uint32_t trig) { Esc *e = ctx; e->calls++; e->last = trig; return e->rc; }
typedef struct { rv2_engine *eng; uint64_t sid; rv2_wire w; Esc esc; } Rig;
static uint64_t T;

static void rig(Rig *r, const char *types, int dev_pq, int up_pq, const char *declared) {
    harness_reset(); memset(r, 0, sizeof *r); T = 0;
    r->eng = mk_engine();
    r->sid = open_sess(r->eng, "bedside-monitor", types, declared, dev_pq, up_pq).session_id;
    rv2_wire_init(&r->w, r->eng, r->sid, RV2_PEER_DEVICE, esc_fn, &r->esc);
}
static rv2_wire_verdict feed(Rig *r, const uint8_t *pt, size_t n) {
    uint32_t id; const uint8_t *d; size_t dl;
    return rv2_wire_on_plaintext(&r->w, pt, n, T, &id, &d, &dl);
}
static rv2_wire_desc D(const char *dev, const char *dc, const char *csv, const char *dept) {
    rv2_wire_desc d; char tmp[200]; memset(&d, 0, sizeof d);
    snprintf(d.device, sizeof d.device, "%s", dev); snprintf(d.data_class, sizeof d.data_class, "%s", dc); snprintf(d.department, sizeof d.department, "%s", dept);
    snprintf(tmp, sizeof tmp, "%s", csv);
    char *sp; for (char *t = strtok_r(tmp, ",", &sp); t && d.n_fields < RV2_WIRE_DESC_FIELDS; t = strtok_r(NULL, ",", &sp)) snprintf(d.fields[d.n_fields++], sizeof d.fields[0], "%s", t);
    d.present = 1; return d;
}
static rv2_wire_verdict open_desc(Rig *r, uint32_t id, const char *type) {
    rv2_wire_desc d = D("bedside monitor", "telemetry", "spo2,patient_id,timestamp", "ICU");
    uint8_t b[RV2_WIRE_CTL_MAX]; size_t n = rv2_wire_build_open_desc(b, sizeof b, id, 0, type, &d);
    return n ? feed(r, b, n) : RV2_WIRE_FATAL;
}
/* the agreed signal: OPEN "undefined" proposing `name` (key 1) -- the only thing that parks a stream for labelling */
static rv2_wire_verdict open_undef(Rig *r, uint32_t id, const char *name) {
    rv2_wire_desc d = D("bedside monitor", "telemetry", "spo2,patient_id,timestamp", "ICU");
    uint8_t b[RV2_WIRE_CTL_MAX]; size_t n = rv2_wire_build_open_undefined(b, sizeof b, id, name, &d);
    return n ? feed(r, b, n) : RV2_WIRE_FATAL;
}
static rv2_wire_verdict open_plain(Rig *r, uint32_t id, const char *type) {
    uint8_t b[RV2_WIRE_CTL_MAX]; size_t n = rv2_wire_build_open(b, sizeof b, id, 0, type);
    return n ? feed(r, b, n) : RV2_WIRE_FATAL;
}
static int reply_is(Rig *r, size_t i, int op, uint32_t id, int reason) {
    size_t n; const uint8_t *o = rv2_wire_out_get(&r->w, i, &n); uint32_t sid; const uint8_t *p; size_t pl; rv2_wire_ctl c;
    return o && !rv2_wire_get_record(o, n, &sid, &p, &pl) && sid == 0 && !rv2_wire_ctl_parse(p, pl, &c) && c.op == op && c.id == id && (op != RV2_OP_REFUSE || c.reason == reason);
}
static rv2_wire_verdict data(Rig *r, uint32_t id) {
    uint8_t b[16]; size_t n = rv2_wire_put_record(b, sizeof b, id, (const uint8_t *)"x", 1); return feed(r, b, n);
}

/* catalogue + one new entry, written to path (what enroll_type.py produces) */
static int write_reg(const char *path, const char *name, const char *h, const char *rv, const char *ag, const char *cls) {
    FILE *f = fopen(CATALOGUE, "rb"); if (!f) return -1;
    static char b[1 << 16]; size_t n = fread(b, 1, sizeof b - 1, f); fclose(f); b[n] = 0;
    char *end = strrchr(b, ']'); if (!end) return -1;
    char *q = end; while (q > b && (q[-1] == ' ' || q[-1] == '\n' || q[-1] == '\r')) q--;
    FILE *o = fopen(path, "wb"); if (!o) return -1;
    fwrite(b, 1, (size_t)(q - b), o);
    fprintf(o, ",\n {\"stream_type\":\"%s\",\"version\":1,\"title\":\"t\",\"description\":\"d\",\"data_class\":\"telemetry\",\"horizon\":\"%s\","
               "\"reversibility\":\"%s\",\"aggregation\":\"%s\",\"contains_patient_identifiers\":true,"
               "\"label_rationale\":\"Labelled because JEV said so.\",\"approved_by\":\"JEV v2.1 / Open-Jev-9B\",\"approved_on\":\"2026-10-29\","
               "\"review_by\":\"2027-10-29\",\"allowed_classes\":[\"%s\"],\"initiator\":\"device\",\"standard_ref\":null,"
               "\"indicative_rate\":null,\"indicative_bytes\":null,\"status\":\"active\"}\n", name, h, rv, ag, cls);
    fputs(end, o); fclose(o); return 0;
}
static int reload(Rig *r, const char *path) {
    rv2_event ev[64]; char err[200]; return rv2_reload(r->eng, NULL, path, ev, 64, err, sizeof err);
}
#define DEV_TYPES "device-heartbeat,time-sync"
#define REGF "/tmp/rv2_unknown_type_test.json"

/* scripted scenario used twice for the determinism check */
static void scenario(Rig *r) {
    rig(r, DEV_TYPES, 1, 1, "");
    open_undef(r, 5, "test-unlisted-pq");
    write_reg(REGF, "test-unlisted-pq", "permanent", "irreversible", "recurring", "bedside-monitor"); reload(r, REGF);
    rv2_wire_label_ready(&r->w, 5, T);
    open_undef(r, 6, "another-unknown-thing");
    rv2_wire_label_failed(&r->w, 6, T);
}

int main(void) {
    Rig r; rv2_open_result res; rv2_explanation ex; rv2_wire_ctl c;

    /* ---- codec: CBOR declaration after the type ---- */
    { rv2_wire_desc d = D("bedside monitor", "telemetry", "spo2,patient_id", "ICU"); uint8_t b[RV2_WIRE_CTL_MAX];
      size_t n = rv2_wire_build_open_desc(b, sizeof b, 3, 0, "new-thing", &d);
      CHECK("desc_open_roundtrip", n > 0 && !rv2_wire_ctl_parse(b + 4, n - 4, &c) && c.desc.present && !strcmp(c.type, "new-thing") && !strcmp(c.desc.device, "bedside monitor") &&
            !strcmp(c.desc.data_class, "telemetry") && c.desc.n_fields == 2 && !strcmp(c.desc.fields[1], "patient_id") && !strcmp(c.desc.department, "ICU") && !c.desc.has_direction);
      CHECK("desc_wire_layout_is_desc_len_then_cbor_map", n > 20 + 3 && b[20] + (b[21] << 8) == (int)(n - 22) && b[22] == 0xA4 && b[23] == 0x01 && b[24] == 0x69);
      CHECK("desc_v1_open_without_description_has_present_0", rv2_wire_build_open(b, sizeof b, 3, 0, "new-thing") && !rv2_wire_ctl_parse(b + 4, 7 + 9, &c) && !c.desc.present);
      size_t full = rv2_wire_build_open_desc(b, sizeof b, 3, 0, "new-thing", &d);
      CHECK("desc_trailing_byte_rejected", rv2_wire_ctl_parse(b + 4, full - 4 + 1, &c) == -1);
      CHECK("desc_truncated_rejected", rv2_wire_ctl_parse(b + 4, full - 4 - 1, &c) == -1 && rv2_wire_ctl_parse(b + 4, 7 + 9 + 1, &c) == -1);
      { uint8_t m[RV2_WIRE_CTL_MAX]; memcpy(m, b, full); m[40] = ';';   /* inside the device string */
        CHECK("desc_bad_charset_rejected", rv2_wire_ctl_parse(m + 4, full - 4, &c) == -1);
        memcpy(m, b, full); m[25] = 'x';                                  /* key 1 no longer equals the OPEN type */
        CHECK("desc_stream_type_must_equal_open_type", rv2_wire_ctl_parse(m + 4, full - 4, &c) == -1);
        memcpy(m, b, full); m[22] = 0xBF;                                 /* indefinite-length map */
        CHECK("desc_indefinite_length_rejected", rv2_wire_ctl_parse(m + 4, full - 4, &c) == -1);
        memcpy(m, b, full); m[20] = 0; m[21] = 0;
        CHECK("desc_len_zero_rejected", rv2_wire_ctl_parse(m + 4, full - 4, &c) == -1);
        memcpy(m, b, full); m[20] = 0x01; m[21] = 0x02;                    /* 513: over the cap and not the real length */
        CHECK("desc_len_over_cap_rejected", rv2_wire_ctl_parse(m + 4, full - 4, &c) == -1); }
      rv2_wire_desc bad = d; bad.n_fields = 0; CHECK("desc_zero_fields_rejected_by_builder", rv2_wire_build_open_desc(b, sizeof b, 3, 0, "x", &bad) == 0);
      bad = d; snprintf(bad.fields[0], sizeof bad.fields[0], "a;b"); CHECK("desc_builder_rejects_injection_characters", rv2_wire_build_open_desc(b, sizeof b, 3, 0, "x", &bad) == 0);
      bad = d; snprintf(bad.fields[0], sizeof bad.fields[0], "mdc:4294967296"); CHECK("desc_builder_rejects_code_over_uint32", rv2_wire_build_open_desc(b, sizeof b, 3, 0, "x", &bad) == 0);
      bad = d; bad.has_direction = 1; bad.direction = 2; CHECK("desc_builder_rejects_direction_2", rv2_wire_build_open_desc(b, sizeof b, 3, 0, "x", &bad) == 0);
      bad = d; bad.n_fields = RV2_WIRE_DESC_FIELDS; for (size_t i = 0; i < RV2_WIRE_DESC_FIELDS; i++) memset(bad.fields[i], 'a', 40);
      { char longtype[RV2_WIRE_MAX_TYPE + 1]; memset(longtype, 'a', RV2_WIRE_MAX_TYPE); longtype[RV2_WIRE_MAX_TYPE] = 0; memset(bad.device, 'a', 40); memset(bad.department, 'a', 40);
        n = rv2_wire_build_open_desc(b, sizeof b, 3, 0, longtype, &bad);
        CHECK("desc_largest_legal_declaration_fits_under_the_cap", n > 0 && n - 4 - 7 - RV2_WIRE_MAX_TYPE - 2 <= RV2_WIRE_DESC_MAX && !rv2_wire_ctl_parse(b + 4, n - 4, &c) && c.desc.n_fields == 8); }
      { rv2_wire_desc k = d; k.has_direction = 1; k.direction = 0; k.has_kind = 1; k.kind = 1; k.has_retention = 1; k.retention = 2;
        n = rv2_wire_build_open_desc(b, sizeof b, 3, 0, "new-thing", &k);
        CHECK("desc_keys_5_6_7_roundtrip_through_builder_and_decoder", n > 0 && !rv2_wire_ctl_parse(b + 4, n - 4, &c) && c.desc.has_direction && c.desc.direction == 0 && c.desc.kind == 1 &&
              c.desc.retention == 2 && !strcmp(c.desc.data_class, "event"));
        k.kind = 4; CHECK("desc_builder_rejects_kind_4", rv2_wire_build_open_desc(b, sizeof b, 3, 0, "x", &k) == 0);
        k.kind = 1; k.retention = -1; CHECK("desc_builder_rejects_retention_minus_1", rv2_wire_build_open_desc(b, sizeof b, 3, 0, "x", &k) == 0); }
      CHECK("desc_proto_version_is_2", RV2_WIRE_PROTO_VERSION == 2); }
    { rv2_wire_desc d = D("mdc:19384", "telemetry", "mdc:16770,patient_id", "ICU"); uint8_t b[RV2_WIRE_CTL_MAX]; d.has_direction = 1; d.direction = 1;
      size_t n = rv2_wire_build_open_desc(b, sizeof b, 3, 0, "new-thing", &d);
      CHECK("desc_codes_travel_as_uint_and_come_back_as_mdc_tokens", n > 0 && !rv2_wire_ctl_parse(b + 4, n - 4, &c) && !strcmp(c.desc.device, "mdc:19384") && !strcmp(c.desc.fields[0], "mdc:16770") &&
            !strcmp(c.desc.fields[1], "patient_id") && c.desc.has_direction && c.desc.direction == 1);
      CHECK("desc_code_uses_the_shortest_cbor_integer", b[35] == 0x19 && b[36] == 0x4B && b[37] == 0xB8);   /* 19384 = 0x4BB8, 3 bytes */
      /* hand-built tails: [desc_len 2 LE][CBOR]; "t" is the stream type */
      static const uint8_t okc[] = { 0xA4, 0x01, 0x61, 't', 0x02, 0x61, 'd', 0x03, 0x81, 0x61, 'f', 0x04, 0x61, 'i' };
      uint8_t t[RV2_WIRE_CTL_MAX], m[64]; size_t base = rv2_wire_build_open(t, sizeof t, 3, 0, "t");
      #define TAIL(arr, len) (memcpy(t + base + 2, (arr), (len)), t[base] = (uint8_t)(len), t[base + 1] = 0, rv2_wire_ctl_parse(t + 4, base - 4 + 2 + (len), &c))
      CHECK("cbor_minimal_valid_declaration_parses", TAIL(okc, sizeof okc) == 0 && c.desc.present && !strcmp(c.desc.department, "i"));
      m[0] = okc[0]; m[1] = 0x18; m[2] = 0x01; memcpy(m + 3, okc + 2, sizeof okc - 2);   /* key 1 written as 0x18 0x01: not the shortest form; the tail is one byte longer */
      CHECK("cbor_non_shortest_integer_rejected", TAIL(m, sizeof okc + 1) == -1);
      { uint8_t u[20]; memcpy(u, okc, sizeof okc); u[0] = 0xA5; u[sizeof okc] = 0x08; u[sizeof okc + 1] = 0x00;
        CHECK("cbor_unknown_key_rejected", TAIL(u, sizeof okc + 2) == -1); }
      /* P1-4: optional keys 5 direction, 6 kind, 7 retention (ascending, each at most once) */
      { uint8_t u[24]; memcpy(u, okc, sizeof okc); u[0] = 0xA5; u[sizeof okc] = 0x06; u[sizeof okc + 1] = 0x02;
        CHECK("cbor_key6_kind_bulk_upload_parses_and_sets_the_data_class", TAIL(u, sizeof okc + 2) == 0 && c.desc.has_kind && c.desc.kind == 2 && !strcmp(c.desc.data_class, "log") && !c.desc.has_direction); }
      { uint8_t u[24]; memcpy(u, okc, sizeof okc); u[0] = 0xA5; u[sizeof okc] = 0x07; u[sizeof okc + 1] = 0x03;
        CHECK("cbor_key7_retention_permanent_parses_without_key6", TAIL(u, sizeof okc + 2) == 0 && c.desc.has_retention && c.desc.retention == 3 && !c.desc.has_kind && !strcmp(c.desc.data_class, "telemetry")); }
      { uint8_t u[28]; memcpy(u, okc, sizeof okc); u[0] = 0xA7; size_t o = sizeof okc;
        u[o++] = 0x05; u[o++] = 0x01; u[o++] = 0x06; u[o++] = 0x03; u[o++] = 0x07; u[o++] = 0x01;
        CHECK("cbor_all_three_optional_keys_parse", TAIL(u, o) == 0 && c.desc.direction == 1 && c.desc.kind == 3 && c.desc.retention == 1 && !strcmp(c.desc.data_class, "config")); }
      { uint8_t u[28]; memcpy(u, okc, sizeof okc); u[0] = 0xA6; size_t o = sizeof okc;
        u[o++] = 0x07; u[o++] = 0x01; u[o++] = 0x06; u[o++] = 0x01;
        CHECK("cbor_keys_out_of_order_rejected", TAIL(u, o) == -1); }
      { uint8_t u[28]; memcpy(u, okc, sizeof okc); u[0] = 0xA6; size_t o = sizeof okc;
        u[o++] = 0x06; u[o++] = 0x01; u[o++] = 0x06; u[o++] = 0x01;
        CHECK("cbor_repeated_key6_rejected", TAIL(u, o) == -1); }
      { uint8_t u[24]; memcpy(u, okc, sizeof okc); u[0] = 0xA5; u[sizeof okc] = 0x06; u[sizeof okc + 1] = 0x04;
        CHECK("cbor_kind_4_rejected", TAIL(u, sizeof okc + 2) == -1); }
      { uint8_t u[24]; memcpy(u, okc, sizeof okc); u[0] = 0xA5; u[sizeof okc] = 0x07; u[sizeof okc + 1] = 0x04;
        CHECK("cbor_retention_4_rejected", TAIL(u, sizeof okc + 2) == -1); }
      { uint8_t u[24]; memcpy(u, okc, sizeof okc); u[0] = 0xA5; u[sizeof okc] = 0x06; u[sizeof okc + 1] = 0x18; u[sizeof okc + 2] = 0x01;   /* 1 written as 0x18 0x01 */
        CHECK("cbor_kind_not_shortest_integer_rejected", TAIL(u, sizeof okc + 3) == -1); }
      { uint8_t u[24]; memcpy(u, okc, sizeof okc); u[0] = 0xA5; u[sizeof okc] = 0x06; u[sizeof okc + 1] = 0x61;
        CHECK("cbor_kind_as_text_rejected", TAIL(u, sizeof okc + 2) == -1); }
      { uint8_t u[24]; memcpy(u, okc, sizeof okc); u[0] = 0xA6; size_t o = sizeof okc; u[o++] = 0x05; u[o++] = 0x00;
        CHECK("cbor_map_count_larger_than_the_content_rejected", TAIL(u, o) == -1); }
      { uint8_t u[20]; memcpy(u, okc, sizeof okc); u[11] = 0x02;                       /* key 4 replaced by key 2: repeated and out of order */
        CHECK("cbor_repeated_key_rejected", TAIL(u, sizeof okc) == -1); }
      { uint8_t u[20]; memcpy(u, okc, 9); u[9] = 0xF9; u[10] = 0x3C; u[11] = 0x00; u[12] = 0x04; u[13] = 0x61; u[14] = 'i';   /* a float in the fields array */
        CHECK("cbor_float_rejected", TAIL(u, 15) == -1); }
      { uint8_t u[20]; memcpy(u, okc, sizeof okc); u[0] = 0xA3;
        CHECK("cbor_missing_required_key_rejected", TAIL(u, sizeof okc) == -1); }
      { uint8_t u[20]; memcpy(u, okc, sizeof okc); u[3] = 'T';
        CHECK("cbor_type_mismatch_rejected", TAIL(u, sizeof okc) == -1); }
      #undef TAIL
    }

    /* ---- the reserved type "undefined": codec ---- */
    { rv2_wire_desc d = D("bedside monitor", "telemetry", "spo2,patient_id", "ICU"); uint8_t b[RV2_WIRE_CTL_MAX];
      size_t n = rv2_wire_build_open_undefined(b, sizeof b, 3, "new-thing", &d);
      CHECK("undefined_open_carries_the_reserved_type_on_the_wire", n > 0 && b[10] == 9 && !memcmp(b + 11, RV2_WIRE_UNDEFINED_TYPE, 9));
      CHECK("undefined_open_parses_to_the_proposed_name", !rv2_wire_ctl_parse(b + 4, n - 4, &c) && c.declared_undefined && !strcmp(c.type, "new-thing") && c.desc.present);
      n = rv2_wire_build_open_desc(b, sizeof b, 3, 0, "new-thing", &d);
      CHECK("named_open_is_not_declared_undefined", n > 0 && !rv2_wire_ctl_parse(b + 4, n - 4, &c) && !c.declared_undefined);
      CHECK("undefined_builder_refuses_to_propose_undefined", rv2_wire_build_open_undefined(b, sizeof b, 3, RV2_WIRE_UNDEFINED_TYPE, &d) == 0);
      CHECK("undefined_builder_refuses_a_server_stream_id", rv2_wire_build_open_undefined(b, sizeof b, RV2_STREAM_SERVER_BIT | 3, "new-thing", &d) == 0);
      CHECK("undefined_builder_refuses_a_bad_name", rv2_wire_build_open_undefined(b, sizeof b, 3, "Bad Name", &d) == 0);
      n = rv2_wire_build_open(b, sizeof b, 3, 0, RV2_WIRE_UNDEFINED_TYPE);
      CHECK("undefined_without_a_declaration_is_malformed", n > 0 && rv2_wire_ctl_parse(b + 4, n - 4, &c) == -1);
      n = rv2_wire_build_open_desc(b, sizeof b, 3, 0, RV2_WIRE_UNDEFINED_TYPE, &d);   /* key 1 = "undefined" */
      CHECK("undefined_proposing_undefined_is_malformed", n > 0 && rv2_wire_ctl_parse(b + 4, n - 4, &c) == -1); }

    /* ---- a known type that carries a declaration: the registry decides, the declaration is ignored ---- */
    rig(&r, DEV_TYPES, 1, 1, "");
    { rv2_wire_verdict v = open_desc(&r, 7, "device-heartbeat");
      CHECK("known_type_with_declaration_is_decided_by_the_registry_and_not_parked", v == RV2_WIRE_CONSUMED && rv2_wire_pending_count(&r.w) == 0 && reply_is(&r, 0, RV2_OP_ACCEPT, 7, 0)); }

    /* ---- an unknown NAME, even with a declaration, is refused: only "undefined" triggers labelling ---- */
    rig(&r, DEV_TYPES, 1, 1, "");
    open_desc(&r, 5, "test-unlisted-pq");
    CHECK("unknown_name_with_declaration_is_refused_without_labelling", reply_is(&r, 0, RV2_OP_REFUSE, 5, RV2_WR_TYPE_UNDEFINED) && rv2_wire_pending_count(&r.w) == 0);
    rv2_wire_out_clear(&r.w);
    open_plain(&r, 6, RV2_WIRE_UNDEFINED_TYPE);
    CHECK("undefined_without_declaration_is_refused_malformed", reply_is(&r, 0, RV2_OP_REFUSE, 6, RV2_WR_MALFORMED) && rv2_wire_pending_count(&r.w) == 0);
    rv2_engine_destroy(r.eng);

    /* ---- "undefined" proposing a name the registry already knows: rho decides at once, no labelling ---- */
    rig(&r, DEV_TYPES, 1, 1, "");
    open_undef(&r, 5, "ecg-waveform-stream");   /* known, PQ, not in this device's manifest */
    { rv2_mode m; rv2_session_mode(r.eng, r.sid, &m);
      CHECK("undefined_with_a_known_name_is_decided_by_rho_without_jev", rv2_wire_pending_count(&r.w) == 0 && r.esc.calls == 1 && reply_is(&r, 0, RV2_OP_ACCEPT, 5, 0) && m == RV2_MODE_PQ);
      CHECK("undefined_with_a_known_name_raises_the_unlisted_alert", strstr(g_log, "unlisted_type_enrolled") != NULL); }
    rv2_engine_destroy(r.eng);

    /* ---- "undefined" proposing an unknown name: parked, nothing flows ---- */
    rig(&r, DEV_TYPES, 1, 1, "");
    { uint64_t a0 = rv2_alert_count(r.eng);
      rv2_wire_verdict v = open_undef(&r, 5, "test-unlisted-pq");
      CHECK("undefined_unknown_name_is_parked_not_refused", v == RV2_WIRE_CONSUMED && rv2_wire_out_count(&r.w) == 0 && rv2_wire_pending_count(&r.w) == 1);
      rv2_wire_pending *p = rv2_wire_pending_get(&r.w, 0);
      CHECK("parked_stream_exposes_the_proposed_name_and_facts_for_the_labeller", p && p->id == 5 && !strcmp(p->type, "test-unlisted-pq") && !strcmp(p->desc.department, "ICU") && !strcmp(p->device_class, "bedside-monitor") && !p->submitted);
      CHECK("no_data_flows_before_the_label", data(&r, 5) == RV2_WIRE_DROP && !rv2_wire_stream_open(&r.w, 5) && rv2_stream_data_allowed(r.eng, r.sid, 5) == -1);
      CHECK("pending_raises_an_alert", rv2_alert_count(r.eng) == a0 + 1);
      CHECK("pending_does_not_escalate_or_change_session_mode", r.esc.calls == 0);
      rv2_mode m; rv2_session_mode(r.eng, r.sid, &m); CHECK("session_still_classical_while_parked", m == RV2_MODE_CLASSICAL);
      CHECK("engine_is_still_pure_log_has_pending_line", strstr(g_log, "ev=stream_pending") && strstr(g_log, "type=test-unlisted-pq")); }

    /* ---- label ready, PQ entry: rho decides, escalation, then ACCEPT ---- */
    { write_reg(REGF, "test-unlisted-pq", "permanent", "irreversible", "recurring", "bedside-monitor");
      CHECK("reload_with_new_entry_succeeds", reload(&r, REGF) >= 0);
      CHECK("label_ready_returns_ok", rv2_wire_label_ready(&r.w, 5, T) == 0);
      CHECK("pq_label_escalates_exactly_once_then_accepts", r.esc.calls == 1 && r.esc.last == 5 && reply_is(&r, 0, RV2_OP_ACCEPT, 5, 0) && rv2_wire_stream_open(&r.w, 5));
      rv2_mode m; rv2_session_mode(r.eng, r.sid, &m); CHECK("session_is_pq_after_pq_label", m == RV2_MODE_PQ);
      CHECK("data_flows_after_decision", data(&r, 5) == RV2_WIRE_DELIVER);
      CHECK("pending_cleared_after_ready", rv2_wire_pending_count(&r.w) == 0);
      CHECK("explanation_shows_rho_decided", !rv2_query_stream(r.eng, r.sid, 5, &ex) && !ex.undecided && ex.stream_mode == RV2_MODE_PQ && ex.eval.rho >= 1.0 && !strcmp(ex.reason, "label_ready")); }
    rv2_engine_destroy(r.eng);

    /* ---- label ready, Classical entry: accepted classical, no escalation ---- */
    rig(&r, DEV_TYPES, 1, 1, "");
    open_undef(&r, 5, "test-unlisted-classical");
    write_reg(REGF, "test-unlisted-classical", "ephemeral", "recoverable", "one-off", "bedside-monitor"); reload(&r, REGF);
    rv2_wire_label_ready(&r.w, 5, T);
    { rv2_mode m; rv2_session_mode(r.eng, r.sid, &m);
      CHECK("classical_label_is_accepted_without_escalation", r.esc.calls == 0 && reply_is(&r, 0, RV2_OP_ACCEPT, 5, 0) && m == RV2_MODE_CLASSICAL && rv2_wire_stream_open(&r.w, 5));
      CHECK("classical_label_explanation", !rv2_query_stream(r.eng, r.sid, 5, &ex) && ex.stream_mode == RV2_MODE_CLASSICAL && ex.eval.rho < 1.0); }
    rv2_engine_destroy(r.eng);

    /* ---- mode never lowered: PQ session stays PQ when a Classical-labelled stream joins ---- */
    rig(&r, "device-heartbeat,ecg-waveform-stream", 1, 1, "ecg-waveform-stream");
    { rv2_mode m; rv2_session_mode(r.eng, r.sid, &m); CHECK("precondition_session_starts_pq", m == RV2_MODE_PQ);
      open_undef(&r, 9, "test-unlisted-classical");
      write_reg(REGF, "test-unlisted-classical", "ephemeral", "recoverable", "one-off", "bedside-monitor"); reload(&r, REGF);
      rv2_wire_label_ready(&r.w, 9, T); rv2_close_stream(r.eng, r.sid, 9);
      rv2_session_mode(r.eng, r.sid, &m); CHECK("classical_label_never_lowers_a_pq_session", m == RV2_MODE_PQ); }
    rv2_engine_destroy(r.eng);

    /* ---- JEV answered but the label is unusable: refused, never established, never Classical ---- */
    rig(&r, DEV_TYPES, 1, 1, "");
    open_undef(&r, 5, "never-labelled-thing");
    rv2_wire_label_failed(&r.w, 5, T);
    { rv2_mode m; rv2_session_mode(r.eng, r.sid, &m);
      CHECK("label_failed_refuses_the_stream", reply_is(&r, 0, RV2_OP_REFUSE, 5, RV2_WR_LABEL_FAILED) && !rv2_wire_stream_open(&r.w, 5) && rv2_wire_pending_count(&r.w) == 0);
      CHECK("label_failed_does_not_escalate_or_keep_an_engine_stream", r.esc.calls == 0 && m == RV2_MODE_CLASSICAL && rv2_stream_data_allowed(r.eng, r.sid, 5) == -1);
      CHECK("label_failed_reason_name", !strcmp(rv2_wire_reason_name(RV2_WR_LABEL_FAILED), "label_failed") && !strcmp(rv2_wire_reason_name(RV2_WR_LABEL_UNAVAILABLE), "label_unavailable")); }
    rv2_engine_destroy(r.eng);

    /* ---- JEV down: the stream stays parked (no data) and the request is queued for a retry ---- */
    rig(&r, DEV_TYPES, 1, 1, "");
    T = 100; open_undef(&r, 5, "never-labelled-thing");
    rv2_wire_pending_get(&r.w, 0)->submitted = 1;
    CHECK("retry_keeps_the_stream_parked", rv2_wire_label_retry(&r.w, 5, 5100) == 0 && rv2_wire_pending_count(&r.w) == 1 && rv2_wire_out_count(&r.w) == 0);
    { rv2_wire_pending *p = rv2_wire_pending_get(&r.w, 0);
      CHECK("retry_requeues_with_a_time", p && !p->submitted && p->retry_at_ms == 5100 && p->attempts == 1); }
    CHECK("no_data_while_jev_is_down", data(&r, 5) == RV2_WIRE_DROP && r.esc.calls == 0);
    T = 100 + 3600000; rv2_wire_poll(&r.w, T);
    CHECK("default_waits_for_jev_without_a_deadline", RV2_WIRE_LABEL_TIMEOUT_MS == 0 && rv2_wire_pending_count(&r.w) == 1 && rv2_wire_out_count(&r.w) == 0);
    write_reg(REGF, "never-labelled-thing", "permanent", "irreversible", "recurring", "bedside-monitor"); reload(&r, REGF);
    rv2_wire_label_ready(&r.w, 5, T);
    CHECK("jev_back_up_label_then_rho_decides", reply_is(&r, 0, RV2_OP_ACCEPT, 5, 0) && r.esc.calls == 1 && rv2_wire_stream_open(&r.w, 5));
    CHECK("retry_of_an_unknown_stream_is_an_error", rv2_wire_label_retry(&r.w, 99, 0) == -1);
    rv2_engine_destroy(r.eng);

    rig(&r, DEV_TYPES, 1, 1, "");
    rv2_wire_set_timeouts(&r.w, RV2_WIRE_HELD_TIMEOUT_MS, 20000);
    T = 100; open_undef(&r, 5, "never-labelled-thing");
    T = 100 + 19999; rv2_wire_poll(&r.w, T);
    CHECK("no_timeout_before_the_label_deadline", rv2_wire_pending_count(&r.w) == 1 && rv2_wire_out_count(&r.w) == 0);
    T = 100 + 20000; rv2_wire_poll(&r.w, T);
    CHECK("optional_label_timeout_refuses_label_unavailable", rv2_wire_pending_count(&r.w) == 0 && reply_is(&r, 0, RV2_OP_REFUSE, 5, RV2_WR_LABEL_UNAVAILABLE) && r.esc.calls == 0);
    rv2_engine_destroy(r.eng);

    /* ---- refusals that must stay refusals ---- */
    rig(&r, DEV_TYPES, 1, 1, "");
    open_plain(&r, 5, "never-labelled-thing");
    CHECK("unknown_without_description_is_still_refused", reply_is(&r, 0, RV2_OP_REFUSE, 5, RV2_WR_TYPE_UNDEFINED) && rv2_wire_pending_count(&r.w) == 0);
    rv2_wire_out_clear(&r.w);
    open_desc(&r, 6, "ecg-waveform-stream");
    CHECK("known_type_not_in_manifest_is_refused_even_with_a_description", reply_is(&r, 0, RV2_OP_REFUSE, 6, RV2_WR_NOT_IN_MANIFEST) && rv2_wire_pending_count(&r.w) == 0);
    rv2_engine_destroy(r.eng);

    rig(&r, DEV_TYPES, 1, 1, "");
    rv2_wire_init(&r.w, r.eng, r.sid, RV2_PEER_SERVER, esc_fn, &r.esc);   /* the peer is a server, not a device */
    open_undef(&r, 5, "test-unlisted-pq");
    CHECK("server_peer_cannot_open_undefined", rv2_wire_pending_count(&r.w) == 0 && rv2_wire_out_count(&r.w) == 1);
    rv2_engine_destroy(r.eng);

    { rv2_engine *e = mk_engine(); uint64_t sid = open_sess(e, "bedside-monitor", DEV_TYPES, "", 1, 1).session_id;
      rv2_open_stream_ex(e, sid, 5, "test-unlisted-pq", RV2_INIT_SERVER, 1, &res);
      CHECK("server_opened_unknown_type_is_never_parked", res.action == RV2_ACT_REFUSE && res.reason == RV2_REJ_TYPE_UNDEFINED);
      rv2_open_stream_ex(e, sid, 6, "test-unlisted-pq", RV2_INIT_DEVICE, 0, &res);
      CHECK("allow_pending_zero_keeps_phase5_behaviour", res.action == RV2_ACT_REFUSE && res.reason == RV2_REJ_TYPE_UNDEFINED);
      CHECK("resolve_without_a_parked_stream_is_an_error", rv2_resolve_pending(e, sid, 6, &res) == -1 && res.action == RV2_ACT_REFUSE);
      CHECK("fail_without_a_parked_stream_is_an_error", rv2_fail_pending(e, sid, 6, &res) == -1);
      rv2_open_stream_ex(e, sid, 7, "test-unlisted-pq", RV2_INIT_DEVICE, 1, &res);
      CHECK("resolve_while_still_unknown_keeps_it_parked", res.action == RV2_ACT_PENDING_LABEL && rv2_resolve_pending(e, sid, 7, &res) == -2 && rv2_fail_pending(e, sid, 7, &res) == 0);
      CHECK("fail_twice_is_an_error", rv2_fail_pending(e, sid, 7, &res) == -1);
      rv2_open_stream_ex(e, sid, 8, "device-heartbeat", RV2_INIT_DEVICE, RV2_PENDING_DECLARED_UNDEFINED, &res);
      CHECK("declared_undefined_parks_even_a_known_type", res.action == RV2_ACT_PENDING_LABEL && rv2_resolve_pending(e, sid, 8, &res) == 0 && res.action == RV2_ACT_NONE);
      char cls[40]; CHECK("device_class_accessor", rv2_session_device_class(e, sid, cls, sizeof cls) == 0 && !strcmp(cls, "bedside-monitor") && rv2_session_device_class(e, sid, cls, 3) == -1);
      rv2_engine_destroy(e); }

    /* ---- new entry whose allowed_classes excludes the device: refused, never silently allowed ---- */
    rig(&r, DEV_TYPES, 1, 1, "");
    open_undef(&r, 5, "test-unlisted-pq");
    write_reg(REGF, "test-unlisted-pq", "permanent", "irreversible", "recurring", "some-other-class"); reload(&r, REGF);
    rv2_wire_label_ready(&r.w, 5, T);
    CHECK("enrolled_entry_for_another_class_is_refused", reply_is(&r, 0, RV2_OP_REFUSE, 5, RV2_WR_NOT_ALLOWED_FOR_CLASS) && !rv2_wire_stream_open(&r.w, 5));
    rv2_engine_destroy(r.eng);

    /* ---- second session: type now known, JEV not called again ---- */
    rig(&r, DEV_TYPES, 1, 1, "");
    open_undef(&r, 5, "test-unlisted-pq");
    write_reg(REGF, "test-unlisted-pq", "permanent", "irreversible", "recurring", "bedside-monitor"); reload(&r, REGF); rv2_wire_label_ready(&r.w, 5, T);
    { uint64_t sid2 = open_sess(r.eng, "bedside-monitor", DEV_TYPES, "", 1, 1).session_id; rv2_wire w2; Esc e2 = {0, 0, 0}; uint32_t id; const uint8_t *dd; size_t dl;
      rv2_wire_init(&w2, r.eng, sid2, RV2_PEER_DEVICE, esc_fn, &e2);
      rv2_wire_desc d = D("bedside monitor", "telemetry", "spo2,patient_id", "ICU"); uint8_t b[RV2_WIRE_CTL_MAX]; size_t n = rv2_wire_build_open_desc(b, sizeof b, 5, 0, "test-unlisted-pq", &d);
      rv2_wire_on_plaintext(&w2, b, n, T, &id, &dd, &dl);
      CHECK("second_session_named_open_is_refused_until_the_manifest_is_reissued", rv2_wire_pending_count(&w2) == 0 && rv2_wire_out_count(&w2) == 1);
      { uint8_t u[RV2_WIRE_CTL_MAX]; size_t un = rv2_wire_build_open_undefined(u, sizeof u, 7, "test-unlisted-pq", &d);
        rv2_wire_on_plaintext(&w2, u, un, T, &id, &dd, &dl);
        CHECK("second_session_undefined_is_decided_by_rho_without_jev", rv2_wire_pending_count(&w2) == 0 && rv2_wire_stream_open(&w2, 7)); }
      uint64_t sid3 = open_sess(r.eng, "bedside-monitor", DEV_TYPES ",test-unlisted-pq", "", 1, 1).session_id; rv2_wire w3; Esc e3 = {0, 0, 0};
      rv2_wire_init(&w3, r.eng, sid3, RV2_PEER_DEVICE, esc_fn, &e3);
      rv2_wire_on_plaintext(&w3, b, n, T, &id, &dd, &dl);
      CHECK("reissued_manifest_session_is_decided_directly_without_labelling", rv2_wire_pending_count(&w3) == 0 && rv2_wire_stream_open(&w3, 5) && !strstr(g_log, "sess=3 stream=5 type=test-unlisted-pq ev=stream_pending")); }
    rv2_engine_destroy(r.eng);

    /* ---- limits and close ---- */
    rig(&r, DEV_TYPES, 1, 1, "");
    for (uint32_t i = 1; i <= 4; i++) { char t[32]; snprintf(t, sizeof t, "unknown-type-%u", i); open_undef(&r, i, t); }
    CHECK("four_unknown_types_can_be_parked", rv2_wire_pending_count(&r.w) == 4 && rv2_wire_out_count(&r.w) == 0);
    open_undef(&r, 5, "unknown-type-5");
    CHECK("fifth_unknown_type_is_refused_table_full", reply_is(&r, 0, RV2_OP_REFUSE, 5, RV2_WR_TABLE_FULL) && rv2_wire_pending_count(&r.w) == 4);
    { uint8_t b[16]; size_t n = rv2_wire_build_close(b, sizeof b, 2); feed(&r, b, n);
      CHECK("close_on_a_parked_stream_drops_it", rv2_wire_pending_count(&r.w) == 3 && rv2_wire_label_ready(&r.w, 2, T) == -1); }
    rv2_engine_destroy(r.eng);

    /* ---- determinism: same inputs, same decision log ---- */
    { static char a[1 << 20], b2[1 << 20];
      scenario(&r); memcpy(a, g_log, sizeof a); rv2_engine_destroy(r.eng);
      scenario(&r); memcpy(b2, g_log, sizeof b2); rv2_engine_destroy(r.eng);
      CHECK("same_input_same_versions_same_decision_log", strlen(a) > 100 && !strcmp(a, b2)); }

    remove(REGF);
    printf("%s\n", tu_fail ? "UNKNOWN TYPE TESTS FAILED" : "unknown type tests ok");
    return tu_fail ? 1 : 0;
}
