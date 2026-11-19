/*
 * test_synth — the synthetic data generator (session-management/synth_data.c): every registry type produces bounded,
 * well-formed records; output is deterministic per seed; the vitals stay physiological; an episode raises alarms; an
 * unknown type with fields and without fields both work.
 *
 *   make test-synth
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "session-management/synth_data.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static int balanced(const char *s)
{
    int br = 0, sq = 0, q = 0;
    for (; *s; s++) {
        if (*s == '"') q = !q;
        if (q) continue;
        br += (*s == '{') - (*s == '}');
        sq += (*s == '[') - (*s == ']');
        if (br < 0 || sq < 0) return 0;
    }
    return !br && !sq && !q;
}

static const char *const TYPES[] = {
    "ecg-waveform-stream", "ppg-pleth-waveform", "arterial-pressure-waveform", "ventilator-waveforms", "patient-vitals-numerics",
    "cgm-glucose-stream", "spot-check-reading", "infusion-pump-status", "medication-administration-event", "physiological-alarm",
    "patient-location", "audit-log-upload", "firmware-image-download", "imaging-upload", "genomic-sequence-upload",
    "telehealth-session-audio", "device-heartbeat", "time-sync", "battery-sensor-diagnostics", "ambient-environment-reading",
    "cold-chain-temperature-log", "implantable-cardiac-telemetry", "equipment-asset-scan", "diagnostic-result",
    "qc-calibration-result", "infection-contact-proximity", "device-registration", "capability-query", "consent-preference-update",
    "implantable-device-identity", "drug-library-update", "device-config", "some-unknown-type",
};

static void run_all_types(void)
{
    for (size_t i = 0; i < sizeof(TYPES) / sizeof(TYPES[0]); i++) {
        synth_patient_t p;
        synth_stream_t s;
        synth_patient_init(&p, 7);
        synth_patient_episode(&p, 5000);
        synth_stream_init(&s, &p, TYPES[i], NULL, 0, 8, 1000);
        unsigned got = 0;
        for (uint64_t t = 1000; t < 1000 + 120000; t += 50) {
            if (t < synth_due_ms(&s)) continue;
            uint8_t buf[SYNTH_MAX_RECORD + 1];
            size_t n = synth_next(&s, t, buf, sizeof(buf));
            if (!n) continue;
            got++;
            CHECK(n <= SYNTH_MAX_RECORD, "%s: record of %zu bytes", TYPES[i], n);
            CHECK(strlen((char *)buf) == n, "%s: length mismatch", TYPES[i]);
            CHECK(balanced((char *)buf), "%s: not balanced: %s", TYPES[i], (char *)buf);
            CHECK(buf[0] == '{' && buf[n - 1] == '}', "%s: not an object", TYPES[i]);
        }
        CHECK(got > 0, "%s: produced nothing in 120 s", TYPES[i]);
    }
}

static void deterministic(void)
{
    static char a[8][SYNTH_MAX_RECORD + 1], b[8][SYNTH_MAX_RECORD + 1];
    memset(a, 0, sizeof(a)); memset(b, 0, sizeof(b));
    for (int run = 0; run < 2; run++) {
        synth_patient_t p;
        synth_stream_t s;
        synth_patient_init(&p, 42);
        synth_stream_init(&s, &p, "ecg-waveform-stream", NULL, 0, 43, 1000);
        int k = 0;
        for (uint64_t t = 1000; t < 3000 && k < 8; t += 50) {
            if (t < synth_due_ms(&s)) continue;
            synth_next(&s, t, (uint8_t *)(run ? b[k] : a[k]), SYNTH_MAX_RECORD + 1);
            k++;
        }
    }
    CHECK(!memcmp(a, b, sizeof(a)), "same seed gave different records");
    synth_patient_t p;
    synth_stream_t s;
    uint8_t x[SYNTH_MAX_RECORD + 1], y[SYNTH_MAX_RECORD + 1];
    synth_patient_init(&p, 1); synth_stream_init(&s, &p, "patient-vitals-numerics", NULL, 0, 2, 0); synth_next(&s, 1000, x, sizeof(x));
    synth_patient_init(&p, 9); synth_stream_init(&s, &p, "patient-vitals-numerics", NULL, 0, 2, 0); synth_next(&s, 1000, y, sizeof(y));
    CHECK(strcmp((char *)x, (char *)y) != 0, "different seeds gave the same record");
}

static void vitals_physiological(void)
{
    synth_patient_t p;
    synth_patient_init(&p, 3);
    synth_stream_t s;
    synth_stream_init(&s, &p, "patient-vitals-numerics", NULL, 0, 4, 0);
    uint8_t buf[SYNTH_MAX_RECORD + 1];
    for (uint64_t t = 0; t < 3600000; t += 1000) {
        synth_next(&s, t, buf, sizeof(buf));
        CHECK(p.hr >= 35 && p.hr <= 190 && p.spo2 >= 70 && p.spo2 <= 100 && p.sbp >= 60 && p.sbp <= 220 && p.temp >= 34 && p.temp <= 41.5,
              "vitals out of range at %llu s", (unsigned long long)(t / 1000));
        CHECK(p.dbp < p.sbp, "diastolic above systolic");
    }
}

static unsigned count_alarms(int episode)
{
    synth_patient_t p;
    synth_patient_init(&p, 5);
    if (episode) synth_patient_episode(&p, 10000);
    synth_stream_t s;
    synth_stream_init(&s, &p, "physiological-alarm", NULL, 0, 6, 0);
    unsigned n = 0;
    for (uint64_t t = 0; t < 300000; t += 100) {
        if (t < synth_due_ms(&s)) continue;
        uint8_t buf[SYNTH_MAX_RECORD + 1];
        if (synth_next(&s, t, buf, sizeof(buf))) n++;
    }
    return n;
}

static void fields_and_generic(void)
{
    synth_patient_t p;
    synth_stream_t s;
    uint8_t buf[SYNTH_MAX_RECORD + 1];
    synth_patient_init(&p, 11);
    int known = synth_stream_init(&s, &p, "oxygen-saturation-trend", "spo2,heart_rate,patient_id,mystery", 0, 12, 0);
    CHECK(known == 1, "fields should select the field model");
    synth_next(&s, 1000, buf, sizeof(buf));
    CHECK(strstr((char *)buf, "\"spo2\":") && strstr((char *)buf, "\"heart_rate\":") && strstr((char *)buf, "\"mystery\":") && balanced((char *)buf),
          "field record wrong: %s", (char *)buf);
    known = synth_stream_init(&s, &p, "no-such-type", NULL, 0, 12, 0);
    CHECK(known == 0, "unknown type without fields is generic");
    CHECK(synth_next(&s, 3000, buf, sizeof(buf)) > 0, "generic produced nothing");
    CHECK(synth_next(&s, 5000, buf, 10) == 0, "a record that does not fit must be dropped, not truncated");
}

static void ecg_shape(void)
{
    synth_patient_t p;
    synth_stream_t s;
    synth_patient_init(&p, 21);
    synth_stream_init(&s, &p, "ecg-waveform-stream", NULL, 0, 22, 0);
    int peaks = 0;
    uint8_t buf[SYNTH_MAX_RECORD + 1];
    for (uint64_t t = 0; t < 30000; t += 50) {
        if (t < synth_due_ms(&s)) continue;
        synth_next(&s, t, buf, sizeof(buf));
        for (char *c = strstr((char *)buf, "samples\":["); c && *c && *c != ']'; c++) {
            if (*c == ',' || *c == '[') { int v = atoi(c + 1); if (v > 800) peaks++; }
        }
    }
    CHECK(peaks > 0, "no R peaks in 30 s of ECG");
}

int main(void)
{
    run_all_types();
    deterministic();
    vitals_physiological();
    unsigned calm = count_alarms(0), sick = count_alarms(1);
    CHECK(sick > calm, "an episode should raise alarms (calm %u, episode %u)", calm, sick);
    CHECK(sick > 0, "no alarm during an episode");
    fields_and_generic();
    ecg_shape();
    if (fails) { printf("test_synth: %d FAILED\n", fails); return 1; }
    printf("test_synth: all passed\n");
    return 0;
}
