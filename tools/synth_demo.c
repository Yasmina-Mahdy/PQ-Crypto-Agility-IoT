/*
 * synth_demo — print the synthetic records of one stream type (or of a field list) as the demo device would send them.
 *
 *   make synth_demo
 *   ./synth_demo ecg-waveform-stream 5              # 5 s of records, one JSON line each
 *   ./synth_demo oxygen-saturation-trend 10 spo2,heart_rate,patient_id
 *   ./synth_demo patient-vitals-numerics 120 --episode 20   # a deterioration 20 s in (raises physiological-alarm)
 *
 * Time is simulated (no sleeping): the output is what the device would send over that many seconds.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "session-management/synth_data.h"

int main(int argc, char **argv)
{
    if (argc < 3) { fprintf(stderr, "usage: %s TYPE SECONDS [field,field,...] [--episode S] [--seed N]\n", argv[0]); return 2; }
    const char *type = argv[1], *fields = NULL;
    double secs = atof(argv[2]);
    int ep = -1;
    uint64_t seed = 1;
    for (int i = 3; i < argc; i++) {
        if (!strcmp(argv[i], "--episode") && i + 1 < argc) ep = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--seed") && i + 1 < argc) seed = (uint64_t)atoll(argv[++i]);
        else fields = argv[i];
    }
    synth_patient_t p;
    synth_stream_t s;
    synth_patient_init(&p, seed);
    if (ep >= 0) synth_patient_episode(&p, (uint64_t)ep * 1000u + 1000u);
    int known = synth_stream_init(&s, &p, type, fields, 0, seed + 1, 1000);
    fprintf(stderr, "# %s: %s model, period %u ms\n", type, known ? "specific" : "generic", synth_period_ms(&s));
    static uint8_t buf[SYNTH_MAX_RECORD + 1];
    for (uint64_t t = 1000; t <= 1000 + (uint64_t)(secs * 1000.0); t += 50) {
        if (t < synth_due_ms(&s)) continue;
        size_t n = synth_next(&s, t, buf, sizeof(buf));
        if (n) printf("%s\n", (char *)buf);
    }
    return 0;
}
