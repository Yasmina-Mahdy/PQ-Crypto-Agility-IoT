/*
 * synth_data.h — synthetic medical data for the demo device (portable C99, libc + libm only).
 *
 * DEMO DATA ONLY. Nothing here is a clinical model: the shapes and ranges are chosen to look plausible in a
 * log or a plot, so that the encrypted streams carry something that resembles what the stream type names.
 *
 * One patient (synth_patient_t) is shared by all streams of a device, so the ECG rate, the pulse-oximeter
 * pulse, the vitals numerics and the alarms agree with each other. Each stream (synth_stream_t) has a type
 * name and produces one JSON record per call to synth_next(), at the period of its type (waveforms are sent
 * in batches of samples, numerics once per period, events only when something happens).
 *
 * Usage:
 *     synth_patient_t p;  synth_patient_init(&p, seed);
 *     synth_stream_t  s;  synth_stream_init(&s, &p, "ecg-waveform-stream", NULL, 0, seed + 1, now_ms);
 *     if (now_ms >= synth_due_ms(&s)) { n = synth_next(&s, now_ms, buf, sizeof(buf)); if (n) send(buf, n); }
 *
 * The record is text (JSON, no trailing newline, NUL-terminated beyond the returned length) of at most
 * SYNTH_MAX_RECORD bytes. The same seed and the same call times give the same bytes (for tests).
 */
#ifndef SYNTH_DATA_H
#define SYNTH_DATA_H

#include <stddef.h>
#include <stdint.h>

#define SYNTH_MAX_FIELDS  8
#define SYNTH_FIELD_LEN   41
#define SYNTH_MAX_RECORD  1400

typedef struct {
    uint64_t rng;
    double   hr, spo2, resp, sbp, dbp, temp, glucose;   /* the current vital signs */
    uint64_t last_ms;
    uint64_t episode_at_ms;                              /* 0: none; else a deterioration starts then */
    uint32_t pid;                                        /* patient number in the records */
} synth_patient_t;

typedef struct {
    int      kind;
    uint64_t rng;
    synth_patient_t *pt;
    uint32_t period_ms;
    uint64_t t0_ms, last_ms, next_ms, last_alarm_ms;
    uint32_t seq;
    double   phase, rr_s, acc, vol, infused, v[SYNTH_MAX_FIELDS];
    char     type[64];
    char     fields[SYNTH_MAX_FIELDS][SYNTH_FIELD_LEN];
    size_t   nfields;
} synth_stream_t;

/* Set up a synthetic patient from a seed. */
void synth_patient_init(synth_patient_t *p, uint64_t seed);
/* Start a deterioration (falling SpO2 and blood pressure, rising heart rate and breathing) at time `at_ms`, lasting
 * about 80 s; it raises the physiological alarms. */
void synth_patient_episode(synth_patient_t *p, uint64_t at_ms);

/* `fields` (optional, comma-separated, e.g. "spo2,heart_rate,patient_id") describes a type this generator has no
 * model for (an "undefined" stream): one value per field name is produced. Returns 1 if the type has its own
 * model or the fields were used, 0 if it fell back to the generic model (one random-walk value). */
int      synth_stream_init(synth_stream_t *s, synth_patient_t *p, const char *type, const char *fields,
                           uint32_t period_override_ms, uint64_t seed, uint64_t now_ms);
/* Time at which this stream next has a sample to send. */
uint64_t synth_due_ms(const synth_stream_t *s);
/* Time between samples of this stream. */
uint32_t synth_period_ms(const synth_stream_t *s);
/* One record. Returns its length, or 0 when there is nothing to send this time (an alarm stream with no alarm).
 * The next due time advances either way. */
size_t   synth_next(synth_stream_t *s, uint64_t now_ms, uint8_t *out, size_t cap);

#endif
