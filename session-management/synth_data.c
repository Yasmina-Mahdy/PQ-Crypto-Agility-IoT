/*
 * synth_data.c — synthetic medical data for the demo device. See synth_data.h. DEMO DATA ONLY.
 */
#include "synth_data.h"

#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#define TWO_PI 6.283185307179586

/* ── random numbers (xorshift64*), deterministic per seed ─────────────────────────────────────────── */
static uint64_t rnd(uint64_t *s) { uint64_t x = *s; x ^= x >> 12; x ^= x << 25; x ^= x >> 27; *s = x; return x * 0x2545F4914F6CDD1DULL; }
static double   urand(uint64_t *s) { return (double)(rnd(s) >> 11) * (1.0 / 9007199254740992.0); }
static double   gauss(uint64_t *s) { double u = urand(s); if (u < 1e-12) u = 1e-12; return sqrt(-2.0 * log(u)) * cos(TWO_PI * urand(s)); }
static uint64_t mix_seed(uint64_t seed) { uint64_t z = seed * 0x9E3779B97F4A7C15ULL + 0xD1B54A32D192ED03ULL; z ^= z >> 31; return z ? z : 0x1234567ULL; }
static double   clampd(double v, double lo, double hi) { return v < lo ? lo : v > hi ? hi : v; }
static double   bump(double x, double mu, double sig) { double z = (x - mu) / sig; return exp(-0.5 * z * z); }

/* ── bounded JSON text builder ────────────────────────────────────────────────────────────────────── */
typedef struct { char *p; size_t cap, n; int ovf; } jb_t;

static void jf(jb_t *b, const char *fmt, ...)
{
    if (b->ovf) return;
    va_list ap;
    va_start(ap, fmt);
    int k = vsnprintf(b->p + b->n, b->cap - b->n, fmt, ap);
    va_end(ap);
    if (k < 0 || (size_t)k >= b->cap - b->n) { b->ovf = 1; if (b->cap) b->p[b->n < b->cap ? b->n : b->cap - 1] = '\0'; return; }
    b->n += (size_t)k;
}

/* ── the patient ──────────────────────────────────────────────────────────────────────────────────── */
void synth_patient_init(synth_patient_t *p, uint64_t seed)
{
    memset(p, 0, sizeof(*p));
    p->rng = mix_seed(seed);
    p->hr = 68.0 + 14.0 * urand(&p->rng);
    p->spo2 = 96.5 + 2.0 * urand(&p->rng);
    p->resp = 13.0 + 4.0 * urand(&p->rng);
    p->sbp = 112.0 + 18.0 * urand(&p->rng);
    p->dbp = p->sbp * 0.64;
    p->temp = 36.5 + 0.6 * urand(&p->rng);
    p->glucose = 95.0 + 25.0 * urand(&p->rng);
    p->pid = 100000u + (uint32_t)(rnd(&p->rng) % 900000u);
}

void synth_patient_episode(synth_patient_t *p, uint64_t at_ms) { p->episode_at_ms = at_ms ? at_ms : 1; }

/* Deterioration profile: ramps up over 20 s, holds for 40 s, recovers over 20 s. 0..1 */
static double episode_k(const synth_patient_t *p, uint64_t now_ms)
{
    if (!p->episode_at_ms || now_ms < p->episode_at_ms) return 0.0;
    double t = (double)(now_ms - p->episode_at_ms) / 1000.0;
    return t < 20.0 ? t / 20.0 : t < 60.0 ? 1.0 : t < 80.0 ? (80.0 - t) / 20.0 : 0.0;
}

/* Mean-reverting random walk (Ornstein-Uhlenbeck) towards a target. */
static double ou(uint64_t *r, double x, double mu, double theta, double sigma, double dt)
{
    return x + theta * (mu - x) * dt + sigma * sqrt(dt) * gauss(r);
}

static void patient_step(synth_patient_t *p, uint64_t now_ms)
{
    if (!p->last_ms) { p->last_ms = now_ms ? now_ms : 1; return; }
    if (now_ms < p->last_ms + 250) return;
    double dt = (double)(now_ms - p->last_ms) / 1000.0;
    p->last_ms = now_ms;
    double k = episode_k(p, now_ms);
    double circ = sin(TWO_PI * (double)now_ms / 1000.0 / 600.0);          /* slow drift, 10 min period */
    p->hr      = clampd(ou(&p->rng, p->hr,   72.0 + 63.0 * k + 3.0 * circ, 0.08, 1.2, dt), 35.0, 190.0);
    p->spo2    = clampd(ou(&p->rng, p->spo2, 97.5 - 10.5 * k,              0.15, 0.25, dt), 70.0, 100.0);
    p->resp    = clampd(ou(&p->rng, p->resp, 15.0 + 12.0 * k,              0.10, 0.5, dt), 6.0, 45.0);
    p->sbp     = clampd(ou(&p->rng, p->sbp,  120.0 - 32.0 * k + 4.0 * circ, 0.05, 1.5, dt), 60.0, 220.0);
    p->dbp     = clampd(ou(&p->rng, p->dbp,  p->sbp * 0.64,                0.10, 0.8, dt), 35.0, 130.0);
    p->temp    = clampd(ou(&p->rng, p->temp, 36.8 + 1.4 * k,               0.01, 0.01, dt), 34.0, 41.5);
    p->glucose = clampd(ou(&p->rng, p->glucose, 105.0 + 22.0 * sin(TWO_PI * (double)now_ms / 1000.0 / 900.0), 0.02, 1.0, dt), 45.0, 400.0);
}

/* ── stream types ─────────────────────────────────────────────────────────────────────────────────── */
enum {
    K_GENERIC, K_FIELDS, K_ECG, K_PPG, K_ABP, K_VENT, K_VITALS, K_CGM, K_SPOT, K_PUMP, K_MEDEVT, K_ALARM, K_LOC,
    K_AUDIT, K_BULK_FW, K_BULK_IMG, K_BULK_GENOME, K_BULK_AUDIO, K_HEARTBEAT, K_TIMESYNC, K_BATT, K_AMBIENT,
    K_COLD, K_IMPLANT, K_ASSET, K_DIAG, K_QC, K_PROX, K_EVENT
};

typedef struct { const char *name; int kind; uint32_t period_ms; } model_t;

/* Periods are demo time: slow clinical cadences (a CGM reading every 5 minutes) are compressed so a demo shows data. */
static const model_t MODELS[] = {
    { "ecg-waveform-stream",           K_ECG,        200 },   /* 250 Hz, 50 samples per record */
    { "ppg-pleth-waveform",            K_PPG,        200 },   /* 100 Hz */
    { "arterial-pressure-waveform",    K_ABP,        200 },   /* 125 Hz */
    { "ventilator-waveforms",          K_VENT,       200 },   /* 25 Hz */
    { "patient-vitals-numerics",       K_VITALS,    1000 },
    { "cgm-glucose-stream",            K_CGM,       5000 },
    { "spot-check-reading",            K_SPOT,     15000 },
    { "infusion-pump-status",          K_PUMP,      5000 },
    { "medication-administration-event", K_MEDEVT, 20000 },
    { "physiological-alarm",           K_ALARM,     1000 },   /* only when a limit is crossed */
    { "patient-location",              K_LOC,       2000 },
    { "audit-log-upload",              K_AUDIT,     7000 },
    { "firmware-image-download",       K_BULK_FW,    500 },
    { "imaging-upload",                K_BULK_IMG,   500 },
    { "genomic-sequence-upload",       K_BULK_GENOME, 500 },
    { "telehealth-session-audio",      K_BULK_AUDIO, 100 },
    { "device-heartbeat",              K_HEARTBEAT, 5000 },
    { "time-sync",                     K_TIMESYNC, 30000 },
    { "battery-sensor-diagnostics",    K_BATT,     10000 },
    { "ambient-environment-reading",   K_AMBIENT,   5000 },
    { "cold-chain-temperature-log",    K_COLD,     10000 },
    { "implantable-cardiac-telemetry", K_IMPLANT,   2000 },
    { "equipment-asset-scan",          K_ASSET,     3000 },
    { "diagnostic-result",             K_DIAG,     12000 },
    { "qc-calibration-result",         K_QC,       15000 },
    { "infection-contact-proximity",   K_PROX,      4000 },
    { "device-registration",           K_EVENT,    15000 },
    { "capability-query",              K_EVENT,    15000 },
    { "consent-preference-update",     K_EVENT,    20000 },
    { "implantable-device-identity",   K_EVENT,    20000 },
    { "drug-library-update",           K_EVENT,    15000 },
    { "device-config",                 K_EVENT,    15000 },
};

static int fields_parse(synth_stream_t *s, const char *csv)
{
    s->nfields = 0;
    while (csv && *csv && s->nfields < SYNTH_MAX_FIELDS) {
        const char *e = strchr(csv, ',');
        size_t n = e ? (size_t)(e - csv) : strlen(csv);
        if (n >= SYNTH_FIELD_LEN) n = SYNTH_FIELD_LEN - 1;
        if (n) { memcpy(s->fields[s->nfields], csv, n); s->fields[s->nfields][n] = '\0'; s->nfields++; }
        csv = e ? e + 1 : NULL;
    }
    return (int)s->nfields;
}

int synth_stream_init(synth_stream_t *s, synth_patient_t *p, const char *type, const char *fields,
                      uint32_t period_override_ms, uint64_t seed, uint64_t now_ms)
{
    memset(s, 0, sizeof(*s));
    s->pt = p;
    s->rng = mix_seed(seed);
    snprintf(s->type, sizeof(s->type), "%s", type ? type : "");
    s->kind = K_GENERIC;
    s->period_ms = 2000;
    int known = 0;
    for (size_t i = 0; i < sizeof(MODELS) / sizeof(MODELS[0]); i++)
        if (!strcmp(MODELS[i].name, s->type)) { s->kind = MODELS[i].kind; s->period_ms = MODELS[i].period_ms; known = 1; break; }
    if (!known && fields_parse(s, fields) > 0) { s->kind = K_FIELDS; s->period_ms = 1000; known = 1; }
    for (size_t i = 0; i < SYNTH_MAX_FIELDS; i++) s->v[i] = 40.0 + 20.0 * urand(&s->rng);
    if (s->kind == K_LOC)     { s->v[0] = 20.0; s->v[1] = 10.0; }
    if (s->kind == K_AMBIENT) s->v[0] = 22.0;
    if (s->kind == K_COLD)    s->v[0] = 4.0;
    if (period_override_ms) s->period_ms = period_override_ms;
    s->t0_ms = s->last_ms = now_ms;
    s->next_ms = now_ms + s->period_ms;
    s->rr_s = 60.0 / (p->hr > 20.0 ? p->hr : 70.0);
    s->phase = urand(&s->rng);
    s->infused = 0.0;
    return known;
}

uint64_t synth_due_ms(const synth_stream_t *s) { return s->next_ms; }
uint32_t synth_period_ms(const synth_stream_t *s) { return s->period_ms; }

/* ── waveforms ────────────────────────────────────────────────────────────────────────────────────── */
/* Advance the beat phase by one sample at fs Hz; on a new beat take a fresh RR interval (small variability). */
static void beat_advance(synth_stream_t *s, double fs)
{
    s->phase += 1.0 / (fs * s->rr_s);
    if (s->phase >= 1.0) {
        s->phase -= 1.0;
        double hrv = clampd(0.03 * gauss(&s->rng), -0.1, 0.1);
        s->rr_s = 60.0 / s->pt->hr * (1.0 + hrv);
    }
}

static unsigned sample_count(synth_stream_t *s, double fs, uint64_t elapsed_ms, unsigned max)
{
    s->acc += fs * (double)elapsed_ms / 1000.0;
    unsigned n = (unsigned)s->acc;
    s->acc -= (double)n;
    return n > max ? max : n;
}

static void rec_ecg(synth_stream_t *s, jb_t *b, uint64_t now, uint64_t el)
{
    const double fs = 250.0;
    unsigned n = sample_count(s, fs, el, 80);
    jf(b, "{\"type\":\"ecg\",\"seq\":%u,\"t_ms\":%llu,\"fs\":250,\"lead\":\"II\",\"unit\":\"uV\",\"hr_est\":%.0f,\"samples\":[",
       s->seq, (unsigned long long)(now - s->t0_ms), s->pt->hr);
    for (unsigned i = 0; i < n; i++) {
        double t = (double)(now - s->t0_ms) / 1000.0 - (double)(n - i) / fs;
        double p = s->phase;
        double mv = 0.12 * bump(p, 0.18, 0.025) - 0.15 * bump(p, 0.285, 0.010) + 1.10 * bump(p, 0.30, 0.012)
                  - 0.25 * bump(p, 0.315, 0.010) + 0.30 * bump(p, 0.55, 0.045)
                  + 0.05 * sin(TWO_PI * 0.2 * t) + 0.012 * gauss(&s->rng);
        jf(b, "%s%d", i ? "," : "", (int)(mv * 1000.0));
        beat_advance(s, fs);
    }
    jf(b, "]}");
}

static void rec_ppg(synth_stream_t *s, jb_t *b, uint64_t now, uint64_t el)
{
    const double fs = 100.0;
    unsigned n = sample_count(s, fs, el, 40);
    jf(b, "{\"type\":\"ppg\",\"seq\":%u,\"t_ms\":%llu,\"fs\":100,\"spo2\":%.0f,\"pulse\":%.0f,\"samples\":[",
       s->seq, (unsigned long long)(now - s->t0_ms), s->pt->spo2, s->pt->hr);
    for (unsigned i = 0; i < n; i++) {
        double t = (double)(now - s->t0_ms) / 1000.0 - (double)(n - i) / fs;
        double p = s->phase;
        double v = bump(p, 0.25, 0.09) + 0.40 * bump(p, 0.55, 0.10);
        v *= 1.0 + 0.08 * sin(TWO_PI * (s->pt->resp / 60.0) * t);                 /* breathing modulates the amplitude */
        jf(b, "%s%d", i ? "," : "", (int)(2000.0 + 1500.0 * v + 6.0 * gauss(&s->rng)));
        beat_advance(s, fs);
    }
    jf(b, "]}");
}

static void rec_abp(synth_stream_t *s, jb_t *b, uint64_t now, uint64_t el)
{
    const double fs = 125.0;
    unsigned n = sample_count(s, fs, el, 40);
    jf(b, "{\"type\":\"abp\",\"seq\":%u,\"t_ms\":%llu,\"fs\":125,\"unit\":\"mmHg\",\"sys\":%.0f,\"dia\":%.0f,\"samples\":[",
       s->seq, (unsigned long long)(now - s->t0_ms), s->pt->sbp, s->pt->dbp);
    for (unsigned i = 0; i < n; i++) {
        double p = s->phase;
        double shape = clampd(bump(p, 0.20, 0.07) + 0.35 * bump(p, 0.50, 0.09), 0.0, 1.0);
        jf(b, "%s%.1f", i ? "," : "", s->pt->dbp + (s->pt->sbp - s->pt->dbp) * shape + 0.3 * gauss(&s->rng));
        beat_advance(s, fs);
    }
    jf(b, "]}");
}

static void rec_vent(synth_stream_t *s, jb_t *b, uint64_t now, uint64_t el)
{
    const double fs = 25.0, peep = 5.0;
    unsigned n = sample_count(s, fs, el, 40);
    double cycle = 60.0 / s->pt->resp;
    jf(b, "{\"type\":\"vent\",\"seq\":%u,\"t_ms\":%llu,\"fs\":25,\"mode\":\"VC\",\"rr\":%.0f,\"peep\":5,\"paw_unit\":\"cmH2O\","
          "\"flow_unit\":\"L/min\",\"vol_unit\":\"mL\",\"paw\":[", s->seq, (unsigned long long)(now - s->t0_ms), s->pt->resp);
    double paw[40], flow[40], vol[40];
    for (unsigned i = 0; i < n; i++) {
        double ph = s->phase;
        if (ph < 0.33) { flow[i] = 30.0; paw[i] = peep + 14.0 * (ph / 0.33); }
        else           { double x = (ph - 0.33); flow[i] = -30.0 * exp(-x / 0.10); paw[i] = peep + 9.0 * exp(-x / 0.15); }
        s->vol += flow[i] / 60.0 * 1000.0 / fs;
        if (ph < 1.0 / (fs * cycle)) s->vol = 0.0;
        vol[i] = clampd(s->vol, 0.0, 900.0);
        s->phase += 1.0 / (fs * cycle);
        if (s->phase >= 1.0) s->phase -= 1.0;
    }
    for (unsigned i = 0; i < n; i++) jf(b, "%s%.1f", i ? "," : "", paw[i]);
    jf(b, "],\"flow\":[");
    for (unsigned i = 0; i < n; i++) jf(b, "%s%.1f", i ? "," : "", flow[i]);
    jf(b, "],\"vol\":[");
    for (unsigned i = 0; i < n; i++) jf(b, "%s%.0f", i ? "," : "", vol[i]);
    jf(b, "]}");
}

/* ── numerics and events ──────────────────────────────────────────────────────────────────────────── */
static void hdr(synth_stream_t *s, jb_t *b, uint64_t now, const char *type)
{
    jf(b, "{\"type\":\"%s\",\"seq\":%u,\"t_ms\":%llu,\"pid\":\"P-%06u\"", type, s->seq, (unsigned long long)(now - s->t0_ms), s->pt->pid);
}

static const char *pick(uint64_t *r, const char *const *list, size_t n) { return list[rnd(r) % n]; }

static void rec_alarm(synth_stream_t *s, jb_t *b, uint64_t now)
{
    const synth_patient_t *p = s->pt;
    const char *code = NULL, *prio = "medium";
    double val = 0;
    if (p->spo2 < 90.0)        { code = "SPO2_LOW"; prio = "high"; val = p->spo2; }
    else if (p->hr > 120.0)    { code = "HR_HIGH"; val = p->hr; }
    else if (p->hr < 45.0)     { code = "HR_LOW"; prio = "high"; val = p->hr; }
    else if (p->sbp < 90.0)    { code = "SBP_LOW"; prio = "high"; val = p->sbp; }
    else if (p->temp > 38.5)   { code = "TEMP_HIGH"; val = p->temp; }
    if (!code || (s->last_alarm_ms && now < s->last_alarm_ms + 10000)) return;   /* at most one every 10 s */
    s->last_alarm_ms = now;
    hdr(s, b, now, "alarm");
    jf(b, ",\"code\":\"%s\",\"priority\":\"%s\",\"value\":%.1f,\"state\":\"active\"}", code, prio, val);
}

static void rec_fields(synth_stream_t *s, jb_t *b, uint64_t now)
{
    const synth_patient_t *p = s->pt;
    hdr(s, b, now, s->type);
    for (size_t i = 0; i < s->nfields; i++) {
        char k[SYNTH_FIELD_LEN];
        size_t j = 0;
        for (; s->fields[i][j] && j + 1 < sizeof(k); j++) { char c = s->fields[i][j]; k[j] = (char)((c >= 'A' && c <= 'Z') ? c + 32 : c == '-' ? '_' : c); }
        k[j] = '\0';
        if (!strcmp(k, "pid") || strstr(k, "patient") || strstr(k, "mrn"))      continue;   /* already in the header */
        jf(b, ",\"%s\":", s->fields[i]);
        if (strstr(k, "spo2") || strstr(k, "sat"))                              jf(b, "%.0f", p->spo2);
        else if (strstr(k, "heart") || !strcmp(k, "hr") || strstr(k, "pulse") || strstr(k, "bpm")) jf(b, "%.0f", p->hr);
        else if (strstr(k, "resp"))                                              jf(b, "%.0f", p->resp);
        else if (strstr(k, "temp"))                                              jf(b, "%.1f", p->temp);
        else if (strstr(k, "sys"))                                               jf(b, "%.0f", p->sbp);
        else if (strstr(k, "dia"))                                               jf(b, "%.0f", p->dbp);
        else if (strstr(k, "gluc"))                                              jf(b, "%.0f", p->glucose);
        else if (strstr(k, "bed") || strstr(k, "room"))                          jf(b, "\"ICU-%u\"", 1 + p->pid % 12);
        else if (strstr(k, "batt"))                                              jf(b, "%.0f", clampd(100.0 - (double)(now - s->t0_ms) / 60000.0, 5.0, 100.0));
        else { s->v[i] = clampd(s->v[i] + 1.5 * gauss(&s->rng), 0.0, 100.0);     jf(b, "%.1f", s->v[i]); }
    }
    jf(b, "}");
}

static void rec_bulk(synth_stream_t *s, jb_t *b, uint64_t now, int kind)
{
    static const char HEX[] = "0123456789abcdef";
    static const char BASES[] = "ACGT";
    const char *name = kind == K_BULK_FW ? "fw" : kind == K_BULK_IMG ? "dicom" : kind == K_BULK_GENOME ? "fastq" : "opus";
    hdr(s, b, now, name);
    if (kind == K_BULK_GENOME) {
        char read[101], qual[101];
        for (int i = 0; i < 100; i++) { read[i] = BASES[rnd(&s->rng) & 3]; qual[i] = (char)('!' + 20 + (int)(rnd(&s->rng) % 20)); }
        read[100] = qual[100] = '\0';
        jf(b, ",\"read\":\"%s\",\"qual\":\"%s\"}", read, qual);
        return;
    }
    unsigned bytes = kind == K_BULK_AUDIO ? 160 : 480;
    jf(b, ",\"chunk\":%u,\"enc\":\"hex\",\"data\":\"", s->seq);
    for (unsigned i = 0; i < bytes && !b->ovf; i++) { unsigned v = (unsigned)(rnd(&s->rng) & 0xFF); jf(b, "%c%c", HEX[v >> 4], HEX[v & 15]); }
    jf(b, "\"}");
}

size_t synth_next(synth_stream_t *s, uint64_t now_ms, uint8_t *out, size_t cap)
{
    if (!cap) return 0;
    jb_t b = { (char *)out, cap, 0, 0 };
    out[0] = '\0';
    uint64_t el = now_ms > s->last_ms ? now_ms - s->last_ms : s->period_ms;
    synth_patient_t *p = s->pt;
    patient_step(p, now_ms);
    s->last_ms = now_ms;
    s->next_ms += s->period_ms;
    if (s->next_ms <= now_ms) s->next_ms = now_ms + s->period_ms;      /* never burst to catch up */
    s->seq++;

    static const char *const DRUGS[]  = { "heparin", "morphine", "insulin-regular", "ondansetron", "furosemide", "cefazolin", "norepinephrine" };
    static const char *const ROUTES[] = { "IV", "IV", "SC", "PO", "IM" };
    static const char *const ANALYTES[] = { "sodium", "potassium", "creatinine", "hemoglobin", "wbc", "troponin-i", "lactate" };
    static const char *const UNITS[]  = { "mmol/L", "mmol/L", "umol/L", "g/dL", "10^9/L", "ng/L", "mmol/L" };
    static const double LO[] = { 136, 3.5, 60, 12, 4, 2, 0.5 }, HI[] = { 145, 5.1, 110, 17, 11, 30, 2.0 };
    static const char *const LOGS[]   = { "login ok role=nurse", "chart viewed", "config read", "report exported", "session timeout", "badge scan ok" };

    switch (s->kind) {
    case K_ECG:  rec_ecg(s, &b, now_ms, el); break;
    case K_PPG:  rec_ppg(s, &b, now_ms, el); break;
    case K_ABP:  rec_abp(s, &b, now_ms, el); break;
    case K_VENT: rec_vent(s, &b, now_ms, el); break;
    case K_VITALS:
        hdr(s, &b, now_ms, "vitals");
        jf(&b, ",\"hr\":%.0f,\"spo2\":%.0f,\"rr\":%.0f,\"sys\":%.0f,\"dia\":%.0f,\"map\":%.0f,\"temp_c\":%.1f}",
           p->hr, p->spo2, p->resp, p->sbp, p->dbp, (p->sbp + 2.0 * p->dbp) / 3.0, p->temp);
        break;
    case K_CGM: {
        double prev = s->seq > 1 ? s->v[0] : p->glucose;
        s->v[0] = p->glucose;
        double d = (s->v[0] - prev) / (s->period_ms / 60000.0 > 0 ? s->period_ms / 60000.0 : 1.0);
        hdr(s, &b, now_ms, "cgm");
        jf(&b, ",\"mg_dl\":%.0f,\"trend\":\"%s\",\"rate_mg_dl_min\":%.2f,\"sensor_age_h\":%.1f}", s->v[0],
           d > 2 ? "rising" : d < -2 ? "falling" : "steady", d, (double)(now_ms - s->t0_ms) / 3600000.0 + 12.0);
        break; }
    case K_SPOT: {
        int which = (int)(rnd(&s->rng) % 3);
        hdr(s, &b, now_ms, "spot");
        if (which == 0)      jf(&b, ",\"device\":\"bp-cuff\",\"sys\":%.0f,\"dia\":%.0f,\"pulse\":%.0f}", p->sbp + gauss(&s->rng) * 2, p->dbp + gauss(&s->rng) * 2, p->hr);
        else if (which == 1) jf(&b, ",\"device\":\"thermometer\",\"temp_c\":%.1f}", p->temp + 0.1 * gauss(&s->rng));
        else                 jf(&b, ",\"device\":\"pulse-oximeter\",\"spo2\":%.0f,\"pulse\":%.0f}", p->spo2, p->hr);
        break; }
    case K_PUMP: {
        double rate = 125.0;
        s->infused += rate * (double)el / 3600000.0;
        hdr(s, &b, now_ms, "pump");
        jf(&b, ",\"state\":\"infusing\",\"drug\":\"%s\",\"rate_ml_h\":%.0f,\"vtbi_ml\":500,\"infused_ml\":%.2f,\"occlusion\":false,\"battery_pct\":%.0f}",
           "0.9%-NaCl", rate, s->infused, clampd(100.0 - (double)(now_ms - s->t0_ms) / 120000.0, 5.0, 100.0));
        break; }
    case K_MEDEVT:
        hdr(s, &b, now_ms, "med-admin");
        jf(&b, ",\"drug\":\"%s\",\"dose_mg\":%u,\"route\":\"%s\",\"order\":\"ORD-%06u\",\"scan_ok\":true}",
           pick(&s->rng, DRUGS, 7), 1u + (unsigned)(rnd(&s->rng) % 20u) * 5u, pick(&s->rng, ROUTES, 5), (unsigned)(rnd(&s->rng) % 1000000u));
        break;
    case K_ALARM: rec_alarm(s, &b, now_ms); break;
    case K_LOC: {
        s->v[0] = clampd(s->v[0] + 0.8 * gauss(&s->rng), 0.0, 40.0);
        s->v[1] = clampd(s->v[1] + 0.8 * gauss(&s->rng), 0.0, 25.0);
        hdr(s, &b, now_ms, "location");
        jf(&b, ",\"zone\":\"ICU-%u\",\"x_m\":%.1f,\"y_m\":%.1f,\"rssi\":%d}", 1 + p->pid % 12, s->v[0], s->v[1], -55 - (int)(10.0 * urand(&s->rng)));
        break; }
    case K_AUDIT:
        hdr(s, &b, now_ms, "audit");
        jf(&b, ",\"event\":\"%s\",\"user\":\"u%03u\"}", pick(&s->rng, LOGS, 6), (unsigned)(rnd(&s->rng) % 200u));
        break;
    case K_BULK_FW: case K_BULK_IMG: case K_BULK_GENOME: case K_BULK_AUDIO: rec_bulk(s, &b, now_ms, s->kind); break;
    case K_HEARTBEAT:
        hdr(s, &b, now_ms, "heartbeat");
        jf(&b, ",\"uptime_s\":%llu,\"rssi\":%d,\"fw\":\"1.4.2\",\"status\":\"ok\"}", (unsigned long long)((now_ms - s->t0_ms) / 1000), -50 - (int)(15.0 * urand(&s->rng)));
        break;
    case K_TIMESYNC:
        hdr(s, &b, now_ms, "time-sync");
        jf(&b, ",\"offset_ms\":%.1f,\"drift_ppm\":%.2f}", 3.0 * gauss(&s->rng), 8.0 + 0.5 * gauss(&s->rng));
        break;
    case K_BATT:
        hdr(s, &b, now_ms, "diagnostics");
        jf(&b, ",\"battery_pct\":%.0f,\"battery_v\":%.2f,\"cpu_temp_c\":%.1f,\"sensor_ok\":true,\"leads_off\":false}",
           clampd(100.0 - (double)(now_ms - s->t0_ms) / 90000.0, 5.0, 100.0), 3.7 + 0.02 * gauss(&s->rng), 41.0 + 2.0 * gauss(&s->rng));
        break;
    case K_AMBIENT:
        s->v[0] = clampd(s->v[0] * 0.98 + 0.02 * 22.0 + 0.05 * gauss(&s->rng), 18.0, 28.0);
        hdr(s, &b, now_ms, "ambient");
        jf(&b, ",\"temp_c\":%.1f,\"humidity_pct\":%.0f,\"co2_ppm\":%.0f,\"pressure_hpa\":%.1f}",
           s->v[0], 45.0 + 4.0 * gauss(&s->rng), 600.0 + 80.0 * gauss(&s->rng), 1013.0 + 1.5 * gauss(&s->rng));
        break;
    case K_COLD: {
        int door = (s->seq % 17) == 0;                                  /* now and then the door opens */
        s->v[0] = clampd(s->v[0] * 0.9 + 0.1 * (door ? 7.5 : 4.0) + 0.05 * gauss(&s->rng), 2.0, 8.5);
        hdr(s, &b, now_ms, "cold-chain");
        jf(&b, ",\"fridge\":\"F-%02u\",\"temp_c\":%.2f,\"door_open\":%s,\"in_range\":%s}", 1 + p->pid % 9,
           s->v[0], door ? "true" : "false", s->v[0] < 8.0 ? "true" : "false");
        break; }
    case K_IMPLANT:
        hdr(s, &b, now_ms, "icd-telemetry");
        jf(&b, ",\"lead_impedance_ohm\":%.0f,\"battery_v\":%.2f,\"pacing_pct\":%.1f,\"af_burden_pct\":%.1f,\"episodes\":%u}",
           520.0 + 15.0 * gauss(&s->rng), 2.95 - (double)(now_ms - s->t0_ms) / 6.0e8, 3.0 + 0.4 * gauss(&s->rng), 0.5 + 0.1 * fabs(gauss(&s->rng)),
           (unsigned)(s->seq / 40));
        break;
    case K_ASSET:
        hdr(s, &b, now_ms, "asset-scan");
        jf(&b, ",\"tag\":\"AT-%05u\",\"asset\":\"%s\",\"room\":\"R-%u\",\"status\":\"in-use\"}", (unsigned)(rnd(&s->rng) % 100000u),
           (rnd(&s->rng) & 1) ? "infusion-pump" : "wheelchair", 100u + (unsigned)(rnd(&s->rng) % 40u));
        break;
    case K_DIAG: {
        size_t k = (size_t)(rnd(&s->rng) % 7);
        double v = LO[k] + (HI[k] - LO[k]) * urand(&s->rng) * 1.15;
        hdr(s, &b, now_ms, "lab-result");
        jf(&b, ",\"analyte\":\"%s\",\"value\":%.2f,\"unit\":\"%s\",\"flag\":\"%s\",\"specimen\":\"S-%07u\"}", ANALYTES[k], v, UNITS[k],
           v > HI[k] ? "H" : v < LO[k] ? "L" : "N", (unsigned)(rnd(&s->rng) % 10000000u));
        break; }
    case K_QC:
        hdr(s, &b, now_ms, "qc");
        jf(&b, ",\"control\":\"L%u\",\"measured\":%.3f,\"target\":1.000,\"cv_pct\":%.2f,\"pass\":true}", 1u + (unsigned)(rnd(&s->rng) % 3u),
           1.0 + 0.01 * gauss(&s->rng), 1.0 + 0.2 * fabs(gauss(&s->rng)));
        break;
    case K_PROX:
        hdr(s, &b, now_ms, "proximity");
        jf(&b, ",\"peer\":\"B-%04X\",\"dist_m\":%.1f,\"dur_s\":%u,\"rssi\":%d}", (unsigned)(rnd(&s->rng) & 0xFFFF), 0.5 + 4.0 * urand(&s->rng),
           (unsigned)(5u + rnd(&s->rng) % 120u), -60 - (int)(25.0 * urand(&s->rng)));
        break;
    case K_EVENT:
        hdr(s, &b, now_ms, s->type);
        jf(&b, ",\"event\":\"%s\",\"status\":\"ok\",\"version\":%u}", s->type, 1u + (s->seq % 4u));
        break;
    case K_FIELDS: rec_fields(s, &b, now_ms); break;
    default:
        s->v[0] = clampd(s->v[0] + 1.5 * gauss(&s->rng), 0.0, 100.0);
        hdr(s, &b, now_ms, s->type);
        jf(&b, ",\"value\":%.2f}", s->v[0]);
        break;
    }
    if (b.ovf) { out[0] = '\0'; return 0; }
    return b.n;
}
