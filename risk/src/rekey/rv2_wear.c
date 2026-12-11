/*
 * rv2_wear.c - counts the bytes and records sent under one key and reports when the
 * session should be rekeyed.
 */
#include "rv2_wear.h"

static uint64_t to_u64(double d) { return d >= 18446744073709551615.0 ? UINT64_MAX : d < 1.0 ? 1 : (uint64_t)d; }
static uint64_t sat_add(uint64_t a, uint64_t b) { return a > UINT64_MAX - b ? UINT64_MAX : a + b; }

void rv2_wear_init(rv2_wear *w, double bl, double rl, double frac) {
    w->bytes = w->records = 0; w->requested = 0;
    w->bytes_limit = to_u64(bl); w->records_limit = to_u64(rl);
    w->bytes_req = to_u64(bl * frac); w->records_req = to_u64(rl * frac);
}
rv2_wear_state rv2_wear_add(rv2_wear *w, uint64_t bytes, uint64_t records) {
    w->bytes = sat_add(w->bytes, bytes); w->records = sat_add(w->records, records);
    if (w->bytes >= w->bytes_limit || w->records >= w->records_limit) return RV2_WEAR_AT_LIMIT;
    if (w->bytes >= w->bytes_req || w->records >= w->records_req) {
        if (w->requested) return RV2_WEAR_PENDING;
        w->requested = 1; return RV2_WEAR_REQUEST;
    }
    return RV2_WEAR_OK;
}
void rv2_wear_reset(rv2_wear *w) { w->bytes = w->records = 0; w->requested = 0; }
