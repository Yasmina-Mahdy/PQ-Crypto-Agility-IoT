#ifndef RV2_WEAR_H
#define RV2_WEAR_H
/* Wear-rekey manager (FR-13): per-key byte/record counters and rekey requests.
 * Entirely separate from rho: it never reads or changes a session mode. Plain C11. */
#include <stdint.h>

typedef enum {
    RV2_WEAR_OK,            /* below the request threshold */
    RV2_WEAR_REQUEST,       /* threshold crossed NOW (reported once): gateway should rekey */
    RV2_WEAR_PENDING,       /* requested earlier, not yet rekeyed, still below the limit */
    RV2_WEAR_AT_LIMIT       /* limit reached: gateway must not send more under this key */
} rv2_wear_state;

typedef struct {
    uint64_t bytes, records;                     /* saturating */
    uint64_t bytes_limit, records_limit, bytes_req, records_req;
    int requested;
} rv2_wear;

/* Limits are policy values (PLACEHOLDER). fraction in (0,1]; limits >= 1. */
void rv2_wear_init(rv2_wear *w, double bytes_limit, double records_limit, double request_fraction);
/* Add traffic to the counters and return the state: OK, REQUEST (rekey now), PENDING or AT_LIMIT. */
rv2_wear_state rv2_wear_add(rv2_wear *w, uint64_t bytes, uint64_t records);
void rv2_wear_reset(rv2_wear *w);               /* IF-8: key was replaced */
#endif
