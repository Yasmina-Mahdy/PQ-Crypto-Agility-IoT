#include "rv2_core.h"
#include <time.h>

static double sys_days(void *ctx) { (void)ctx; return (double)time(NULL) / RV2_SECONDS_PER_DAY; }
rv2_clock rv2_clock_system(void) { rv2_clock c = { sys_days, NULL }; return c; }
