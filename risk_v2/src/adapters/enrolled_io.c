/* Adapter: writes the engine's enrolled_for list to a file (the core does no file I/O). Atomic: a temp file, then rename. */
#include "rv2_engine.h"
#include <stdio.h>

int rv2_enrolled_for_save(rv2_engine *e, const char *path) {
    char tmp[600], dev[64], type[64];
    if (!e || !path || snprintf(tmp, sizeof tmp, "%s.tmp", path) >= (int)sizeof tmp) return -1;
    FILE *f = fopen(tmp, "wb");
    if (!f) return -1;
    fputs("{\"enrolled_for\": [", f);
    for (size_t i = 0; rv2_enrolled_for_get(e, i, dev, type) == 0; i++)
        fprintf(f, "%s\n  {\"device\": \"%s\", \"type\": \"%s\"}", i ? "," : "", dev, type);
    fputs("\n]}\n", f);
    int bad = fflush(f) != 0;
    bad |= fclose(f) != 0;
    if (bad || rename(tmp, path) != 0) { remove(tmp); return -1; }
    return 0;
}
