/*
 * file_load.c - reads a whole file into memory (up to 1 MiB) for policy and registry loading.
 */
#include "rv2_core.h"
#include <stdio.h>
#include <stdlib.h>

#define MAX_FILE (1u << 20)

int rv2_read_file(const char *path, char **buf, size_t *len) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    char *b = malloc(MAX_FILE + 1);
    if (!b) { fclose(f); return -1; }
    size_t n = fread(b, 1, MAX_FILE + 1, f);
    int bad = ferror(f) || n > MAX_FILE;
    fclose(f);
    if (bad) { free(b); return -1; }
    b[n] = 0; *buf = b; if (len) *len = n;
    return 0;
}
