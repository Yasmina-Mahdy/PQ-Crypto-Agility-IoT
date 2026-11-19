/* test_fpga_state.c - the state file (hal/fpga_state.h) values, including "combined". PC only. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "fpga_state.h"

static int run = 0, pass = 0;
#define CHECK(label, expr) do { run++; if (expr) { pass++; printf("  PASS  %s\n", label); } \
    else printf("  FAIL  %s  (line %d)\n", label, __LINE__); } while (0)

static void put(const char *path, const char *text) {
    FILE *f = fopen(path, "w"); if (!f) { perror(path); exit(2); }
    fputs(text, f); fclose(f);
}

int main(void) {
    char path[] = "/tmp/pq_state_testXXXXXX";
    int fd = mkstemp(path); if (fd < 0) { perror("mkstemp"); return 2; }
    close(fd);
    setenv("PQ_FPGA_STATE_FILE", path, 1);

    printf("=== test_fpga_state ===\n");
    put(path, "aes\n");
    CHECK("aes: aes=1 keccak=0", fpga_state_is("aes") == 1 && fpga_state_is("keccak") == 0);
    put(path, "keccak\n");
    CHECK("keccak: aes=0 keccak=1", fpga_state_is("aes") == 0 && fpga_state_is("keccak") == 1);
    put(path, "none\n");
    CHECK("none: both 0", fpga_state_is("aes") == 0 && fpga_state_is("keccak") == 0);
    put(path, "combined\n");
    CHECK("combined: both designs accepted", fpga_state_is("aes") == 1 && fpga_state_is("keccak") == 1);
    put(path, "combined");
    CHECK("combined without newline", fpga_state_is("aes") == 1 && fpga_state_is("keccak") == 1);
    put(path, "combined \t\r\n");
    CHECK("combined with trailing whitespace", fpga_state_is("aes") == 1);
    put(path, "combinedX\n");
    CHECK("near-miss text is not combined", fpga_state_is("aes") == 0 && fpga_state_is("keccak") == 0);
    put(path, "combined\n");
    CHECK("combined is not any other design name", fpga_state_is("none") == 0 && fpga_state_is("combined") == 0);
    unlink(path);
    CHECK("no file: -1 (no loader in use)", fpga_state_is("aes") == -1);

    printf("\n%d/%d passed\n", pass, run);
    return pass == run ? 0 : 1;
}
