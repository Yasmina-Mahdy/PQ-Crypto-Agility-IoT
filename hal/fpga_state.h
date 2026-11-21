#ifndef FPGA_STATE_H
#define FPGA_STATE_H

/*
 * fpga_state.h -- which FPGA design is loaded, as recorded by the loader.
 *
 * The AES-GCM and Keccak designs are separate bitstreams at overlapping addresses (AES-GCM's
 * cipher registers sit where the Keccak design has its DMA engine, and the other way round), and
 * neither has an ID register. So a HAL must not "try" the hardware to find out: register writes
 * meant for one design program the other. scripts/fpga_swap.sh writes the name of the design it
 * loaded ("aes" / "keccak"; "none" while it is switching) to this file, and the HALs read it:
 *
 *   file present   a HAL touches the hardware only if the file names its own design
 *   file absent    no loader in use: old behaviour (the HAL tries the hardware, then self-tests)
 *
 * Values: "aes", "keccak", "none", and "combined" = ONE bitstream holding both designs at
 * non-overlapping addresses (no swapping): both HALs may touch the hardware. Before "combined" was
 * known, fpga_state_is() compared the file text only with the asked-for name, so "combined" matched
 * neither "aes" nor "keccak" and both HALs silently stayed in software. Any other text is still
 * "not this design" (0).
 *
 * "combined" counts as loaded ONLY with a combined board preset (PQ_BOARD=kr260_combined or pynqz2). With any other
 * preset (kr260, which is also the default when PQ_BOARD is unset, or an unknown name) the preset's addresses are the
 * single-design ones, and on the combined bitstream those are other cores: the kr260 preset's Keccak DMA/core
 * addresses are the combined AES core and AES DMA (0xA000_0000 / 0xA001_0000), so the Keccak self-test would write the
 * AES DMA's DMACR. fpga_state_is() then answers 0 ("not loaded") for both designs, and logs one line per process
 * naming PQ_BOARD. fpga_state_is_combined() still reports the file as it is (the gateway uses it for its own message).
 *
 * Path: $PQ_FPGA_STATE_FILE, default /run/pq_fpga_personality. Header only.
 */

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "board_config.h"

#define FPGA_STATE_FILE_DEFAULT "/run/pq_fpga_personality"

/* One process-wide flag (weak: one copy however many files include this header), so the line is printed once. */
__attribute__((weak)) _Atomic int fpga_state_preset_warned;

static inline const char *fpga_state_path(void)
{
    const char *p = getenv("PQ_FPGA_STATE_FILE");
    return (p && *p) ? p : FPGA_STATE_FILE_DEFAULT;
}

/* "combined" on the selected preset: 1 = usable (a combined preset), 0 = not (single-design or unknown preset; logged once). */
static inline int fpga_state_combined_preset_ok(void)
{
    const pq_board_t *b = pq_board_get();
    if (b && b->combined) return 1;
    if (!atomic_exchange(&fpga_state_preset_warned, 1)) {
        const char *e = getenv("PQ_BOARD");
        char who[96];
        if (e && *e) snprintf(who, sizeof who, "PQ_BOARD=%.60s", e);
        else         snprintf(who, sizeof who, "PQ_BOARD unset (= kr260)");
        fprintf(stderr, "fpga_state: %s says \"combined\" but %s is not a combined preset: AES-GCM and Keccak hardware "
                        "NOT used (single-design addresses are other cores on the combined bitstream). Set "
                        "PQ_BOARD=kr260_combined (KR260) or PQ_BOARD=pynqz2 (PYNQ-Z2).\n", fpga_state_path(), who);
    }
    return 0;
}

/* 1: the file exists and names `design`; 0: it exists and names something else ("none", the other
 * design), or says "combined" while the board preset is not a combined one; -1: there is no file (no loader in use). */
static inline int fpga_state_is(const char *design)
{
    FILE *f = fopen(fpga_state_path(), "r");
    if (!f) return -1;
    char t[32] = "";
    if (!fgets(t, sizeof t, f)) t[0] = '\0';
    fclose(f);
    t[strcspn(t, " \t\r\n")] = '\0';
    if (strcmp(t, "combined") == 0) {                     /* both designs are loaded together */
        if (strcmp(design, "aes") != 0 && strcmp(design, "keccak") != 0) return 0;
        return fpga_state_combined_preset_ok();
    }
    return strcmp(t, design) == 0;
}

/* 1: the state file says exactly "combined" (one bitstream with both designs); 0: it exists and says something else;
 * -1: there is no file. */
static inline int fpga_state_is_combined(void)
{
    FILE *f = fopen(fpga_state_path(), "r");
    if (!f) return -1;
    char t[32] = "";
    if (!fgets(t, sizeof t, f)) t[0] = '\0';
    fclose(f);
    t[strcspn(t, " \t\r\n")] = '\0';
    return strcmp(t, "combined") == 0;
}

#endif /* FPGA_STATE_H */
