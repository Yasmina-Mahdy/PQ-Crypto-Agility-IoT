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
 * Path: $PQ_FPGA_STATE_FILE, default /run/pq_fpga_personality. Header only.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FPGA_STATE_FILE_DEFAULT "/run/pq_fpga_personality"

static inline const char *fpga_state_path(void)
{
    const char *p = getenv("PQ_FPGA_STATE_FILE");
    return (p && *p) ? p : FPGA_STATE_FILE_DEFAULT;
}

/* 1: the file exists and names `design`; 0: it exists and names something else ("none", the other
 * design); -1: there is no file (no loader in use). */
static inline int fpga_state_is(const char *design)
{
    FILE *f = fopen(fpga_state_path(), "r");
    if (!f) return -1;
    char t[32] = "";
    if (!fgets(t, sizeof t, f)) t[0] = '\0';
    fclose(f);
    t[strcspn(t, " \t\r\n")] = '\0';
    if (strcmp(t, "combined") == 0)                       /* both designs are loaded together */
        return strcmp(design, "aes") == 0 || strcmp(design, "keccak") == 0;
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
