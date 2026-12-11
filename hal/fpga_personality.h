#ifndef FPGA_PERSONALITY_H
#define FPGA_PERSONALITY_H

/*
 * fpga_personality.h -- switch the FPGA between the AES-GCM and the Keccak design.
 *
 * Until there is one bitstream with both accelerators they are separate full bitstreams, and only one
 * can be loaded. AES-GCM encrypts every record of every session (classical and PQ); Keccak speeds up the
 * SHA-3/SHAKE inside PQ handshakes and PQ rekeys (ML-KEM, ML-DSA), which come in short bursts. Policy:
 *
 *   AES-GCM is the default design. When PQ handshakes are pending (fpga_pq_begin), switch to Keccak so
 *   they run as a batch; once none has been pending for `grace_ms`, switch back. At least `dwell_ms`
 *   passes between two switches (no thrashing with mixed traffic).
 *
 * Nothing waits for the FPGA: whichever accelerator is not loaded (and both, during a switch) is served
 * in software by its HAL. A switch, run by this module's own thread:
 *   1. quiesce:  take the AES-GCM hardware lock and detach it; suspend Keccak (a job in flight finishes)
 *   2. load:     run the loader (scripts/fpga_swap.sh aes|keccak), which records the loaded design in
 *                the state file (fpga_state.h)
 *   3. release the AES-GCM lock; attach the loaded design only after its known-answer self-test passes
 *      (else it stays in software and the state is FPGA_NONE)
 * After a failed switch the next attempt waits twice as long (dwell x 2, x 4, ... up to 60 s) until one
 * succeeds, so a board without a working bitstream is not reloaded every few seconds.
 *
 * The hardware steps are a table of functions (fpga_ops_t) so the policy can be tested without a board.
 * One process owns the FPGA while switching is on (other processes would keep stale mappings).
 * fpga_pq_begin/end are cheap no-ops until fpga_personality_start is called.
 */

#include <stdint.h>

typedef enum { FPGA_NONE = 0, FPGA_AES = 1, FPGA_KECCAK = 2 } fpga_design_t;

typedef struct {
    int  (*quiesce_aes)(void);           /* take the AES hardware lock, detach; 0 = lock held */
    void (*release_aes)(void);           /* release that lock (the hardware stays detached) */
    int  (*attach_aes)(void);            /* known-answer test; 0 = AES hardware in use again */
    int  (*suspend_keccak)(void);        /* stop using the Keccak hardware; 0 = done, non-zero = a Keccak job is still in flight:
                                          * NOT suspended, the switch is abandoned (nothing is loaded, AES is put back) */
    int  (*attach_keccak)(void);         /* self-test; 0 = Keccak hardware in use again */
    int  (*load)(fpga_design_t d);       /* load that bitstream; 0 = loaded */
} fpga_ops_t;

typedef struct {
    uint32_t dwell_ms;                   /* at least this long between two switches (default 2000) */
    uint32_t grace_ms;                   /* no PQ handshake pending for this long -> back to AES (default 500) */
    uint32_t wait_ms;                    /* fpga_pq_begin may wait this long for Keccak (default 0: never wait) */
    int      manual;                     /* 1: no automatic switching (console / fpga_request only) */
} fpga_policy_t;

typedef struct {
    fpga_design_t current;
    int           switching;
    int           manual;
    int           pq_pending;
    unsigned long swaps, swap_failures;
    double        last_swap_ms, total_swap_ms, max_swap_ms;
    double        ms_in[3];              /* time spent with each design loaded (index fpga_design_t) */
} fpga_stats_t;

/* Start the policy thread. `initial` is what is loaded now (FPGA_NONE: unknown -> load AES first).
 * 0, or -1 (no thread). */
int  fpga_personality_start(const fpga_ops_t *ops, const fpga_policy_t *policy, fpga_design_t initial);
/* Stop the FPGA design manager. */
void fpga_personality_stop(void);
/* Return 1 if the FPGA design manager is running. */
int  fpga_personality_active(void);

/* Around the key exchange + authentication of a PQ handshake or PQ rekey. */
void fpga_pq_begin(void);
/* Tell the FPGA design manager that a post-quantum operation has finished. */
void fpga_pq_end(void);

/* Ask for a design now (sets manual mode); FPGA_NONE returns to automatic switching. */
void fpga_request(fpga_design_t d);

/* Copy out the FPGA design-switch statistics. */
void fpga_get_stats(fpga_stats_t *out);
/* Name of an FPGA design, for logs. */
const char *fpga_design_name(fpga_design_t d);

#endif /* FPGA_PERSONALITY_H */
