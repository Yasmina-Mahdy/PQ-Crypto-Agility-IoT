#ifndef FPGA_SETUP_H
#define FPGA_SETUP_H

/*
 * fpga_setup.h -- what the gateway's FPGA set-up (rt_fpga_setup) does for each state of the loader's state file, as a plan
 * that can be tested without the gateway or a board. Header only.
 *
 *   state "aes" / "keccak" / "none" / no file   exactly the single-design behaviour the gateway always had (the legacy fields
 *                                               below are the old code's decisions, moved here unchanged)
 *   state "combined" on a combined board        ONE bitstream with both engines: attach the AES hardware (ON BY DEFAULT here, see
 *                                               fpga_aes_choose; --aes-sw turns it off), leave
 *                                               Keccak on hardware (it attaches itself in hal_keccak_init, independently of AES),
 *                                               do NOT suspend Keccak, do NOT start the switcher
 *   state "combined" on a non-combined board    board mismatch: the addresses would be wrong (the single-design kr260 preset has
 *                                               the Keccak windows where the combined AES core and DMA sit). BOTH engines stay in
 *                                               software, with a message; nothing touches the hardware
 *   --fpga-swap with state combined, or a combined board preset   REFUSED with a message, nothing changed
 *
 * A "combined board" is a preset with pq_board_t.combined = 1 (pynqz2, kr260_combined).
 *
 * Whether AES-GCM records go to the hardware at all is decided first, by fpga_aes_choose() (below), and its result is the
 * aes_hw input of the plan:
 *   --aes-hw                                    hardware (forced on, any design; as before)
 *   --aes-sw                                    software (forced off: the "FPGA off" runs), wins over the default
 *   neither, state "combined" + combined preset hardware BY DEFAULT (Keccak already works this way)
 *   neither, anything else                      software (no state file, a single design, or a non-combined preset: unchanged)
 * fpga_aes_line() is the one start-up line saying which backend and why.
 */
#include <stdio.h>
#include <string.h>
#include "board_config.h"
#include "fpga_personality.h"

typedef struct {
    int st_aes, st_kec;          /* fpga_state_is("aes") / ("keccak"): 1 yes, 0 no, -1 no state file */
    int st_comb;                 /* fpga_state_is_combined(): 1 / 0 / -1 */
    const pq_board_t *board;     /* pq_board_get(); NULL = unknown board */
    int fpga_swap, aes_hw;       /* --fpga-swap, --aes-hw */
    const char *loaded_opt;      /* --fpga-loaded aes|keccak, or NULL */
} fpga_setup_in_t;

typedef struct {
    int refuse;                  /* --fpga-swap refused: do nothing, exit with the message */
    int combined;                /* state combined on a combined board: both engines on hardware */
    int mismatch;                /* state combined on a non-combined board: both engines in software */
    fpga_design_t initial;       /* the design the state says is loaded (legacy meaning) */
    int warn_no_record;          /* legacy: no state file and no --fpga-loaded */
    int hw_backend;              /* make BACKEND_HW the default so the HAL serves in software while detached */
    int attach_aes;              /* probe/attach the AES hardware now */
    int detach_aes;              /* AES requested but not to be used: detach it */
    int suspend_keccak;          /* drop the Keccak hardware (software until switched in) */
    int keccak_sw;               /* force the Keccak backend to software BEFORE hal_keccak_init (mismatch) */
    int start_switcher;          /* start the fpga_personality switcher */
    char msg[360];               /* what to tell the user (refusal, mismatch or the combined notice); "" for the legacy states */
} fpga_setup_plan_t;

static inline int fpga_board_is_combined(const pq_board_t *b) { return b && b->combined; }

/* 1 if --fpga-swap (or anything that swaps between the single-design aes/keccak apps) must be refused here; msg gets the reason. */
static inline int fpga_swap_refusal(int st_comb, const pq_board_t *board, char *msg, size_t n)
{
    if (st_comb != 1 && !fpga_board_is_combined(board)) return 0;
    snprintf(msg, n, "FPGA: swapping refused: %s. A combined bitstream has the AES and Keccak engines in the PL at once, so there is nothing to swap, "
                     "and the swap script would load the single-design aes/keccak apps (wrong clocks and addresses). Nothing was changed. "
                     "Load the combined bitstream (scripts/fpga_swap.sh combined) and run without --fpga-swap.",
             st_comb == 1 ? "the state file says \"combined\"" : "the selected board preset is a combined one");
    return 1;
}

static inline void fpga_setup_plan(const fpga_setup_in_t *in, fpga_setup_plan_t *p)
{
    memset(p, 0, sizeof *p);
    if (fpga_swap_refusal(in->st_comb, in->board, p->msg, sizeof p->msg) && in->fpga_swap) { p->refuse = 1; return; }
    p->msg[0] = '\0';

    if (in->st_comb == 1) {
        p->hw_backend = in->aes_hw;
        p->initial = FPGA_NONE;
        if (fpga_board_is_combined(in->board)) {
            p->combined = 1;
            p->attach_aes = in->aes_hw;
            snprintf(p->msg, sizeof p->msg, "FPGA: combined bitstream (%s): AES-GCM and Keccak both on the hardware, each attached on its own; no switching",
                     in->board->name);
        } else {
            p->mismatch = 1;
            p->detach_aes = in->aes_hw;
            p->suspend_keccak = 1;
            p->keccak_sw = 1;
            snprintf(p->msg, sizeof p->msg, "FPGA: the state file says \"combined\" but the board preset is %s%s%s, which is not a combined one: its addresses "
                     "would be wrong for this bitstream. AES-GCM and Keccak stay in SOFTWARE. Set PQ_BOARD=kr260_combined (KR260) or "
                     "PQ_BOARD=pynqz2 (PYNQ-Z2).",
                     in->board ? in->board->name : "(unknown)", in->board ? "" : " board", "");
        }
        return;
    }

    /* aes / keccak / none / no file: exactly the old rt_fpga_setup decisions */
    p->initial = in->st_aes == 1 ? FPGA_AES : in->st_kec == 1 ? FPGA_KECCAK : FPGA_NONE;
    if (in->st_aes < 0 && in->loaded_opt)
        p->initial = !strcmp(in->loaded_opt, "keccak") ? FPGA_KECCAK : !strcmp(in->loaded_opt, "aes") ? FPGA_AES : FPGA_NONE;
    p->warn_no_record = in->st_aes < 0 && !in->loaded_opt && (in->aes_hw || in->fpga_swap);
    p->hw_backend = in->aes_hw;
    p->attach_aes = p->initial == FPGA_AES && in->aes_hw;
    p->detach_aes = !p->attach_aes && in->aes_hw;
    p->suspend_keccak = p->initial != FPGA_KECCAK && (in->fpga_swap || p->initial == FPGA_AES);
    p->start_switcher = in->fpga_swap;
}

/* ---- AES-GCM backend: hardware or software, and why ---- */
typedef enum {
    FPGA_AES_WHY_COMBINED_DEFAULT,   /* no flag; state "combined" on a combined preset */
    FPGA_AES_WHY_FLAG_HW,            /* --aes-hw */
    FPGA_AES_WHY_FLAG_SW,            /* --aes-sw */
    FPGA_AES_WHY_NOT_COMBINED        /* no flag; no state file, another design, or a non-combined preset */
} fpga_aes_why_t;
typedef struct { int hw; fpga_aes_why_t why; } fpga_aes_choice_t;

/* flag: +1 = --aes-hw, -1 = --aes-sw, 0 = neither. st_comb = fpga_state_is_combined() (1 / 0 / -1 no file). */
static inline fpga_aes_choice_t fpga_aes_choose(int st_comb, const pq_board_t *board, int flag)
{
    fpga_aes_choice_t c;
    if (flag > 0)      { c.hw = 1; c.why = FPGA_AES_WHY_FLAG_HW; }
    else if (flag < 0) { c.hw = 0; c.why = FPGA_AES_WHY_FLAG_SW; }
    else if (st_comb == 1 && fpga_board_is_combined(board)) { c.hw = 1; c.why = FPGA_AES_WHY_COMBINED_DEFAULT; }
    else               { c.hw = 0; c.why = FPGA_AES_WHY_NOT_COMBINED; }
    return c;
}

/* The start-up line. attached: 1 = the AES hardware is attached, 0 = it is not (did not attach, or its design is not
 * loaded), -1 = not known (set-up not run). A hardware choice that did not attach says "software" first: the HAL serves the
 * records in software until it attaches. */
static inline int fpga_aes_line(char *buf, size_t n, fpga_aes_choice_t c, int st_comb, const pq_board_t *board, int attached)
{
    const char *bn = board ? board->name : "(unknown)";
    char why[200];
    switch (c.why) {
    case FPGA_AES_WHY_FLAG_HW: snprintf(why, sizeof why, "--aes-hw"); break;
    case FPGA_AES_WHY_FLAG_SW: snprintf(why, sizeof why, "--aes-sw"); break;
    case FPGA_AES_WHY_COMBINED_DEFAULT:
        snprintf(why, sizeof why, "default with the combined design: state file \"combined\", preset %s; --aes-sw turns it off", bn); break;
    default:
        snprintf(why, sizeof why, "no combined design: %s, preset %s%s; --aes-hw turns it on",
                 st_comb < 0 ? "no state file" : st_comb == 0 ? "state file not \"combined\"" : "state file \"combined\"", bn,
                 st_comb == 1 && !fpga_board_is_combined(board) ? " is not a combined one" : ""); break;
    }
    if (c.hw && attached == 0)
        return snprintf(buf, n, "AES-GCM backend: software for now, the AES hardware is not attached (hardware chosen: %s)", why);
    return snprintf(buf, n, "AES-GCM backend: %s (%s)", c.hw ? "hardware" : "software", why);
}

/* The steps, through callbacks (the gateway's gw_* functions; fakes in the tests). Each engine is handled on its own: a failing
 * AES attach never stops the Keccak step and the other way round. Returns a bit mask of what FAILED: 1 = AES attach, 2 = Keccak suspend. */
typedef struct {
    void (*set_hw_backend)(void);
    int  (*attach_aes)(void);        /* 0 = attached */
    void (*detach_aes)(void);
    int  (*suspend_keccak)(void);    /* 0 = suspended */
    void (*keccak_force_sw)(void);
} fpga_setup_ops_t;

static inline int fpga_setup_apply(const fpga_setup_plan_t *p, const fpga_setup_ops_t *o)
{
    int failed = 0;
    if (p->hw_backend && o->set_hw_backend) o->set_hw_backend();
    if (p->attach_aes) { if (o->attach_aes && o->attach_aes() != 0) failed |= 1; }
    else if (p->detach_aes && o->detach_aes) o->detach_aes();
    if (p->keccak_sw && o->keccak_force_sw) o->keccak_force_sw();
    if (p->suspend_keccak && o->suspend_keccak && o->suspend_keccak() != 0) failed |= 2;
    return failed;
}

#endif /* FPGA_SETUP_H */
