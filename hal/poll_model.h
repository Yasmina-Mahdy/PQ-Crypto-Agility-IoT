#ifndef PQ_POLL_MODEL_H
#define PQ_POLL_MODEL_H

/*
 * poll_model.h -- theoretical job-time model of the two accelerators (header only, like dma_irq.h).
 * The derivation, every constant and where it comes from: docs/hardware/POLL_WINDOW.md section 2.
 *
 *   expected(in, out) = max( setup + units x cycles_per_unit / fclk ,  max(in, out) / (axi_bytes_per_cycle x fclk) )
 *
 * AES-GCM : unit = one 16-byte block (the longer of the input and output stream, plus the GCM length block).
 * Keccak  : unit = one rate block absorbed (136 B = SHA3-256); a squeeze that needs more output blocks adds
 *           cycles_extra each (a permutation without the absorb).
 * fclk comes from the board config (aes_clk_hz / keccak_clk_hz: the clocks the loader checks), the data-path width
 * from the block designs (fpga/bd/merged_*.tcl). The cycle counts are TWO different things, kept apart on purpose:
 *   rtl_cycles    what the RTL needs by itself, counted from the .v sources (a floor, never above the truth);
 *   cycles_per_unit  what the model uses: the RTL number where it explains the measurement (Keccak), otherwise the number
 *                 fitted to the KR260 measurement (AES: ~3.0 against rtl 1.0; the difference is DMA burst / HP-port overhead,
 *                 not the core). To be re-fitted from the board run (docs/hardware/POLL_WINDOW.md section 2.4).
 */
#include <string.h>
#include "board_config.h"

/* no libm: these builds do not all link -lm */
static inline double pq_m_floor(double x) { double t = (double)(long long)x; return t > x ? t - 1.0 : t; }
static inline double pq_m_ceil(double x)  { double t = (double)(long long)x; return t < x ? t + 1.0 : t; }

typedef struct {
    int         valid;              /* 0 = no model (unknown engine / board): the strategies fall back to the fixed window */
    const char *name;
    double      fclk_hz;            /* from the board config */
    double      block_bytes;        /* AES 16, Keccak 136 (rate of SHA3-256) */
    double      rtl_cycles;         /* per unit, from the RTL alone (floor) */
    double      cycles_per_unit;    /* used by expected() */
    double      cycles_extra;       /* Keccak: one more squeeze permutation; AES: 0 */
    double      setup_us;           /* per job, fixed: start-up of the DMA channels + core pipeline fill. ESTIMATE until fitted on a board */
    double      axi_bytes;          /* narrowest data link of the DMA path, bytes per cycle (one direction) */
    int         is_keccak;
} pq_model_t;

/* AES: DMA 128 bit (fpga/bd/merged_*.tcl c_m_axi_*_data_width 128); the KR260's HP port (SAXIGP2) is 128 bit, the PYNQ-Z2's
 * HP ports are 64 bit (PCW_S_AXI_HP0_DATA_WIDTH 64) so the link is 8 B/cycle there. */
static inline pq_model_t pq_model_aes(const pq_board_t *b) {
    pq_model_t m; memset(&m, 0, sizeof m);
    if (!b || !b->aes_clk_hz) return m;
    m.valid = 1; m.name = "aes-gcm"; m.fclk_hz = (double)b->aes_clk_hz; m.block_bytes = 16.0;
    m.rtl_cycles = 1.0;                      /* aes_pipe.v / gcm_core.v: one 16-byte beat per clock once the pipeline is full */
    m.cycles_per_unit = 3.0;                 /* fitted: KR260 64 KB in ~126 us (docs/hardware/POLL_WINDOW.md 2.4) */
    m.cycles_extra = 0.0;
    m.setup_us = 3.0;                        /* fitted with the line above; the RTL's own part (key schedule 19 + pipe 15 + J0) is ~0.4 us */
    m.axi_bytes = strcmp(b->name, "pynqz2") == 0 ? 8.0 : 16.0;
    if (b->model_aes_cycles > 0) m.cycles_per_unit = b->model_aes_cycles;      /* board's measured fit (board_config.h) */
    if (b->model_aes_setup_us > 0) m.setup_us = b->model_aes_setup_us;
    return m;
}

/* Keccak: DMA 64 bit (c_m_axi_*_data_width 64), both boards. Per rate block, serial: 17 lanes absorbed (1 lane/cycle,
 * rate 136 B = 17 x 8 B) + 1 load + 1 start + 24 rounds (Permute.v: counter 0..23, one round per clock) + 1 done/output
 * = 44, +1 hand-over = 45 cycles = 0.18 us at 250 MHz. SHA3_v2.v overlaps the absorb of block n+1 with the permutation of
 * block n, so a long message can approach 27 cycles/block (24 + 3): unverified, so the model keeps the serial number
 * (never under-predicts, which is the safe side for a poll window). */
static inline pq_model_t pq_model_keccak(const pq_board_t *b) {
    pq_model_t m; memset(&m, 0, sizeof m);
    if (!b || !b->keccak_clk_hz) return m;
    m.valid = 1; m.name = "keccak"; m.fclk_hz = (double)b->keccak_clk_hz; m.block_bytes = 136.0; m.is_keccak = 1;
    m.rtl_cycles = 27.0;                     /* overlapped lower bound: 24 rounds + load/start/done */
    m.cycles_per_unit = 45.0;                /* serial: 17 absorb + 1 + 1 + 24 + 1 + 1 */
    m.cycles_extra = 27.0;                   /* one squeeze permutation */
    m.setup_us = 1.0;                        /* ESTIMATE: DMA channel start-up, nothing measured yet */
    m.axi_bytes = 8.0;
    if (b->model_keccak_cycles > 0) m.cycles_per_unit = b->model_keccak_cycles;  /* board's measured fit (board_config.h) */
    return m;
}

/* Expected duration of one job in microseconds (start of the DMA to IOC). in/out = bytes through MM2S / S2MM. */
static inline double pq_model_expected_us(const pq_model_t *m, double in_bytes, double out_bytes) {
    if (!m || !m->valid || m->fclk_hz <= 0) return 0.0;
    double units, cycles;
    if (m->is_keccak) {
        units = pq_m_floor(in_bytes / m->block_bytes) + 1.0;                       /* the pad always adds a block */
        double sq = pq_m_ceil(out_bytes / m->block_bytes) - 1.0;                   /* first output block comes with the last absorb */
        cycles = units * m->cycles_per_unit + (sq > 0 ? sq * m->cycles_extra : 0.0);
    } else {
        double n = in_bytes > out_bytes ? in_bytes : out_bytes;
        units = pq_m_ceil(n / m->block_bytes) + 1.0;                               /* + the GCM length block */
        cycles = units * m->cycles_per_unit;
    }
    double t = m->setup_us + cycles / m->fclk_hz * 1e6;
    double big = in_bytes > out_bytes ? in_bytes : out_bytes;
    double bw = big / (m->axi_bytes * m->fclk_hz) * 1e6;                      /* data cannot move faster than the link */
    return t > bw ? t : bw;
}

#endif /* PQ_POLL_MODEL_H */
