#ifndef KECCAK_REGS_H
#define KECCAK_REGS_H

#include "../hal/reg_guard.h"

/*
 * keccak_regs.h
 *
 * Register map + limits for the Keccak/SHA-3 accelerator on the KR260.
 * Values come from the Vivado block design keccakBD:
 *
 *   axi_dma_0 (direct register mode, 64-bit, DRE on)  @ 0xA0000000 (64 KB)
 *   keccak_0  (AXI-Lite config + AXI-Stream in/out)   @ 0xA0010000 (64 KB)
 *
 * Data path:  DDR --MM2S--> keccak_0.s_axis ... keccak_0.m_axis --S2MM--> DDR
 * Control  :  PS  --AXI-Lite--> keccak_0 regs (mode, out_lanes), DMA regs
 *
 * The driver does NOT read the two defaults below any more: the base addresses come from the per-board config
 * (hal/board_config.h: pq_board_t.keccak_dma_base / keccak_ip_base; the PYNQ-Z2 has none yet). The values stay here
 * as the KR260 documentation and as the reference the board-config test compares the KR260 preset with.
 * If Vivado re-assigns addresses, override at run time with the env vars KECCAK_DMA_BASE / KECCAK_IP_BASE
 * instead of editing this file.
 */

/* ---------------- base addresses ---------------- */
#define KECCAK_DMA_BASE_DEFAULT   0xA0000000UL
#define KECCAK_IP_BASE_DEFAULT    0xA0010000UL
#define KECCAK_MAP_SIZE           0x10000UL     /* one 64 KB window each */

/* ---------------- keccak_0 AXI-Lite registers (byte offsets) ----------------
 * REG0 MODE      [2:0]  see KECCAK_MODE_*
 * REG1 OUT_LANES [6:0]  1..127 lanes of 8 bytes to squeeze
 * REG2 STATUS    [0] sticky FIFO overflow (write 1 to clear)
 *                [1] output FIFO not empty
 *                [24:16] output FIFO fill level (lanes)
 * REG3 SCRATCH   plain read/write register (used as a bus sanity check)
 */
/* The Keccak core decodes only the low 5 address bits: its register map repeats every 0x20 bytes (see hal/reg_guard.h). The driver refuses any
 * offset that is not 4-byte aligned and below this; the AXI DMA block has its own window, PQ_AXI_DMA_WINDOW. */
#define KECCAK_CORE_WINDOW       0x20u
#define KECCAK_REG_MODE          0x00
#define KECCAK_REG_OUT_LANES     0x04
#define KECCAK_REG_STATUS        0x08
#define KECCAK_REG_SCRATCH       0x0C

#define KECCAK_ST_OVERFLOW       (1u << 0)
#define KECCAK_ST_NOT_EMPTY      (1u << 1)
#define KECCAK_ST_LEVEL(x)       (((x) >> 16) & 0x1FFu)

/* ---------------- modes (match the RTL case statement) ---------------- */
#define KECCAK_MODE_SHA3_224     0
#define KECCAK_MODE_SHA3_256     1
#define KECCAK_MODE_SHA3_384     2
#define KECCAK_MODE_SHA3_512     3
#define KECCAK_MODE_SHAKE128     4
#define KECCAK_MODE_SHAKE256     5
#define KECCAK_NUM_MODES         6

/* ---------------- limits imposed by the RTL ---------------- */
#define KECCAK_MAX_OUT_LANES     127                 /* out_lanes is 7 bits */
#define KECCAK_MAX_OUT_BYTES     (KECCAK_MAX_OUT_LANES * 8)   /* 1016 */
#define KECCAK_FIFO_LANES        256                 /* output FIFO depth */

/* ---------------- AXI DMA (PG021) direct-register-mode offsets ---------------- */
#define DMA_MM2S_DMACR           0x00
#define DMA_MM2S_DMASR           0x04
#define DMA_MM2S_SA              0x18
#define DMA_MM2S_SA_MSB          0x1C
#define DMA_MM2S_LENGTH          0x28
#define DMA_S2MM_DMACR           0x30
#define DMA_S2MM_DMASR           0x34
#define DMA_S2MM_DA              0x48
#define DMA_S2MM_DA_MSB          0x4C
#define DMA_S2MM_LENGTH          0x58

#define DMACR_RS                 (1u << 0)
#define DMACR_RESET              (1u << 2)

#define DMASR_HALTED             (1u << 0)
#define DMASR_IDLE               (1u << 1)
#define DMASR_DMAINTERR          (1u << 4)
#define DMASR_DMASLVERR          (1u << 5)
#define DMASR_DMADECERR          (1u << 6)
#define DMASR_IOC_IRQ            (1u << 12)
#define DMASR_DLY_IRQ            (1u << 13)
#define DMASR_ERR_IRQ            (1u << 14)
#define DMASR_ERRORS             (DMASR_DMAINTERR | DMASR_DMASLVERR | DMASR_DMADECERR)
#define DMASR_IRQ_CLEAR          (DMASR_IOC_IRQ | DMASR_DLY_IRQ | DMASR_ERR_IRQ)

/* ---------------- CTRL / ID / VERSION (B's RTL, same on both boards; offsets from the Keccak core base) ----------------
 * The core's registers alias across the window every 0x20, so a wrong offset silently hits a real register: use exactly these.
 *   CTRL    0x10  bit 0 = soft reset: write 1 (a FULL 32-bit write), it self-clears and is never stored; reads 1 while
 *                 running, so poll until bit 0 reads 0. Clears the core, the input logic, the output FIFO and STATUS
 *                 (overflow, not-empty, level); KEEPS MODE, OUT_LANES and SCRATCH (so the driver's MODE cache stays
 *                 valid). Does NOT touch the DMA.
 *   ID      0x18  0x4B454343 ("KECC"), read-only
 *   VERSION 0x1C  0x00010001, read-only: [31:16] = version, bit 0 = "soft reset present"
 * The soft reset is only issued when ID reads KECCAK_ID_VALUE AND VERSION bit 0 is set (see keccak_hw.c): on an old
 * bitstream 0x10/0x18/0x1C may alias real registers. */
#define KECCAK_REG_CTRL            0x10
#define KECCAK_CTRL_SOFT_RESET     (1u << 0)
#define KECCAK_REG_ID              0x18
#define KECCAK_ID_VALUE            0x4B454343u
#define KECCAK_REG_VERSION         0x1C
#define KECCAK_VERSION_SOFT_RESET  (1u << 0)
#define KECCAK_VERSION_NUMBER(v)   (((v) >> 16) & 0xFFFFu)

/* Every offset defined here lies inside its window and is word aligned (a failure here is a real bug, not a test to silence). */
#define KECCAK_REGS_ASSERT_(n, win) _Static_assert(PQ_REG_OFFSET_OK(n, win), #n " outside its register window or not 4-byte aligned")
KECCAK_REGS_ASSERT_(KECCAK_REG_MODE, KECCAK_CORE_WINDOW);      KECCAK_REGS_ASSERT_(KECCAK_REG_OUT_LANES, KECCAK_CORE_WINDOW);
KECCAK_REGS_ASSERT_(KECCAK_REG_STATUS, KECCAK_CORE_WINDOW);    KECCAK_REGS_ASSERT_(KECCAK_REG_SCRATCH, KECCAK_CORE_WINDOW);
KECCAK_REGS_ASSERT_(KECCAK_REG_CTRL, KECCAK_CORE_WINDOW);      KECCAK_REGS_ASSERT_(KECCAK_REG_ID, KECCAK_CORE_WINDOW);
KECCAK_REGS_ASSERT_(KECCAK_REG_VERSION, KECCAK_CORE_WINDOW);
KECCAK_REGS_ASSERT_(DMA_MM2S_DMACR, PQ_AXI_DMA_WINDOW);   KECCAK_REGS_ASSERT_(DMA_MM2S_DMASR, PQ_AXI_DMA_WINDOW);
KECCAK_REGS_ASSERT_(DMA_MM2S_SA, PQ_AXI_DMA_WINDOW);      KECCAK_REGS_ASSERT_(DMA_MM2S_SA_MSB, PQ_AXI_DMA_WINDOW);
KECCAK_REGS_ASSERT_(DMA_MM2S_LENGTH, PQ_AXI_DMA_WINDOW);  KECCAK_REGS_ASSERT_(DMA_S2MM_DMACR, PQ_AXI_DMA_WINDOW);
KECCAK_REGS_ASSERT_(DMA_S2MM_DMASR, PQ_AXI_DMA_WINDOW);   KECCAK_REGS_ASSERT_(DMA_S2MM_DA, PQ_AXI_DMA_WINDOW);
KECCAK_REGS_ASSERT_(DMA_S2MM_DA_MSB, PQ_AXI_DMA_WINDOW);  KECCAK_REGS_ASSERT_(DMA_S2MM_LENGTH, PQ_AXI_DMA_WINDOW);

/* DMA only has 32-bit address bits wired in this design (HP0 low DDR 0..2GB) */
#define KECCAK_DMA_ADDR_LIMIT    0x80000000UL

#endif /* KECCAK_REGS_H */
