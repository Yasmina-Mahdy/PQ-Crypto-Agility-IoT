#ifndef AES_GCM_REGS_H
#define AES_GCM_REGS_H

#include "reg_guard.h"

/*
 * aes_gcm_regs.h
 *
 * AXI register map for the AES-GCM hardware accelerator.
 * This is the CPU-facing interface — byte OFFSETS from the core's base address
 * that the HAL writes to over the AXI bus.
 *
 * The AXI wrapper translates these offsets into the gcm.v internal
 * register bus (cs/we/address/write_data).
 *
 * Base address: NOT here any more — it is per board and chosen at run time (board_config.h,
 * PQ_BOARD=kr260|pynqz2). The AES_REG_* values below are offsets from that base.
 * All registers are 32-bit wide.
 * Byte ordering: HAL byte-swaps (htobe32/be32toh), RTL passes through.
 * See docs/byte_order_decision.md.
 *
 * Internal gcm.v address → AXI offset mapping:
 *   gcm.v KEY0    (0x10) → AXI 0x00
 *   gcm.v BLOCK0  (0x20) → AXI 0x20 (plaintext in / ciphertext out)
 *   gcm.v NONCE0  (0x30) → AXI 0x30
 *   gcm.v CTRL    (0x08) → AXI 0x40
 *   gcm.v STATUS  (0x09) → AXI 0x44
 *   gcm.v TAG0    (0x40) → AXI 0x48
 */

/* ----------------------------------------------------------------
 * KEY registers — 256-bit AES key, 8 x 32-bit words
 * KEY0 = most significant 32 bits of key
 * KEY7 = least significant 32 bits of key
 * Maps to gcm.v KEY0–KEY7 (internal addresses 0x10–0x17)
 * ---------------------------------------------------------------- */
#define AES_REG_KEY0            (0x00)
#define AES_REG_KEY1            (0x04)
#define AES_REG_KEY2            (0x08)
#define AES_REG_KEY3            (0x0C)
#define AES_REG_KEY4            (0x10)
#define AES_REG_KEY5            (0x14)
#define AES_REG_KEY6            (0x18)
#define AES_REG_KEY7            (0x1C)

/* ----------------------------------------------------------------
 * BLOCK registers — 128-bit data, 4 x 32-bit words
 * WRITE: CPU writes plaintext here before asserting CTRL_NEXT
 * READ:  CPU reads ciphertext from here after STATUS_VALID is set
 * Same registers serve both directions — ciphertext_reg in gcm.v
 * latches the output and returns it on read.
 * Maps to gcm.v BLOCK0–BLOCK3 (internal addresses 0x20–0x23)
 * BLOCK0 = most significant 32 bits
 * ---------------------------------------------------------------- */
#define AES_REG_BLOCK0          (0x20)
#define AES_REG_BLOCK1          (0x24)
#define AES_REG_BLOCK2          (0x28)
#define AES_REG_BLOCK3          (0x2C)

/* ----------------------------------------------------------------
 * NONCE registers — 128-bit IV, 4 x 32-bit words
 * For standard GCM with 96-bit IV:
 *   NONCE0 = iv[95:64]   (most significant)
 *   NONCE1 = iv[63:32]
 *   NONCE2 = iv[31:0]    (least significant)
 *   NONCE3 = 0x00000001  (J0 initial counter — ALWAYS write this value)
 * Maps to gcm.v NONCE0–NONCE3 (internal addresses 0x30–0x33)
 * ---------------------------------------------------------------- */
#define AES_REG_NONCE0          (0x30)
#define AES_REG_NONCE1          (0x34)
#define AES_REG_NONCE2          (0x38)
#define AES_REG_NONCE3          (0x3C)  /* write 0x00000001 for 96-bit IV */

/* ----------------------------------------------------------------
 * CTRL register — control bits (write only)
 * Maps to gcm.v CTRL (internal address 0x08)
 * ---------------------------------------------------------------- */
#define AES_REG_CTRL            (0x40)
#define AES_CTRL_INIT           (1u << 0)   /* start key schedule + H computation */
#define AES_CTRL_NEXT           (1u << 1)   /* encrypt current BLOCK registers */
#define AES_CTRL_DONE           (1u << 2)   /* finalize — compute authentication tag */
#define AES_CTRL_DECRYPT        (1u << 3)   /* with INIT: 1 = decrypt (the commands fire on the 0->1 edge of each bit) */
#define AES_CTRL_STREAM         (1u << 4)   /* DMA streaming mode: AAD + message through the AXI-Stream port */
/* CTRL is WRITE-ONLY (it reads back nothing useful): never read-modify-write it. Bit 5 = soft reset, below. */

/* ----------------------------------------------------------------
 * STATUS register — read only
 * Maps to gcm.v STATUS (internal address 0x09)
 * ---------------------------------------------------------------- */
#define AES_REG_STATUS          (0x44)
#define AES_STATUS_READY        (1u << 0)   /* core is idle and ready */
#define AES_STATUS_VALID        (1u << 1)   /* ciphertext block is ready to read */
#define AES_STATUS_BUSY         (1u << 4)   /* command pending/in progress; after a soft reset it reads 1 for ~17 clocks */

/* ----------------------------------------------------------------
 * TAG registers — 128-bit GCM authentication tag, 4 x 32-bit words
 * Valid only after asserting CTRL_DONE and polling STATUS_READY
 * TAG0 = most significant 32 bits
 * Maps to gcm.v TAG0–TAG3 (internal addresses 0x40–0x43)
 * ---------------------------------------------------------------- */
#define AES_REG_TAG0            (0x48)
#define AES_REG_TAG1            (0x4C)
#define AES_REG_TAG2            (0x50)
#define AES_REG_TAG3            (0x54)

/* ----------------------------------------------------------------
 * ID / VERSION / soft reset (B's RTL, same on both boards). Registers alias across the window every 0x80, so a wrong offset
 * silently hits a real register: use exactly these.
 *   ID      0x78  0x4147434D "AGCM" ('A' in bits 31:24, like the data words), read-only
 *   VERSION 0x7C  0x00010001, read-only: [31:16] = version, bit 0 = "soft reset present"
 *   CTRL bit 5 = soft reset: self-clearing, never stored. The write clears ALL of CTRL (decrypt, stream and any other
 *     command bit written in the same write are dropped), so write bit 5 ALONE, as one full 32-bit write. Afterwards wait
 *     on STATUS_BUSY until it reads 0 (~17 clocks). KEEPS KEY, NONCE, TAG_IN, BLKCFG, AAD_LEN, MSG_LEN; CLEARS VALID,
 *     TAG_READY, ERR and the result registers. TAG_IN reads back 0: never verify it by reading. Does not touch the DMA.
 * The HAL reads ID/VERSION once when it maps the core (never fails on them; the PQ_ID_CHECK warning defaults to warn on the combined presets, off elsewhere) and
 * issues the soft reset only for ID MATCH AND VERSION bit 0 set (see aes_gcm_dma.c).
 * ---------------------------------------------------------------- */
#define AES_REG_ID              0x78
#define AES_REG_VERSION         0x7C
#define AES_ID_AGCM             0x4147434Du
#define AES_VERSION_SOFT_RESET  (1u << 0)
#define AES_VERSION_NUMBER(v)   (((v) >> 16) & 0xFFFFu)
#define AES_CTRL_SOFT_RESET     (1u << 5)

/* ----------------------------------------------------------------
 * Register index constants (AXI offset / 4)
 * Used to index into slv_reg array in the AXI wrapper Verilog
 * ---------------------------------------------------------------- */
#define KEY0_IDX                0    /* 0x00 / 4 */
#define BLOCK0_IDX              8    /* 0x20 / 4 */
#define NONCE0_IDX              12   /* 0x30 / 4 */
#define CTRL_IDX                16   /* 0x40 / 4 */
#define STATUS_IDX              17   /* 0x44 / 4 */
#define TAG0_IDX                18   /* 0x48 / 4 */

/* ----------------------------------------------------------------
 * Total number of 32-bit registers in the AXI wrapper
 * ---------------------------------------------------------------- */
#define AES_GCM_NUM_REGS        22

/* The AES core decodes only the low 7 address bits: its register map repeats every 0x80 bytes (see reg_guard.h). The drivers refuse any
 * offset that is not 4-byte aligned and below this. */
#define AES_CORE_WINDOW         0x80u

/* Every offset defined here lies inside the window and is word aligned (a failure here is a real bug, not a test to silence). */
#define AES_REGS_ASSERT_(n) _Static_assert(PQ_REG_OFFSET_OK(n, AES_CORE_WINDOW), #n " outside the AES core window or not 4-byte aligned")
AES_REGS_ASSERT_(AES_REG_KEY0);   AES_REGS_ASSERT_(AES_REG_KEY7);
AES_REGS_ASSERT_(AES_REG_BLOCK0); AES_REGS_ASSERT_(AES_REG_BLOCK3);
AES_REGS_ASSERT_(AES_REG_NONCE0); AES_REGS_ASSERT_(AES_REG_NONCE3);
AES_REGS_ASSERT_(AES_REG_CTRL);   AES_REGS_ASSERT_(AES_REG_STATUS);
AES_REGS_ASSERT_(AES_REG_TAG0);   AES_REGS_ASSERT_(AES_REG_TAG3);
AES_REGS_ASSERT_(AES_REG_ID);     AES_REGS_ASSERT_(AES_REG_VERSION);

#endif /* AES_GCM_REGS_H */
