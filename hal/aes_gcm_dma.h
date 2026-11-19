#pragma once
/*
 * hal/aes_gcm_dma.h
 * DMA backend for the AES-GCM accelerator (stream mode + Xilinx AXI DMA 7.1,
 * simple mode). Same contract as hal_aes_gcm_hw_encrypt/decrypt:
 *   encrypt: ct_out = ciphertext || 16-byte tag, *ct_len_out = pt_len + 16
 *   decrypt: ct = ciphertext || tag; plaintext is written to pt_out only if
 *            the tag matches (CRYPTO_ERR_AUTH otherwise).
 * Returns CRYPTO_ERR_UNSUPPORTED if the request does not fit the DMA buffer.
 *
 * Board setup (see docs/aes_gcm_dma_design.md):
 *   - AXI DMA S_AXI_LITE at the board's dma_base (board_config.h; Vivado Address Editor)
 *   - u-dma-buf device /dev/<board's aes_udmabuf, default udmabuf0; env AES_GCM_UDMABUF overrides>
 *     (contiguous, mapped uncached via O_SYNC)
 *   - board = PQ_BOARD=kr260|pynqz2 (default kr260); the 32-bit DMA of the PYNQ-Z2 has no *_MSB registers
 */
#include "hal.h"


int hal_aes_gcm_dma_encrypt(session_ctx_t *ctx,
                            const uint8_t *pt,  size_t pt_len,
                            const uint8_t *ad,  size_t ad_len,
                            uint8_t *ct_out,   size_t *ct_len_out);

int hal_aes_gcm_dma_decrypt(session_ctx_t *ctx,
                            const uint8_t *ct,  size_t ct_len,
                            const uint8_t *ad,  size_t ad_len,
                            uint8_t *pt_out,   size_t *pt_len_out);

/* Initialise (or check) the DMA backend without running an operation: maps the register
 * windows and the buffer on first use. CRYPTO_OK = usable, CRYPTO_ERR_BACKEND otherwise
 * (no /dev/udmabuf0, sync_mode not 2, mapping failure). Used by hal.c to choose AXI-Lite
 * or DMA; safe to call repeatedly and from several threads. */
int hal_aes_gcm_dma_init(void);

/* Unmap the register windows and the buffer and close the descriptors; the next call sets them up
 * again. Only with the HAL hardware lock held (hal.c: bitstream switching). */
void hal_aes_gcm_dma_unmap(void);
