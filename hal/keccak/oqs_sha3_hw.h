#ifndef OQS_SHA3_HW_H
#define OQS_SHA3_HW_H

/*
 * oqs_sha3_hw.h
 * Plugs the Keccak HAL into liboqs through OQS_SHA3_set_callbacks().
 * Every SHA-3/SHAKE call liboqs makes (ML-KEM, ML-DSA, ...) then goes through
 * hal_keccak_* and therefore to the FPGA.
 *
 * Call oqs_sha3_hw_install() ONCE, before OQS_init() and before the first
 * OQS_KEM_new()/OQS_SIG_new(). Needs liboqs >= 0.12 (sha3_ops.h callback API).
 *
 * Returns the backend in use (KECCAK_BACKEND_HW or KECCAK_BACKEND_SW).
 */
#include "hal_keccak.h"

/* Plug the hardware Keccak into liboqs. Returns the backend that is now in use. */
keccak_backend_t oqs_sha3_hw_install(keccak_backend_t requested);

#endif
