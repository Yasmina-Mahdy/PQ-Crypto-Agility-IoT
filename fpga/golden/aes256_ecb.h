#pragma once
#include <stdint.h>
#include <string.h>

/* ---- Day 1: individual transforms ---- */
void KeyExpansion(const uint8_t *key, uint32_t *w);   /* key: 32 bytes → w: 60 words */
void SubBytes  (uint8_t state[4][4]);
void ShiftRows (uint8_t state[4][4]);
void MixColumns(uint8_t state[4][4]);

/* ---- Day 2: full cipher ---- */
void AddRoundKey     (uint8_t state[4][4], const uint32_t *w, int round);
void AES256_ECB_encrypt(const uint8_t *key, const uint8_t *pt, uint8_t *ct);
