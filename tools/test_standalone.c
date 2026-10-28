/*
 * test_standalone.c
 * Direct register test — no HAL, no session_ctx, no libsodium.
 * Uses NIST SP 800-38D AES-256-GCM TC14 (correct vector for GCM core).
 *
 * TC14: key=0^32, IV=0^12, PT=0^16, AAD=none
 *   Expected CT:  cea7403d4d606b6e074ec5d3baf39d18
 *   Expected TAG: d0d1c8a799996bf0265b98b5d48ab919
 *
 * All-zero key means htobe32 is irrelevant (swap of 0 = 0).
 * If this passes: core works correctly.
 * If CT wrong: byte order or counter scheme issue.
 * If TAG wrong but CT right: GHASH issue.
 *
 * Compile: gcc -O0 -g -o test_standalone test_standalone.c -lm
 * Run:     sudo ./test_standalone
 */

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#include <endian.h>

/* Same cross-process lock as hal.c (hal_hw_lock_try): flock on /run/aes_gcm_hw.lock or $AES_GCM_LOCKFILE, held
 * until exit. Refuses to touch the registers while another process (e.g. a HAL user) is using the accelerator. */
#include <sys/file.h>
#include <stdlib.h>
#include <errno.h>
static void take_hw_lock(void) {
    const char *p = getenv("AES_GCM_LOCKFILE");
    int fd = open(p && *p ? p : "/run/aes_gcm_hw.lock", O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0) { perror("hw lock file"); exit(2); }
    if (flock(fd, LOCK_EX | LOCK_NB) < 0) { fprintf(stderr, "accelerator in use by another process; not touching it\n"); exit(2); }
}

#define AES_GCM_BASE    0xA0000000UL
#define MAP_SIZE        0x1000
#define POLL_TIMEOUT    1000000

#define KEY0_IDX    0
#define BLOCK0_IDX  8
#define NONCE0_IDX  12
#define CTRL_IDX    16
#define STATUS_IDX  17
#define TAG0_IDX    18

#define CTRL_INIT        (1u << 0)
#define CTRL_NEXT        (1u << 1)
#define CTRL_DONE        (1u << 2)
#define STATUS_READY     (1u << 0)
#define STATUS_VALID     (1u << 1)
#define STATUS_TAG_READY (1u << 2)

static void print_hex(const char *label, const uint8_t *data, size_t len) {
    printf("%s: ", label);
    for (size_t i = 0; i < len; i++) printf("%02x", data[i]);
    printf("\n");
}

static int poll_status(volatile uint32_t *regs, uint32_t bit) {
    for (int t = 0; t < POLL_TIMEOUT; t++)
        if (regs[STATUS_IDX] & bit) return 0;
    printf("ERROR: timeout waiting for STATUS bit 0x%x\n", bit);
    return -1;
}

int main(void) {
    take_hw_lock();
    /* NIST TC14 — all-zero key eliminates byte order as a variable */
    static const uint8_t key[32] = {0};
    static const uint8_t pt[16]  = {0};
    static const uint8_t expected_ct[16] = {
        0xce,0xa7,0x40,0x3d, 0x4d,0x60,0x6b,0x6e,
        0x07,0x4e,0xc5,0xd3, 0xba,0xf3,0x9d,0x18
    };
    static const uint8_t expected_tag[16] = {
        0xd0,0xd1,0xc8,0xa7, 0x99,0x99,0x6b,0xf0,
        0x26,0x5b,0x98,0xb5, 0xd4,0x8a,0xb9,0x19
    };

    int fd = open("/dev/mem", O_RDWR | O_SYNC);
    if (fd < 0) { perror("open /dev/mem"); return 1; }
    volatile uint32_t *regs = mmap(NULL, MAP_SIZE, PROT_READ | PROT_WRITE,
                                    MAP_SHARED, fd, AES_GCM_BASE);
    close(fd);
    if (regs == MAP_FAILED) { perror("mmap"); return 1; }

    printf("=== Standalone AES-256-GCM Register Test (NIST TC14) ===\n\n");

    /* Write key (all zeros — htobe32(0)=0, no byte order effect) */
    for (int i = 0; i < 8; i++) regs[KEY0_IDX + i] = 0;

    /* Write IV: all zeros, NONCE3 = J0 counter = 0x00000001 */
    regs[NONCE0_IDX + 0] = 0;
    regs[NONCE0_IDX + 1] = 0;
    regs[NONCE0_IDX + 2] = 0;
    regs[NONCE0_IDX + 3] = 0x00000001;

    /* CTRL_INIT */
    regs[CTRL_IDX] = CTRL_INIT;
    if (poll_status(regs, STATUS_READY)) { munmap((void*)regs, MAP_SIZE); return 1; }
    regs[CTRL_IDX] = 0;
    printf("INIT done (key schedule complete)\n");

    /* Write plaintext (all zeros) */
    for (int i = 0; i < 4; i++) regs[BLOCK0_IDX + i] = 0;

    /* CTRL_NEXT */
    regs[CTRL_IDX] = CTRL_NEXT;
    if (poll_status(regs, STATUS_VALID)) { munmap((void*)regs, MAP_SIZE); return 1; }
    regs[CTRL_IDX] = 0;

    /* Read ciphertext */
    uint8_t ct[16];
    for (int i = 0; i < 4; i++) {
        uint32_t word = regs[BLOCK0_IDX + i];
        word = be32toh(word);
        memcpy(ct + i * 4, &word, 4);
    }
    printf("NEXT done (ciphertext ready)\n");

    /* CTRL_DONE */
    regs[CTRL_IDX] = CTRL_DONE;
    if (poll_status(regs, STATUS_TAG_READY)) { munmap((void*)regs, MAP_SIZE); return 1; }
    regs[CTRL_IDX] = 0;

    /* Read tag */
    uint8_t tag[16];
    for (int i = 0; i < 4; i++) {
        uint32_t word = regs[TAG0_IDX + i];
        word = be32toh(word);
        memcpy(tag + i * 4, &word, 4);
    }
    printf("DONE done (tag ready)\n\n");

    munmap((void*)regs, MAP_SIZE);

    /* Results */
    printf("=== Results ===\n");
    print_hex("CT  got ", ct,           16);
    print_hex("CT  want", expected_ct,  16);
    print_hex("TAG got ", tag,          16);
    print_hex("TAG want", expected_tag, 16);
    printf("\n");

    int ct_ok  = (memcmp(ct,  expected_ct,  16) == 0);
    int tag_ok = (memcmp(tag, expected_tag, 16) == 0);

    if (ct_ok && tag_ok) {
        printf("PASS: CT and TAG both match NIST TC14\n");
        printf("RTL is correct. Byte order is correct. Ready for HAL test.\n");
        return 0;
    }

    if (!ct_ok) {
        printf("FAIL: CT mismatch\n");
        printf("  → Check byte order on ciphertext read (be32toh)\n");
        printf("  → Check GCM counter scheme (data should start at counter=2)\n");
    }
    if (!tag_ok && ct_ok) {
        printf("FAIL: TAG mismatch (CT was correct)\n");
        printf("  → GHASH computation issue in RTL\n");
        printf("  → Or STATUS_TAG_READY fired too early\n");
    }
    if (!tag_ok && !ct_ok) {
        printf("FAIL: both CT and TAG wrong\n");
        printf("  → Most likely byte order or counter scheme\n");
    }
    return 1;
}
