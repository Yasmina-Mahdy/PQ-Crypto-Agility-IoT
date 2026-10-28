/*
 * diag_nonzero.c
 * Same as test_standalone but with non-zero key and IV.
 * Matches what hal_hw_test uses: key = {1,2,3...32}, iv_seed = {0xA0...}
 *
 * Compile: gcc -O0 -g -o diag_nonzero diag_nonzero.c -lm
 * Run:     sudo ./diag_nonzero (three times in a row, no reset between)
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
    printf("ERROR: timeout\n");
    return -1;
}

int main(void) {
    take_hw_lock();
    /* Non-zero key matching hal_hw_test Test 2 */
    uint8_t key[32];
    for (int i = 0; i < 32; i++) key[i] = (uint8_t)(i + 1);

    /* Non-zero IV seed matching hal_hw_test Test 2 */
    uint8_t iv[12];
    for (int i = 0; i < 12; i++) iv[i] = (uint8_t)(0xA0 + i);

    /* Plaintext */
    uint8_t pt[16];
    for (int i = 0; i < 16; i++) pt[i] = (uint8_t)(i * 7 + 3);

    int fd = open("/dev/mem", O_RDWR | O_SYNC);
    if (fd < 0) { perror("open /dev/mem"); return 1; }
    volatile uint32_t *regs = mmap(NULL, MAP_SIZE, PROT_READ | PROT_WRITE,
                                    MAP_SHARED, fd, AES_GCM_BASE);
    close(fd);
    if (regs == MAP_FAILED) { perror("mmap"); return 1; }

    printf("=== Diagnostic: non-zero key/IV ===\n");

    /* Write key */
    for (int i = 0; i < 8; i++) {
        uint32_t word;
        memcpy(&word, key + i * 4, 4);
        regs[KEY0_IDX + i] = htobe32(word);
    }

    /* Write IV */
    for (int i = 0; i < 3; i++) {
        uint32_t word;
        memcpy(&word, iv + i * 4, 4);
        regs[NONCE0_IDX + i] = htobe32(word);
    }
    regs[NONCE0_IDX + 3] = 0x00000001;

    /* INIT */
    regs[CTRL_IDX] = CTRL_INIT;
    if (poll_status(regs, STATUS_READY)) { munmap((void*)regs, MAP_SIZE); return 1; }
    regs[CTRL_IDX] = 0;

    /* Write plaintext */
    for (int i = 0; i < 4; i++) {
        uint32_t word;
        memcpy(&word, pt + i * 4, 4);
        regs[BLOCK0_IDX + i] = htobe32(word);
    }

    /* NEXT */
    regs[CTRL_IDX] = CTRL_NEXT;
    if (poll_status(regs, STATUS_VALID)) { munmap((void*)regs, MAP_SIZE); return 1; }
    regs[CTRL_IDX] = 0;

    /* Read CT */
    uint8_t ct[16];
    for (int i = 0; i < 4; i++) {
        uint32_t word = regs[BLOCK0_IDX + i];
        word = be32toh(word);
        memcpy(ct + i * 4, &word, 4);
    }

    /* DONE */
    regs[CTRL_IDX] = CTRL_DONE;
    if (poll_status(regs, STATUS_TAG_READY)) { munmap((void*)regs, MAP_SIZE); return 1; }
    regs[CTRL_IDX] = 0;

    /* Read TAG */
    uint8_t tag[16];
    for (int i = 0; i < 4; i++) {
        uint32_t word = regs[TAG0_IDX + i];
        word = be32toh(word);
        memcpy(tag + i * 4, &word, 4);
    }

    munmap((void*)regs, MAP_SIZE);

    print_hex("CT ", ct,  16);
    print_hex("TAG", tag, 16);
    printf("(Run again without reset to see if output changes)\n\n");

    return 0;
}
