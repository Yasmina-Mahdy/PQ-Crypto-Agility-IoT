/* hal/hal_flock.h - the HAL's cross-process accelerator lock for stand-alone tools that map the registers or the
 * DMA buffer themselves (they do not link hal.c). Same file and semantics as hal.c's hal_hw_lock_try(): non-blocking
 * flock on $AES_GCM_LOCKFILE or /run/aes_gcm_hw.lock, held until the process exits. Exits with status 2 if another
 * process is using the accelerator. Include as "../hal/hal_flock.h" (no -I needed) and call take_hw_lock() first in main. */
#pragma once
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/file.h>
#include <unistd.h>

static inline void take_hw_lock(void) {
    const char *p = getenv("AES_GCM_LOCKFILE");
    int fd = open(p && *p ? p : "/run/aes_gcm_hw.lock", O_CREAT | O_RDWR, 0600);
    if (fd < 0) { perror("hw lock file"); exit(2); }
    fcntl(fd, F_SETFD, FD_CLOEXEC);      /* not O_CLOEXEC: some tools build with an old _POSIX_C_SOURCE */
    if (flock(fd, LOCK_EX | LOCK_NB) < 0) { fprintf(stderr, "accelerator in use by another process; not touching it\n"); exit(2); }
}
