/* PC micro-benchmark of one hal_hw_lock_try()+hal_hw_unlock() pair (mutex + flock). Build:
 * gcc -O2 -o bench_hal_lock bench/bench_hal_lock.c hal/hal.c hal/aes_gcm_sw.c hal/aes_gcm_hw.c hal/aes_gcm_dma.c -Ihal -I. -I$SOD/include $SOD/.libs/libsodium.a -lpthread
 * Run with AES_GCM_LOCKFILE=/tmp/x.lock. Also usable on the board (no /dev/mem access). */
#include <stdio.h>
#include <time.h>
#include "hal.h"
int main(void){
  const int N=2000000; struct timespec a,b;
  hal_hw_lock_try(); hal_hw_unlock();                 /* open once */
  for(int r=0;r<5;r++){
    clock_gettime(CLOCK_MONOTONIC,&a);
    for(int i=0;i<N;i++){ if(hal_hw_lock_try()==0) hal_hw_unlock(); }
    clock_gettime(CLOCK_MONOTONIC,&b);
    printf("lock+unlock: %.1f ns/pair\n",((b.tv_sec-a.tv_sec)*1e9+(b.tv_nsec-a.tv_nsec))/N);
  }
  hal_hw_lock_reset_for_test(0);
  clock_gettime(CLOCK_MONOTONIC,&a);
  for(int i=0;i<N;i++){ if(hal_hw_lock_try()==0) hal_hw_unlock(); }
  clock_gettime(CLOCK_MONOTONIC,&b);
  printf("mutex only (flock off): %.1f ns/pair\n",((b.tv_sec-a.tv_sec)*1e9+(b.tv_nsec-a.tv_nsec))/N);
}
