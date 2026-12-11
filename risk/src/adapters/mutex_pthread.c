/*
 * mutex_pthread.c - the risk engine's lock, built on a pthread mutex.
 */
#include "rv2_platform.h"
#include <pthread.h>
#include <stdlib.h>

struct rv2_mutex { pthread_mutex_t m; };
rv2_mutex *rv2_mutex_new(void) { rv2_mutex *x = malloc(sizeof *x); if (x) pthread_mutex_init(&x->m, NULL); return x; }
void rv2_mutex_lock(rv2_mutex *x) { pthread_mutex_lock(&x->m); }
void rv2_mutex_unlock(rv2_mutex *x) { pthread_mutex_unlock(&x->m); }
void rv2_mutex_free(rv2_mutex *x) { if (x) { pthread_mutex_destroy(&x->m); free(x); } }
