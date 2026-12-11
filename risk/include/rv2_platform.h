#ifndef RV2_PLATFORM_H
#define RV2_PLATFORM_H
/* Thin OS adapter for the engine (NFR-9): a mutex. pthread implementation in src/adapters/. */
typedef struct rv2_mutex rv2_mutex;
rv2_mutex *rv2_mutex_new(void);
void rv2_mutex_lock(rv2_mutex *m);
void rv2_mutex_unlock(rv2_mutex *m);
void rv2_mutex_free(rv2_mutex *m);
#endif
