/*
 * Lock after failed password attempts, pure C (host tested with the outdoor light's lamp_core tests).
 *
 * From the 5th failure in a row the login is blocked for 60 s, then twice as long for every further failure, at most
 * 15 minutes. The caller saves the failure count when a lock begins and restores it after a restart (the countdown
 * starts again then, the monotonic clock restarted). A success forgets everything. Used by the outdoor light
 * (lamp_auth.h, one lock for every login) and by the gateway (the authority's one lock for every um.login).
 * Times are passed in (monotonic milliseconds).
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PW_LOCK_FREE_FAILS 4 /**< failed attempts without a lock */
#define PW_LOCK_BASE_S 60    /**< lock after the 5th failure, doubled for every further one */
#define PW_LOCK_MAX_S 900

typedef struct {
    uint16_t fails;   /**< failed attempts since the last success */
    int64_t until_ms; /**< locked until this monotonic time */
} pw_lock_t;

/** Seconds until the lock ends (rounded up), 0 if not locked (also for NULL). */
uint32_t pw_lock_remaining_s(const pw_lock_t *lock, int64_t now_ms);

/** Lock duration in seconds after the given number of failures in a row, 0 = no lock. */
uint32_t pw_lock_duration_s(uint16_t fails);

/** Count a failed attempt. @return lock duration in seconds that starts now, 0 = no lock (also for NULL) */
uint32_t pw_lock_fail(pw_lock_t *lock, int64_t now_ms);

/**
 * After a restart: restore the failure count saved when the last lock began. The lock of that level starts again at
 * now_ms. A count without a lock resets everything.
 * @return lock duration in seconds that starts now, 0 = no lock
 */
uint32_t pw_lock_restore(pw_lock_t *lock, uint16_t fails, int64_t now_ms);

/** Successful attempt: everything forgotten. */
void pw_lock_reset(pw_lock_t *lock);

#ifdef __cplusplus
}
#endif
