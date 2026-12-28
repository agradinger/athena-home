#include "pw_lock.h"

#include <stddef.h>

uint32_t pw_lock_remaining_s(const pw_lock_t *lock, int64_t now_ms)
{
    if (lock == NULL || now_ms >= lock->until_ms) {
        return 0;
    }
    return (uint32_t)((lock->until_ms - now_ms + 999) / 1000);
}

uint32_t pw_lock_duration_s(uint16_t fails)
{
    if (fails <= PW_LOCK_FREE_FAILS) {
        return 0;
    }
    uint32_t secs = PW_LOCK_BASE_S;
    for (uint16_t i = PW_LOCK_FREE_FAILS + 1; i < fails && secs < PW_LOCK_MAX_S; i++) {
        secs *= 2;
    }
    return secs > PW_LOCK_MAX_S ? PW_LOCK_MAX_S : secs;
}

uint32_t pw_lock_fail(pw_lock_t *lock, int64_t now_ms)
{
    if (lock == NULL) {
        return 0;
    }
    if (lock->fails < UINT16_MAX) {
        lock->fails++;
    }
    const uint32_t secs = pw_lock_duration_s(lock->fails);
    if (secs > 0) {
        lock->until_ms = now_ms + (int64_t)secs * 1000;
    }
    return secs;
}

uint32_t pw_lock_restore(pw_lock_t *lock, uint16_t fails, int64_t now_ms)
{
    if (lock == NULL) {
        return 0;
    }
    const uint32_t secs = pw_lock_duration_s(fails);
    if (secs == 0) {
        pw_lock_reset(lock);
        return 0;
    }
    lock->fails = fails;
    lock->until_ms = now_ms + (int64_t)secs * 1000;
    return secs;
}

void pw_lock_reset(pw_lock_t *lock)
{
    if (lock != NULL) {
        lock->fails = 0;
        lock->until_ms = 0;
    }
}
