/*
 * Login logic without crypto and without clock, pure C (testable on the host).
 *
 * There are two roles, each with one password: admin (everything) and user (light only, optional).
 * Hashing (PBKDF2, SHA-256) and random numbers come from the caller; times are passed in.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pw_lock.h"

#ifdef __cplusplus
extern "C" {
#endif

#define AUTH_PW_MAX 128           /**< technical upper bound of a password in bytes */
#define AUTH_SALT_LEN 16
#define AUTH_HASH_LEN 32
#define AUTH_ALG_PBKDF2_SHA256 1
#define AUTH_ITER_MAX 1000000u    /**< more PBKDF2 iterations are rejected (a login would block for minutes) */
#define AUTH_TOKEN_LEN 32         /**< random session token in bytes */
#define AUTH_TOKEN_B64_LEN 43     /**< base64url length of the token, without padding */
#define AUTH_SESS_MAX 8
#define AUTH_SESS_TTL_S (30LL * 24 * 3600) /**< absolute session lifetime from login */
#define AUTH_TIME_VALID_MIN 1735689600LL   /**< 2025-01-01: an earlier clock is not synchronised */

#define AUTH_LOCK_FREE_FAILS PW_LOCK_FREE_FAILS /**< failed logins without a lock */
#define AUTH_LOCK_BASE_S PW_LOCK_BASE_S         /**< lock after the 5th failure, doubled for every further one */
#define AUTH_LOCK_MAX_S PW_LOCK_MAX_S
#define AUTH_USER_ID_LEN 8 /**< a user of the user management (UM_ID_LEN), remembered by a web session */

typedef enum {
    AUTH_ROLE_ADMIN = 0,
    AUTH_ROLE_USER = 1,
} auth_role_t;

/** Stored password hash. */
typedef struct {
    uint8_t alg;   /**< AUTH_ALG_PBKDF2_SHA256 */
    uint32_t iter; /**< PBKDF2 iterations, 1..AUTH_ITER_MAX */
    uint8_t salt[AUTH_SALT_LEN];
    uint8_t hash[AUTH_HASH_LEN];
} auth_hash_t;

/** Password rule: 1..AUTH_PW_MAX bytes, nothing else. NULL is invalid. */
bool auth_password_valid(const char *pw);

/** Compare n bytes in constant time. */
bool auth_ct_equal(const void *a, const void *b, size_t n);

/**
 * base64url without padding.
 * @return number of characters written (a NUL follows), 0 if out is too small
 */
size_t auth_b64url_encode(const uint8_t *in, size_t len, char *out, size_t out_size);

/**
 * Decode base64url without padding. Rejects padding, invalid characters and impossible lengths.
 * @return false on invalid input or if out is too small
 */
bool auth_b64url_decode(const char *in, size_t in_len, uint8_t *out, size_t out_size, size_t *out_len);

/**
 * Find a cookie in a Cookie header ("a=1; bl_sess=xyz"). Only whole names match: "xbl_sess" is not "bl_sess".
 * @return false if not found or the value does not fit into out (out is then empty)
 */
bool auth_cookie_get(const char *header, const char *name, char *out, size_t out_size);

/* ---------------------------------------------------------------- lock after failed logins */

/* The lock is shared/components/pw_lock (also used by the gateway); these names stay for the light's callers. */

typedef pw_lock_t auth_lock_t;

/** Seconds until the lock ends (rounded up), 0 if not locked. */
static inline uint32_t auth_lock_remaining_s(const auth_lock_t *lock, int64_t now_ms)
{
    return pw_lock_remaining_s(lock, now_ms);
}

/** Lock duration in seconds after the given number of failures in a row, 0 = no lock. */
static inline uint32_t auth_lock_duration_s(uint16_t fails)
{
    return pw_lock_duration_s(fails);
}

/** Count a failed login. @return lock duration in seconds that starts now, 0 = no lock */
static inline uint32_t auth_lock_fail(auth_lock_t *lock, int64_t now_ms)
{
    return pw_lock_fail(lock, now_ms);
}

/**
 * After a restart: restore the failure count saved when the last lock began. The lock of that level
 * starts again at now_ms (the monotonic clock restarted). A count without a lock resets everything.
 * @return lock duration in seconds that starts now, 0 = no lock
 */
static inline uint32_t auth_lock_restore(auth_lock_t *lock, uint16_t fails, int64_t now_ms)
{
    return pw_lock_restore(lock, fails, now_ms);
}

/** Successful login: everything forgotten. */
static inline void auth_lock_reset(auth_lock_t *lock)
{
    pw_lock_reset(lock);
}

/* ---------------------------------------------------------------- sessions */

typedef struct {
    uint8_t token_hash[AUTH_HASH_LEN]; /**< SHA-256 of the token, the token itself is never stored */
    uint8_t role;                      /**< auth_role_t */
    int64_t expires;                   /**< Unix time; 0 = login without valid clock, set on sync */
    bool um;                           /**< a login of a user of the user management (trusted light) */
    uint8_t user[AUTH_USER_ID_LEN];    /**< that user's id (all zero without um) */
    uint32_t user_gen;                 /**< that user's gen at login (0 without um) */
} auth_sess_t;

/** Sessions, oldest first. */
typedef struct {
    uint8_t count;
    auth_sess_t items[AUTH_SESS_MAX];
} auth_sess_table_t;

void auth_sess_init(auth_sess_table_t *t);

/**
 * Add a session. If the table is full, the oldest one is dropped.
 * @param now         Unix time (ignored without valid time)
 * @param time_valid  false: the expiry is set later by auth_sess_fix_time()
 * @return false on invalid arguments
 */
bool auth_sess_add(auth_sess_table_t *t, const uint8_t token_hash[AUTH_HASH_LEN], uint8_t role, int64_t now,
                   bool time_valid);

/**
 * As auth_sess_add() for a login of a user of the user management: the session remembers the user's id and gen, so
 * a newer directory that changes or removes the user ends it (um_web_prune() in lamp_um.h).
 */
bool auth_sess_add_user(auth_sess_table_t *t, const uint8_t token_hash[AUTH_HASH_LEN], uint8_t role, int64_t now,
                        bool time_valid, const uint8_t user[AUTH_USER_ID_LEN], uint32_t user_gen);

/**
 * Find a session by token hash. Without valid time every stored session counts (the expiry is checked after
 * the clock was synchronised); with valid time expired sessions are not found.
 * @return index or -1
 */
int auth_sess_find(const auth_sess_table_t *t, const uint8_t token_hash[AUTH_HASH_LEN], int64_t now,
                   bool time_valid);

/** Remove the session with this token hash. @return true if one was removed */
bool auth_sess_remove_hash(auth_sess_table_t *t, const uint8_t token_hash[AUTH_HASH_LEN]);

/** Remove all sessions of a role. @return number removed */
size_t auth_sess_remove_role(auth_sess_table_t *t, uint8_t role);

/**
 * Call once the clock is valid: sessions without expiry get now + TTL, expired ones are removed.
 * @return true if the table changed (save it)
 */
bool auth_sess_fix_time(auth_sess_table_t *t, int64_t now);

/*
 * Blob: version 1 (records token hash 32, role, expires 8 bytes LE) while no session has a user of the user
 * management, so an older firmware after a rollback still reads it; else version 2 (each record also: um flag,
 * user 8, user_gen u32 LE).
 */
#define AUTH_SESS_REC_V1_LEN (AUTH_HASH_LEN + 1 + 8)
#define AUTH_SESS_REC_V2_LEN (AUTH_SESS_REC_V1_LEN + 1 + AUTH_USER_ID_LEN + 4)

/** Size of the largest encoded session table (version 2). */
#define AUTH_SESS_BLOB_MAX (2 + AUTH_SESS_MAX * AUTH_SESS_REC_V2_LEN)

/** Encode for NVS. @return length, 0 if buf is too small */
size_t auth_sess_encode(const auth_sess_table_t *t, uint8_t *buf, size_t size);

/** Decode from NVS (version 1 or 2); rejects unknown versions, bad lengths, unknown roles and a bad um flag. */
bool auth_sess_decode(const uint8_t *buf, size_t len, auth_sess_table_t *t);

#ifdef __cplusplus
}
#endif
