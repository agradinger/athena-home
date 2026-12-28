/*
 * The light's side of the user management (README "User management"), pure C: the time floor and estimate, the role
 * mapping, which directory to take, the token check of session.token and of every sealed request of a token session,
 * the grants (the light remembers a phone, README "Grants") and the token admission with a grant,
 * the password lookup in the directory with the failure lock (web login, session.login), and ending web logins of
 * users a newer directory changed or removed. The byte layouts are shared/components/um_format; the crypto (ECDSA,
 * ECDH, HKDF, AES-GCM, PBKDF2) is in components/lamp_crypto, called by main/.
 *
 * Three role encodings exist and stay apart: the user management's role byte (UM_ROLE_USER 1, UM_ROLE_ADMIN 3), the
 * op table's cmd_role_t (USER 1 < ADMIN 2) and the web login's auth_role_t (ADMIN 0, USER 1). The functions below are
 * the only place that maps between them.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "lamp_auth.h"
#include "lamp_cmd_ops.h"
#include "pw_lock.h"
#include "um_format.h"

#ifdef __cplusplus
extern "C" {
#endif

#define UM_TIME_MIN 1735689600u             /**< 2025-01-01: earlier values never raise the floor */
#define UM_FLOOR_SAVE_STEP_S (6u * 3600u)   /**< the floor is written when the estimate is this far ahead */

/* ---------------------------------------------------------------- time floor */

/**
 * The floor is a lower bound of the current Unix time that only rises. floor_up_s is the uptime (seconds since the
 * start) at which it was set, so the offline estimate is floor + (uptime - floor_up_s). stored is the value in NVS
 * (0 = none).
 */
typedef struct {
    uint32_t stored;
    uint32_t floor;
    int64_t floor_up_s;
} um_time_t;

/** At the start: the floor is the stored value (0 = none), counted from uptime 0. */
void um_time_boot(um_time_t *t, uint32_t stored);

/** floor + (up_s - floor_up_s), saturated at UINT32_MAX (an earlier up_s than floor_up_s counts as floor_up_s). */
uint32_t um_time_offline(const um_time_t *t, int64_t up_s);

/** The estimate: the larger of the SNTP time (while it is valid) and the offline estimate. */
uint32_t um_time_estimate(const um_time_t *t, int64_t up_s, bool sntp_valid, uint32_t sntp_now);

/**
 * Raise the floor to v (the SNTP time, a checked token's iat, a checked directory's issued). Ignored when v is below
 * UM_TIME_MIN or not above the offline estimate. @return true if the floor rose
 */
bool um_time_raise(um_time_t *t, uint32_t v, int64_t up_s);

/**
 * Should the floor be written now? True when the offline estimate is at least UM_TIME_MIN and either nothing is
 * stored or it is at least UM_FLOOR_SAVE_STEP_S above the stored value. value receives the estimate to write; call
 * um_time_saved() after writing it.
 */
bool um_time_save_due(const um_time_t *t, int64_t up_s, uint32_t *value);

/** The value was written to NVS. */
void um_time_saved(um_time_t *t, uint32_t value);

/** A token counts while estimate < exp. */
bool um_time_token_ok(uint32_t estimate, uint32_t exp);

/* ---------------------------------------------------------------- roles */

/** UM_ROLE_ADMIN -> CMD_ROLE_ADMIN, UM_ROLE_USER -> CMD_ROLE_USER, anything else CMD_ROLE_NONE. */
cmd_role_t um_role_cmd(uint8_t role);

/** For a web login: UM_ROLE_ADMIN -> AUTH_ROLE_ADMIN, UM_ROLE_USER -> AUTH_ROLE_USER. @return false otherwise */
bool um_role_auth(uint8_t role, auth_role_t *out);

/* ---------------------------------------------------------------- directory */

typedef enum {
    UM_DIR_NEWER,     /**< check the signature, decrypt, then store it */
    UM_DIR_NOT_NEWER, /**< seq not above the stored one: answer {seq: stored}, change nothing */
    UM_DIR_WRONG_KID, /**< "wrong_um": another user management */
} um_dir_order_t;

/** Which directory to take. have: a directory is stored (pending: false, so any seq of the right kid is newer). */
um_dir_order_t um_dir_order(const uint8_t own_kid[UM_KID_LEN], bool have, uint32_t stored_seq,
                            const um_dir_hdr_t *h);

/* ---------------------------------------------------------------- tokens */

typedef enum {
    UM_TOK_OK,
    UM_TOK_WRONG_KID, /**< "wrong_um" */
    UM_TOK_EXPIRED,   /**< "expired": estimate >= exp */
    UM_TOK_NO_USER,   /**< "auth_required": the user is not in the directory */
    UM_TOK_OLD_GEN,   /**< "auth_required": token.gen < the user's gen */
} um_tok_check_t;

/**
 * Check a parsed token whose signature the caller verified under pk_um (session.token), or a running token session's
 * token on every sealed request (then with the current directory). Order: kid, expiry, user, gen. The role comes from
 * the directory (re-read on every request).
 * @param role  out: the user's role on UM_TOK_OK, CMD_ROLE_NONE otherwise (may be NULL)
 */
um_tok_check_t um_token_check(const um_token_t *t, const uint8_t own_kid[UM_KID_LEN], const um_dir_plain_t *dir,
                              uint32_t estimate, cmd_role_t *role);

/** "wrong_um", "expired" or "auth_required"; NULL for UM_TOK_OK. */
const char *um_tok_error(um_tok_check_t c);

/* ---------------------------------------------------------------- grants */

#define UM_GRANTS_MAX 8
#define UM_GRANT_PKH_LEN 16                                     /**< SHA-256(pk_phone)[0..16] */
#define UM_GRANT_LEN (UM_GRANT_PKH_LEN + UM_ID_LEN + 4 + 4)     /**< pkh | user | gen u32 | used u32 */
#define UM_GRANTS_BLOB_MAX (2 + UM_GRANTS_MAX * UM_GRANT_LEN)   /**< ver u8 = 1 | n u8 | n grants: 258 */
#define UM_GRANT_USED_STEP_S (24u * 3600u)                      /**< used is written at most once per 24 h */

/** One phone the light remembers: its key hash, the user it opened the light as, that user's gen then, when used. */
typedef struct {
    uint8_t pkh[UM_GRANT_PKH_LEN];
    uint8_t user[UM_ID_LEN];
    uint32_t gen;
    uint32_t used; /**< the light's time estimate */
} um_grant_t;

typedef struct {
    uint8_t n;
    um_grant_t g[UM_GRANTS_MAX];
} um_grants_t;

void um_grants_init(um_grants_t *t);

/** Blob version 1, at most UM_GRANTS_MAX, exactly 2 + n * UM_GRANT_LEN bytes. @return false (t empty) otherwise */
bool um_grants_decode(um_grants_t *t, const uint8_t *in, size_t len);

/** @return the blob's length, 0 if out is too small */
size_t um_grants_encode(const um_grants_t *t, uint8_t *out, size_t size);

/** Index of the grant of this phone (pkh), -1 if none. One grant per phone. */
int um_grant_find(const um_grants_t *t, const uint8_t pkh[UM_GRANT_PKH_LEN]);

/**
 * A successful session.token with a valid token, or a session.login: create or refresh the phone's grant (user and
 * gen as now). A new grant, or a changed user or gen, sets used = now; else used moves only when now is at least
 * UM_GRANT_USED_STEP_S after it. When all are taken, the one used longest ago is replaced.
 * @return true if t changed (write it)
 */
bool um_grant_note(um_grants_t *t, const uint8_t pkh[UM_GRANT_PKH_LEN], const uint8_t user[UM_ID_LEN], uint32_t gen,
                   uint32_t now);

/**
 * A newer directory was stored: drop every grant whose user is gone or whose gen is no longer the user's gen.
 * @return the number dropped (write t if > 0)
 */
size_t um_grants_prune(um_grants_t *t, const um_dir_plain_t *dir);

/**
 * The grant of this phone and user whose gen equals the user's gen in dir. gen: that gen (may be NULL).
 * @return its index, -1 if none
 */
int um_grant_match(const um_grants_t *t, const uint8_t pkh[UM_GRANT_PKH_LEN], const uint8_t user[UM_ID_LEN],
                   const um_dir_plain_t *dir, uint32_t *gen);

/**
 * session.token: a token whose signature the caller verified. A token that passes um_token_check() opens the light
 * (by_grant false); an expired one, or one whose gen is behind, opens it only with a matching grant (by_grant true).
 * gen: the gen the session keeps (the user's gen in dir); role: from dir. Every other result is um_token_check()'s.
 */
um_tok_check_t um_token_admit(const um_token_t *t, const uint8_t own_kid[UM_KID_LEN], const um_dir_plain_t *dir,
                              uint32_t estimate, const um_grants_t *grants, const uint8_t pkh[UM_GRANT_PKH_LEN],
                              bool *by_grant, uint32_t *gen, cmd_role_t *role);

/* ---------------------------------------------------------------- password lookup */

typedef enum {
    UM_PW_OK,     /**< a user has this password: the lock is reset */
    UM_PW_WRONG,  /**< no user: counted as a failure */
    UM_PW_LOCKED, /**< the lock is running: nothing checked, nothing counted */
} um_pw_t;

/**
 * Check a verifier (PBKDF2 of the password with the directory's salt and iter, computed by the caller only if
 * pw_lock_remaining_s() was 0) against every user in constant time. The light's one failure lock counts.
 * @param index   out: the user's index on UM_PW_OK, -1 otherwise (may be NULL)
 * @param lock_s  out: UM_PW_LOCKED: seconds left; UM_PW_WRONG: the lock that starts now (0 = none); else 0
 */
um_pw_t um_pw_check(pw_lock_t *lock, int64_t now_ms, const um_dir_plain_t *dir,
                    const uint8_t verifier[UM_VERIFIER_LEN], int *index, uint32_t *lock_s);

/** True while the user exists with a gen not above gen (an elevation or a web login of that user still counts). */
bool um_user_current(const um_dir_plain_t *dir, const uint8_t id[UM_ID_LEN], uint32_t gen);

/**
 * A new directory on a trusted light: remove every web session that is not a current user of it (sessions without a
 * user too: a trusted light has no passwords of its own). @return the number removed (save the table if > 0)
 */
size_t um_web_prune(auth_sess_table_t *t, const um_dir_plain_t *dir);

#ifdef __cplusplus
}
#endif
