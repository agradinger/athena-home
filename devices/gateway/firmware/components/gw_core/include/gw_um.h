/*
 * The authority's user management, pure part (../../README.md, "User management"): the users with their gen and
 * pw_gen rules, last_admin and password_taken, the devices, the stored blobs (NVS namespace um), the directory
 * plaintext, the token checks of um.call / gateway.route auth and the single-use nonce. The byte layouts are
 * shared/components/um_format; the crypto (PBKDF2, ECDSA, ECDH, HKDF, AES-GCM, random) is the caller's (main/um.c).
 * No ESP-IDF calls: host tested.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "um_format.h"

#ifdef __cplusplus
extern "C" {
#endif

#define GW_UM_NAME_MAX 32      /**< bytes of a user's name (a label) */
#define GW_UM_PW_MAX 128       /**< bytes of a password (1..128) */
#define GW_UM_DEVS_MAX 16
#define GW_UM_DEV_MAX 32       /**< bytes of a light's id */
#define GW_UM_DEV_NAME_MAX 64  /**< bytes of a light's name */
#define GW_UM_NONCE_MS 60000   /**< a nonce is valid this long */
#define GW_UM_BLOB_VERSION 1

typedef struct {
    uint8_t id[UM_ID_LEN];
    uint32_t gen;
    uint32_t pw_gen;
    uint8_t role; /**< UM_ROLE_USER or UM_ROLE_ADMIN */
    char name[GW_UM_NAME_MAX + 1];
    uint8_t verifier[UM_VERIFIER_LEN];
} gw_um_user_t;

typedef struct {
    uint8_t count;
    gw_um_user_t u[UM_USERS_MAX];
} gw_um_users_t;

typedef enum {
    GW_UM_OK = 0,
    GW_UM_INVALID,    /**< "bad_request": NULL, a bad name, role or an id already used */
    GW_UM_FULL,       /**< "full": 8 users or 16 devices */
    GW_UM_TAKEN,      /**< "password_taken": another user has this verifier */
    GW_UM_NOT_FOUND,  /**< "not_found": no user with this id */
    GW_UM_LAST_ADMIN, /**< "last_admin": removing or demoting the last admin */
} gw_um_res_t;

/** Error code for the app; NULL for GW_UM_OK. */
const char *gw_um_res_code(gw_um_res_t r);

/** A password: 1..GW_UM_PW_MAX bytes (no other rule). */
bool gw_um_password_ok(const char *pw);

/** A user's name: 1..GW_UM_NAME_MAX bytes of valid UTF-8 without control characters. */
bool gw_um_name_ok(const char *name);

/** Empty store (verifiers wiped). */
void gw_um_users_init(gw_um_users_t *s);

/** Index of the user with this id, -1 if none. */
int gw_um_user_find(const gw_um_users_t *s, const uint8_t id[UM_ID_LEN]);

/** Index of the user with this verifier, -1 if none. Compares with every user in constant time. */
int gw_um_verifier_find(const gw_um_users_t *s, const uint8_t verifier[UM_VERIFIER_LEN]);

/** Number of admins. */
size_t gw_um_admins(const gw_um_users_t *s);

/** A new user with gen 1 and pw_gen 1. The id is random (the caller's); an id in use is GW_UM_INVALID. */
gw_um_res_t gw_um_user_add(gw_um_users_t *s, const uint8_t id[UM_ID_LEN], const char *name, uint8_t role,
                           const uint8_t verifier[UM_VERIFIER_LEN]);

/** Change the label only (gen stays). */
gw_um_res_t gw_um_user_rename(gw_um_users_t *s, const uint8_t id[UM_ID_LEN], const char *name);

/** New password: gen + 1, pw_gen = gen. The user's own current verifier again is allowed (signs out its phones). */
gw_um_res_t gw_um_user_set_password(gw_um_users_t *s, const uint8_t id[UM_ID_LEN],
                                    const uint8_t verifier[UM_VERIFIER_LEN]);

/** New role: gen + 1 (the same role changes nothing, *changed false). Demoting the last admin: GW_UM_LAST_ADMIN. */
gw_um_res_t gw_um_user_set_role(gw_um_users_t *s, const uint8_t id[UM_ID_LEN], uint8_t role, bool *changed);

/** Remove a user (its verifier wiped). The last admin: GW_UM_LAST_ADMIN. */
gw_um_res_t gw_um_user_remove(gw_um_users_t *s, const uint8_t id[UM_ID_LEN]);

/** Blob v1: version, count, then per user id 8 | gen u32 | pw_gen u32 | role | name_len | name | verifier 32. */
#define GW_UM_USERS_BLOB_MAX (2 + UM_USERS_MAX * (UM_ID_LEN + 4 + 4 + 1 + 1 + GW_UM_NAME_MAX + UM_VERIFIER_LEN))

/** @return the blob length, 0 if out is too small or the store is invalid */
size_t gw_um_users_encode(const gw_um_users_t *s, uint8_t *out, size_t size);

/** Rejects another version, a bad length, an invalid user or an id twice; s is then empty. */
bool gw_um_users_decode(gw_um_users_t *s, const uint8_t *in, size_t len);

/** The directory plaintext: every user (id, gen, role, name cut to UM_NAME_MAX at a UTF-8 boundary, verifier) and
 *  the given gateways (at most UM_GWS_MAX). */
bool gw_um_dir_plain(const gw_um_users_t *s, const um_dir_gw_t *gws, size_t n_gws, um_dir_plain_t *out);

/* ---------------------------------------------------------------- devices */

typedef struct {
    char dev[GW_UM_DEV_MAX + 1];
    char name[GW_UM_DEV_NAME_MAX + 1];
    uint8_t pk[UM_PK_LEN]; /**< the light's identity key pk_d */
} gw_um_dev_t;

typedef struct {
    uint8_t count;
    gw_um_dev_t d[GW_UM_DEVS_MAX];
} gw_um_devs_t;

void gw_um_devs_init(gw_um_devs_t *s);

/** Add a light, or replace the entry with the same dev. dev 1..32 and name 1..64 bytes of valid UTF-8 without
 *  control characters, pk uncompressed. */
gw_um_res_t gw_um_dev_add(gw_um_devs_t *s, const char *dev, const char *name, const uint8_t pk[UM_PK_LEN]);

/** Blob v1: version, count, then per device dev_len | dev | name_len | name | pk 65. */
#define GW_UM_DEVS_BLOB_MAX (2 + GW_UM_DEVS_MAX * (1 + GW_UM_DEV_MAX + 1 + GW_UM_DEV_NAME_MAX + UM_PK_LEN))

size_t gw_um_devs_encode(const gw_um_devs_t *s, uint8_t *out, size_t size);
bool gw_um_devs_decode(gw_um_devs_t *s, const uint8_t *in, size_t len);

/* ---------------------------------------------------------------- tokens */

typedef enum {
    GW_TOK_USE,   /**< any op of a current user: token.gen >= gen */
    GW_TOK_RENEW, /**< renew: token.gen >= pw_gen, at any age (an expired token renews too) */
    GW_TOK_ADMIN, /**< an admin op (also gateway.route auth): current and an admin now */
} gw_tok_need_t;

typedef enum {
    GW_TOK_OK = 0,
    GW_TOK_BAD,       /**< "bad_token": another kid (the signature is the caller's check) */
    GW_TOK_EXPIRED,   /**< "expired": now >= exp (never for GW_TOK_RENEW) */
    GW_TOK_NO_USER,   /**< "auth_required": the user is gone */
    GW_TOK_OLD,       /**< "auth_required": token.gen too old for this need */
    GW_TOK_FORBIDDEN, /**< "forbidden": not an admin */
} gw_tok_t;

/** Check a parsed token (signature verified by the caller) against the store. index: the user on GW_TOK_OK. The
 *  role is the store's (current), not the token's. */
gw_tok_t gw_um_token_check(const gw_um_users_t *s, const um_token_t *t, const uint8_t kid[UM_KID_LEN], uint32_t now,
                           gw_tok_need_t need, int *index);

/** "bad_token", "expired", "auth_required" or "forbidden"; NULL for GW_TOK_OK. */
const char *gw_tok_code(gw_tok_t r);

/** Fill a new token for user i (sig not set): gen = the user's gen, its role, iat = now, exp = now + 90 days. */
bool gw_um_token_fill(const gw_um_users_t *s, int i, const uint8_t kid[UM_KID_LEN], uint32_t now,
                      const uint8_t jti[UM_JTI_LEN], const uint8_t pk_phone[UM_PK_LEN], um_token_t *t);

/** um.login (and um.setup): the phone's own Bluetooth connection to this gateway at GW_MIN_RSSI or better (a known
 * RSSI). renew and the other um.call ops work at any distance. */
bool gw_um_near(bool have_rssi, int rssi);

/* ---------------------------------------------------------------- nonce */

/** One per Bluetooth connection: um.nonce sets it, the next um.setup / um.login / um.call / route auth takes it. */
typedef struct {
    bool valid;
    uint8_t n[UM_NONCE_LEN];
    int64_t ms; /**< when it was issued */
} gw_um_nonce_t;

/** A new nonce (replaces the old one). */
void gw_um_nonce_set(gw_um_nonce_t *s, const uint8_t n[UM_NONCE_LEN], int64_t now_ms);

/** Take the nonce: always used up (also when too old). @return false without one or older than GW_UM_NONCE_MS */
bool gw_um_nonce_take(gw_um_nonce_t *s, int64_t now_ms, uint8_t out[UM_NONCE_LEN]);

#ifdef __cplusplus
}
#endif
