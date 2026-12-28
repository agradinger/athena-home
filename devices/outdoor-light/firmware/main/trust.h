/*
 * The light's side of the user management (../README.md "User management"): the states untrusted, pending and
 * trusted, the ops um.trust, um.join and um.directory, the token check of session.token and of every sealed request
 * of a token session, the directory with the users' verifiers (web login, auth.elevate on a trusted light) and the
 * time floor. Stored in NVS namespace um: pk (pk_um), sd (S_d), kdir (K_dir), dir (the newest directory), floor.
 *
 * The pure rules are components/lamp_core (lamp_um.h) and shared/components/um_format; this file holds the state,
 * the crypto calls (lamp_crypto.h) and NVS. Thread-safe (one mutex): olp_worker, httpd and the SNTP callback call in.
 * Nothing here logs a key, a token, a verifier, K_dir or the directory; only states, seq numbers and error codes.
 *
 * The callers act on a change: a light that became trusted (um.join) erases its own passwords and web logins
 * (auth_um_joined()) and makes every paired phone a user phone (phones_demote_all()); a new directory ends the web
 * logins of users it changed or removed (auth_um_directory_changed()).
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "lamp_cmd_ops.h"
#include "um_format.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    TRUST_NONE,    /**< untrusted: nothing stored, the light behaves as before */
    TRUST_PENDING, /**< um.trust done: pk_um and S_d stored, no directory yet */
    TRUST_TRUSTED, /**< um.join done: K_dir and a directory stored too */
} trust_state_t;

/** Load the stored state. Call after settings_init() (and a factory reset), before auth_init(). */
esp_err_t trust_init(void);

trust_state_t trust_state(void);

/** hello.um: kid (16 hex digits) and seq (0 while pending). @return false while untrusted */
bool trust_hello(char kid_hex[2 * UM_KID_LEN + 1], uint32_t *seq);

/** Plain-language text for an error code of the functions below. */
const char *trust_err_message(const char *code);

/**
 * um.trust {pk_um} -> {pk_d, kid}. The caller checked the session (a paired phone's, admin) and the busy rules.
 * @return NULL on success, else the error code ("bad_request", "um_exists", "internal")
 */
const char *trust_op_trust(const uint8_t pk_um[UM_PK_LEN], uint8_t pk_d[UM_PK_LEN], uint8_t kid[UM_KID_LEN]);

/**
 * um.join {dir, k_dir_box} -> {seq}. joined: the light became trusted by this call (the caller then erases the
 * light's passwords and demotes its phones); changed: a new directory was stored.
 * @return NULL on success, else "not_trusted", "bad_request", "wrong_um", "bad_signature", "bad_box", "internal"
 */
const char *trust_op_join(const char *dir_b64, const char *kbox_b64, uint32_t *seq, bool *joined, bool *changed);

/**
 * um.directory {dir} -> {seq}: a newer directory is stored (changed), an older or equal one changes nothing.
 * @return NULL on success, else "not_trusted", "not_joined", "bad_request", "wrong_um", "bad_signature", "internal"
 */
const char *trust_op_directory(const char *dir_b64, uint32_t *seq, bool *changed);

/**
 * session.token {token, pk_e, n_p} -> {pk_de, n_d}: checks the token (format, kid, signature, expiry, user and gen)
 * and derives the session keys. tok receives the parsed token (it is re-checked on every sealed request).
 * @return NULL on success, else "not_trusted", "not_joined", "bad_request", "wrong_um", "bad_token", "expired",
 *         "auth_required", "internal"
 */
const char *trust_token_start(const char *token_b64, const uint8_t pk_e[UM_PK_LEN], const uint8_t n_p[UM_NONCE_LEN],
                              uint8_t pk_de[UM_PK_LEN], uint8_t n_d[UM_NONCE_LEN], uint8_t k_p2d[UM_KEY_LEN],
                              uint8_t k_d2p[UM_KEY_LEN], um_token_t *tok);

/**
 * A running token session's check on every sealed request: still trusted with the same kid, not expired, the user in
 * the current directory with token.gen >= user.gen. @return the user's role now, CMD_ROLE_NONE if it no longer counts
 */
cmd_role_t trust_token_role(const um_token_t *tok);

/** The user exists in the current directory with a gen not above gen. role: the user's role byte (may be NULL). */
bool trust_user_current(const uint8_t id[UM_ID_LEN], uint32_t gen, uint8_t *role);

/** A copy of the current directory's users and its salt and iteration count (trusted only). Caller wipes dir. */
bool trust_dir_copy(um_dir_plain_t *dir, uint8_t salt[UM_SALT_LEN], uint32_t *iter);

/** Raise the time floor from a valid SNTP clock and write it when due. Any task; cheap (called every second). */
void trust_time_tick(void);

#ifdef __cplusplus
}
#endif
