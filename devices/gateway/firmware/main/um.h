/*
 * The user management of the gateway (../../README.md, "User management"): every gateway's identity key idk, and on
 * the authority the signing key sk_um, K_dir, the users, the devices, its certificate, the newest directory and the
 * failure lock (NVS namespace "um"). The ops um.nonce, um.setup, um.login and um.call, the um fields of
 * gateway.hello, the check of gateway.route auth, the directory for the push, and the console's um_status, um_reset
 * and um_bench.
 *
 * The pure rules are gw_core (gw_um.h), the byte layouts shared/components/um_format, the crypto gw_crypto.h. Every
 * function may run in any task (the up tasks of the phones, gw_disc, the console): the state is under one lock, a
 * PBKDF2 runs outside it (one at a time: a second one answers busy). Never logs a password, verifier, token, key,
 * K_dir, box or directory: counts and error codes only.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cJSON.h"
#include "esp_err.h"
#include "um_format.h"

/** An op error: code, message for the app, and retry_s for "locked" (else 0). */
typedef struct {
    const char *code;
    const char *message;
    uint32_t retry_s;
} gw_um_err_t;

/** Load or create the identity key, load the user management if this gateway holds one. gw_id: the gateway's
 *  Bluetooth address, most significant byte first (gateway.hello id). Call once, before the route tasks start. */
esp_err_t gw_um_start(const uint8_t gw_id[UM_GW_ID_LEN]);

/** True once the clock is set (SNTP; 2025-01-01 or later). */
bool gw_um_time_ok(void);

/** Add idk, time_ok and (while it holds one) um {kid, pk, cert, auth_cert, seq} to the gateway.hello data d. */
void gw_um_hello(cJSON *d);

/**
 * um.nonce, um.setup, um.login or um.call (op) of the phone on (slot, gen). @return the reply data, or NULL with err
 * set. slot: 0..GW_GATT_SLOTS-1.
 */
cJSON *gw_um_op(int slot, uint32_t gen, const char *op, const cJSON *args, gw_um_err_t *err);

/**
 * gateway.route auth {token, mac}: a signed-in admin (token as for um.call, role admin now) and the route MAC over
 * dev, via ("", "lan" or "ble") and the token with this connection's nonce (used up). @return NULL if it holds, else
 * the error code (message in *message).
 */
const char *gw_um_route_auth(int slot, uint32_t gen, const char *dev, const char *via, const cJSON *auth,
                             const char **message);

/** The newest directory as base64url (out of at least UM_DIR_B64_SIZE bytes) and its seq. @return false without one */
#define UM_DIR_B64_SIZE ((UM_DIR_MAX + 2) / 3 * 4 + 1) /* 1161: the largest directory (8 users with 32-byte names) */
bool gw_um_dir_b64(char *out, size_t size, uint32_t *seq);

/** Console: the state without any secret (um_status). */
void gw_um_status_print(void);

/** Console: erase the namespace um except idk (um_reset yes). */
esp_err_t gw_um_reset(void);

/** Console: one PBKDF2 with iter iterations over a fixed test input; the time in ms (um_bench). */
esp_err_t gw_um_bench(uint32_t iter, uint32_t *ms);
