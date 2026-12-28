/*
 * Route choice, the pairing gate of the Bluetooth relay and the directory push records (../../README.md, "Route
 * choice", "Bluetooth relay", "Directory push"). Pure C, no ESP-IDF calls: host tested.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "gw_core.h"

#ifdef __cplusplus
extern "C" {
#endif

#define GW_RELAY_PAIR_MIN_RSSI (-75) /**< default of ATHENA_GW_RELAY_PAIR_RSSI */
#define GW_PUSH_MAX 16

/* ---------------------------------------------------------------- route choice */

typedef enum {
    GW_VIA_ANY, /**< no via: Wi-Fi first, then the relay */
    GW_VIA_LAN,
    GW_VIA_BLE,
} gw_via_t;

/** args.via: NULL (missing) is GW_VIA_ANY, "lan" and "ble" as named. @return false for anything else */
bool gw_via_parse(const char *via, gw_via_t *out);

/** The via string of the route MAC input: "" for GW_VIA_ANY. */
const char *gw_via_name(gw_via_t via);

typedef enum {
    GW_ROUTE_LAN,  /**< try Wi-Fi (mDNS lookup, TCP) */
    GW_ROUTE_BLE,  /**< try the relay */
    GW_ROUTE_FAIL, /**< answer the error: the Wi-Fi error, or "not_found" when there was none */
} gw_route_step_t;

/** The first try. heard: the light was heard over Bluetooth in the last 160 s (gw_lan_near()). */
gw_route_step_t gw_route_first(gw_via_t via, bool heard);

/** After the Wi-Fi try failed with lan_error: the relay only without via, only for no_wifi, not_found, light_old or
 *  unreachable, and only when the light was heard. */
gw_route_step_t gw_route_after_lan(gw_via_t via, const char *lan_error, bool heard);

/** The light's public Bluetooth address (most significant byte first) from its id: 12 hex digits (either case) of
 *  its Wi-Fi station MAC, the last byte + 2 (mod 256, no carry; the reverse of gw_lan_dev_from_ble()).
 *  @return false for anything else */
bool gw_ble_addr_from_dev(const char *dev, uint8_t addr_msb[6]);

/** Is dev heard over Bluetooth (a Bluetooth source within GW_LAN_NEAR_EXPIRE_MS)? rssi: its last RSSI (may be NULL). */
bool gw_lan_near(const gw_lan_t *lan, const char *dev, int64_t now_ms, int8_t *rssi);

/* ---------------------------------------------------------------- pairing gate */

typedef enum {
    GW_PAIR_FORWARD,   /**< not a pairing step, or allowed: forward it */
    GW_PAIR_FORBIDDEN, /**< "pair_forbidden": the relay was not opened by a signed-in admin */
    GW_PAIR_TOO_FAR,   /**< "too_far": the gateway hears the light below min_rssi, or not at all */
    GW_PAIR_DROP,      /**< a plain message the gateway cannot read, on a relay without admin auth: dropped */
} gw_pair_gate_t;

/** A pairing step: an op that starts with "pair.". NULL is none. */
bool gw_op_is_pairing(const char *op);

/**
 * The gate for one plain message from the phone. parsed: it passed the light's own reading (olp_json_depth_ok() with
 * OLP_JSON_DEPTH_MAX, cJSON_ParseWithLength on the exact bytes, a JSON object); op: its case-sensitive string member
 * op (NULL if missing or not a string). Only on a relay (the Wi-Fi route is never gated). A message that did not
 * parse is dropped on a relay without admin auth (fail closed) and forwarded on an admin route (the light cannot
 * read a pairing step in it either). Order: drop, then forbidden, then too far.
 */
gw_pair_gate_t gw_pair_gate(bool relay, bool parsed, const char *op, bool admin_route, bool have_rssi, int rssi,
                            int min_rssi);

/** "pair_forbidden" or "too_far"; NULL for GW_PAIR_FORWARD. */
const char *gw_pair_gate_code(gw_pair_gate_t g);

/* ---------------------------------------------------------------- directory push */

typedef struct {
    char dev[GW_LAN_ID_MAX + 1];
    uint32_t confirmed; /**< highest seq the light confirmed (0 = none) */
    uint32_t refused;   /**< seq the light refused (no push until a newer one) */
    int64_t used_ms;    /**< last push or answer: the least recent record is dropped when full */
} gw_push_rec_t;

typedef struct {
    gw_push_rec_t r[GW_PUSH_MAX];
    size_t n;
} gw_push_t;

typedef enum {
    GW_PUSH_OK,      /**< ok: data.seq is the light's seq now */
    GW_PUSH_REFUSED, /**< not_trusted, wrong_um, not_joined or unknown_op: do not try this seq again */
    GW_PUSH_FAILED,  /**< no answer, a failed connection, another error: try again next round */
} gw_push_result_t;

void gw_push_init(gw_push_t *p);

/** Push seq to dev now? Not while a route to it is open, not when it confirmed or refused seq or a newer one. */
bool gw_push_due(const gw_push_t *p, const char *dev, uint32_t seq, bool route_open);

/** The answer of a push: ok (with the light's data.seq), or the error code (NULL: no answer). */
gw_push_result_t gw_push_classify(bool ok, const char *error_code);

/** Note the result of pushing seq: GW_PUSH_OK with reply_seq >= seq confirms it (a lower reply counts as failed). */
void gw_push_note(gw_push_t *p, const char *dev, uint32_t seq, gw_push_result_t res, uint32_t reply_seq,
                  int64_t now_ms);

#ifdef __cplusplus
}
#endif
