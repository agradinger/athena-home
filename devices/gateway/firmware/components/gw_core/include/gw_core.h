/*
 * Pure parts of the gateway (see ../../README.md): the setup window and RSSI gate for gateway.wifi.set/forget,
 * text checks, base64url, the scan list and its reuse, the hex id and the gateway.lan collector. No ESP-IDF calls:
 * host tested.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GW_SETUP_WINDOW_MS (10LL * 60 * 1000) /**< after a power-on reset */
#define GW_MIN_RSSI (-75)                      /**< dBm: the phone must be near the gateway */
#define GW_SSID_MAX 32
#define GW_PASS_MAX 64

/* ---------------------------------------------------------------- gate */

typedef enum {
    GW_GATE_OK,
    GW_GATE_LOCKED,  /**< Wi-Fi saved and not within 10 min after a power-on */
    GW_GATE_TOO_FAR, /**< RSSI unknown or below GW_MIN_RSSI */
} gw_gate_t;

/** Set and forget allowed now (without the RSSI check): no Wi-Fi saved, or a power-on less than 10 min ago. */
bool gw_setup_open(bool wifi_saved, bool power_on, int64_t uptime_ms);

/** Whole minutes left of the power-on window, rounded up; 0 when it is closed or the start was no power-on. */
int gw_setup_minutes_left(bool power_on, int64_t uptime_ms);

/** The gate for gateway.wifi.set and .forget. */
gw_gate_t gw_gate(bool wifi_saved, bool power_on, int64_t uptime_ms, bool have_rssi, int rssi);

/* ---------------------------------------------------------------- text */

/** 1..max_len bytes of valid UTF-8 without control characters (U+0000..U+001F, U+007F..U+009F). */
bool gw_text_valid(const char *text, size_t max_len);

/** As gw_text_valid() for len bytes at text (not terminated; NULL only with len 0, which is invalid). */
bool gw_text_valid_n(const char *text, size_t len, size_t max_len);

/** The length of text[0..len) cut to at most max bytes at a UTF-8 character boundary. */
size_t gw_utf8_cut(const char *text, size_t len, size_t max);

/** The 6-byte address as 12 lowercase hex digits; out needs 13 bytes (terminated). */
void gw_hex_id(const uint8_t mac[6], char out[13]);

/** Wi-Fi password: "" (open), 8..63 characters, or 64 hex digits. */
bool gw_password_ok(const char *password);

/**
 * Decode base64url without padding (RFC 4648 §5).
 * @return the number of bytes written, or SIZE_MAX for an invalid character, a bad length, non-zero trailing bits
 *         or a result longer than out_max
 */
size_t gw_b64url_decode(const char *in, size_t in_len, uint8_t *out, size_t out_max);

/** Encode base64url without padding; out needs gw_b64url_len(len) + 1 bytes (terminated). */
void gw_b64url_encode(const uint8_t *in, size_t len, char *out);
size_t gw_b64url_len(size_t len);

/* ---------------------------------------------------------------- scan list */

typedef struct {
    char ssid[GW_SSID_MAX + 1];
    int8_t rssi;
    bool secure;
} gw_ap_t;

/**
 * Clean a scan result in place: drops hidden (empty) and invalid UTF-8 names, keeps each SSID once (its strongest
 * entry), sorts strongest first.
 * @return the number of entries left
 */
size_t gw_scan_prepare(gw_ap_t *aps, size_t n);

#define GW_SCAN_REUSE_MS 10000 /**< a scan this soon after the last one returns its list again */

/** True if a scan at now_ms reuses the list of the scan that finished at last_ms (have: there is such a list):
 *  0 <= now_ms - last_ms < GW_SCAN_REUSE_MS. */
bool gw_scan_reuse(int64_t now_ms, int64_t last_ms, bool have);

/* ---------------------------------------------------------------- gateway.lan collector */

#define GW_LAN_MAX 16      /**< lights and gateways each */
#define GW_LAN_ID_MAX 32   /**< bytes of a light or gateway id */
#define GW_LAN_NAME_MAX 64 /**< bytes of a name (cut at a UTF-8 boundary) */
#define GW_LAN_FW_MAX 32   /**< bytes of a firmware version */

typedef struct {
    char dev[GW_LAN_ID_MAX + 1];
    char name[GW_LAN_NAME_MAX + 1];
    bool olp;                     /**< TXT olp is a port: the light has a LAN link */
    char fw[GW_LAN_FW_MAX + 1];   /**< "" if missing or invalid */
} gw_lan_light_t;

typedef struct {
    char id[GW_LAN_ID_MAX + 1];
    char name[GW_LAN_NAME_MAX + 1];
} gw_lan_peer_t;

typedef struct {
    gw_lan_light_t lights[GW_LAN_MAX];
    size_t n_lights;
    gw_lan_peer_t peers[GW_LAN_MAX];
    size_t n_peers;
    bool more; /**< an entry did not fit (cap) */
} gw_lan_t;

/** Empty the collector; needed before each gateway.lan, or the previous answers would stay listed. */
void gw_lan_init(gw_lan_t *lan);

/**
 * Add a light from an mDNS answer (values with lengths, not terminated). Skipped (false): an id that is empty, longer
 * than GW_LAN_ID_MAX or not valid UTF-8, or one already listed (the first answer wins). The name is cut to
 * GW_LAN_NAME_MAX at a UTF-8 boundary; if it is missing, empty or not valid UTF-8 the id is used. fw is kept only if
 * it is valid UTF-8 of 1..GW_LAN_FW_MAX bytes. A light beyond GW_LAN_MAX sets more and is dropped.
 * @return true if added
 */
bool gw_lan_add_light(gw_lan_t *lan, const char *id, size_t id_len, const char *name, size_t name_len, bool olp,
                      const char *fw, size_t fw_len);

/** Add a gateway (same id and name rules); own_id (terminated) is never added. A gateway beyond GW_LAN_MAX sets
 *  more and is dropped. @return true if added */
bool gw_lan_add_peer(gw_lan_t *lan, const char *own_id, const char *id, size_t id_len, const char *name,
                     size_t name_len);

#ifdef __cplusplus
}
#endif
