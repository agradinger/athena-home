/*
 * Pure parts of the gateway (see ../../README.md): the setup window and RSSI gate for gateway.wifi.set/forget,
 * text checks, base64url, the scan list and its reuse, the hex id and the gateway.lan table (the lights and gateways
 * seen by mDNS and Bluetooth, see "Background search"). No ESP-IDF calls: host tested.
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

/* ---------------------------------------------------------------- gateway.lan table */

#define GW_LAN_MAX 16                /**< lights and gateways each */
#define GW_LAN_ID_MAX 32             /**< bytes of a light or gateway id */
#define GW_LAN_NAME_MAX 64           /**< bytes of a name (cut at a UTF-8 boundary) */
#define GW_LAN_FW_MAX 32             /**< bytes of a firmware version */
#define GW_LAN_EXPIRE_MS (90LL * 1000) /**< an mDNS source or gateway is kept while now - last seen <= this; also how
                                            long more stays */
#define GW_LAN_NEAR_EXPIRE_MS (160LL * 1000) /**< a Bluetooth source is kept while now - last seen <= this: up to 4
                                                  scans in a row (every 30 s) may miss the light */

/** Where a light's name came from; a higher source is never replaced by a lower one. */
typedef enum {
    GW_LAN_NAME_ID = 0,   /**< no name known: the id */
    GW_LAN_NAME_BLE = 1,  /**< the scan response */
    GW_LAN_NAME_MDNS = 2, /**< TXT name or the instance name */
} gw_lan_name_src_t;

/** A light, one per dev, with its sources merged (mDNS and Bluetooth). */
typedef struct {
    char dev[GW_LAN_ID_MAX + 1];
    char name[GW_LAN_NAME_MAX + 1];
    uint8_t name_src;            /**< gw_lan_name_src_t */
    bool olp;                    /**< TXT olp is a port: the light has a LAN link (mDNS only) */
    char fw[GW_LAN_FW_MAX + 1];  /**< "" if missing or invalid (mDNS only) */
    bool mdns;                   /**< seen by mDNS within GW_LAN_EXPIRE_MS */
    int64_t mdns_ms;             /**< last seen by mDNS */
    uint32_t mdns_search;        /**< the mDNS search of that answer */
    bool ble;                    /**< heard over Bluetooth within GW_LAN_NEAR_EXPIRE_MS */
    int64_t ble_ms;              /**< last heard over Bluetooth */
    int8_t rssi;                 /**< dBm of the last advertisement */
} gw_lan_light_t;

typedef struct {
    char id[GW_LAN_ID_MAX + 1];
    char name[GW_LAN_NAME_MAX + 1];
    int64_t seen_ms;             /**< last seen by mDNS */
    uint32_t search;             /**< the mDNS search of that answer */
} gw_lan_peer_t;

typedef struct {
    gw_lan_light_t lights[GW_LAN_MAX];
    size_t n_lights;
    gw_lan_peer_t peers[GW_LAN_MAX];
    size_t n_peers;
    bool more;      /**< an entry did not fit (cap) at more_ms */
    int64_t more_ms;
} gw_lan_t;

/** Result of adding an answer. */
typedef enum {
    GW_LAN_SKIPPED = 0, /**< invalid, the gateway itself, already answered in this search, or the table is full */
    GW_LAN_ADDED,       /**< a new entry */
    GW_LAN_UPDATED,     /**< an existing entry was refreshed */
} gw_lan_res_t;

/** Empty the table (once at the start). */
void gw_lan_init(gw_lan_t *lan);

/**
 * A light from an mDNS answer of search number `search` (values with lengths, not terminated). Skipped: an id that
 * is empty, longer than GW_LAN_ID_MAX or not valid UTF-8, or one already answered in this search (the first answer
 * wins); a later search updates name, olp and fw. The name is cut to GW_LAN_NAME_MAX at a UTF-8 boundary; if it is
 * missing, empty or not valid UTF-8 the id is used (a Bluetooth name is kept then). fw is kept only if it is valid
 * UTF-8 of 1..GW_LAN_FW_MAX bytes. A new light beyond GW_LAN_MAX sets more and is dropped.
 */
gw_lan_res_t gw_lan_light_mdns(gw_lan_t *lan, uint32_t search, int64_t now_ms, const char *id, size_t id_len,
                               const char *name, size_t name_len, bool olp, const char *fw, size_t fw_len);

/** A gateway from an mDNS answer (same id, name, search and cap rules); own_id (terminated) is never added. */
gw_lan_res_t gw_lan_peer_mdns(gw_lan_t *lan, uint32_t search, int64_t now_ms, const char *own_id, const char *id,
                              size_t id_len, const char *name, size_t name_len);

/** The light id of a Bluetooth address (public, most significant byte first): the last byte - 2 (mod 256, no carry),
 *  12 lowercase hex digits; out needs 13 bytes (terminated). */
void gw_lan_dev_from_ble(const uint8_t addr_msb[6], char out[13]);

/** A light's advertisement: adds the light (name: its id) or refreshes its Bluetooth source and RSSI. A new light
 *  beyond GW_LAN_MAX sets more and is dropped. */
gw_lan_res_t gw_lan_light_ble(gw_lan_t *lan, int64_t now_ms, const uint8_t addr_msb[6], int8_t rssi);

/** A scan response name: renames only a light that is heard over Bluetooth now and has no mDNS name; never adds one.
 *  The name is cut to GW_LAN_NAME_MAX at a UTF-8 boundary and must be valid UTF-8. @return true if renamed */
bool gw_lan_ble_name(gw_lan_t *lan, const uint8_t addr_msb[6], const char *name, size_t name_len);

/** Drop every mDNS source and gateway last seen more than GW_LAN_EXPIRE_MS before now_ms, every Bluetooth source
 *  last heard more than GW_LAN_NEAR_EXPIRE_MS before, and every light left without a source.
 *  @return the number of entries removed (lights and gateways) */
size_t gw_lan_expire(gw_lan_t *lan, int64_t now_ms);

/** The Wi-Fi is gone: drop every mDNS source and every gateway (lights heard over Bluetooth stay).
 *  @return the number of entries removed */
size_t gw_lan_drop_mdns(gw_lan_t *lan);

/** The number of lights heard over Bluetooth at or after since_ms (one scan's result). */
size_t gw_lan_heard_since(const gw_lan_t *lan, int64_t since_ms);

/** True while an entry did not fit within the last GW_LAN_EXPIRE_MS. */
bool gw_lan_more(const gw_lan_t *lan, int64_t now_ms);

#ifdef __cplusplus
}
#endif
