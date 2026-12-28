/*
 * Messages of the phones (see ../../README.md "Messages"): kind 0x10 control messages are answered here
 * (gateway.hello, gateway.route, gateway.lan, gateway.wifi.*), kinds 0x01 and 0x02 go byte for byte to the routed
 * light over TCP as LAN frames ([len u16 BE][message], olp_lan_frame.h), every LAN frame from the light of kind 0x01
 * or 0x02 goes back as one Bluetooth message (any other kind is dropped).
 * No parsing of forwarded messages, no keys of the light.
 *
 * One route per Bluetooth connection (slot, gen). It ends with either side: the end of the TCP connection ends the
 * Bluetooth connection, the end of the Bluetooth connection closes the TCP connection.
 *
 * The background search (task gw_disc, see ../../README.md "Background search") keeps the table that gateway.lan
 * answers from: an mDNS round every 30 s while the Wi-Fi is connected, a 3 s Bluetooth scan every 30 s (gatt.c).
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"

#define GW_KIND_PLAIN 0x01u
#define GW_KIND_SEALED 0x02u
#define GW_KIND_GATEWAY 0x10u

/** Start the route tasks and the background search. name and id (12 hex digits, gw_hex_id) are the gateway's for gateway.hello and gateway.lan
 *  (kept, not copied). Call once, before gw_gatt_start(). */
esp_err_t gw_route_start(const char *name, const char *id);

/** A complete message from the phone of (slot, gen); copied. NimBLE host task; never blocks. */
void gw_route_submit(int slot, uint32_t gen, const uint8_t *msg, size_t len);

/** True if the slot has no route open and no message in work: preferred for a new connection. */
bool gw_route_slot_idle(int slot);

/** Log the free heap and the stack high-water marks of the gateway's tasks (once after the start, once after the
 *  first route closed, once after the 20th background search). */
void gw_route_log_ram(const char *when);

/** A light's connectable advertisement heard in a scan: public address, most significant byte first, and its RSSI.
 *  NimBLE host task; never blocks (dropped while the table is busy: the next advertisement follows). */
void gw_route_ble_seen(const uint8_t addr_msb[6], int8_t rssi);

/** A scan response with a name (len bytes, not terminated) from a public address, most significant byte first; renames
 *  a light heard over Bluetooth. NimBLE host task; never blocks. */
void gw_route_ble_name(const uint8_t addr_msb[6], const char *name, size_t len);

/** A complete message from the gateway's own connection to a light (relay or directory push); copied. NimBLE host
 *  task; never blocks. */
void gw_route_light_msg(uint32_t tag, const uint8_t *msg, size_t len);

/** The gateway's own connection to a light ended. NimBLE host task; never blocks. */
void gw_route_light_down(uint32_t tag);
