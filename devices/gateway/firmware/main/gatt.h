/*
 * Bluetooth side of the gateway (NimBLE peripheral, see ../../README.md "Bluetooth (GATT)").
 *
 * Service e42c0011-3a56-4cf2-afc4-d02c9b039f77: RX ...0012... (write, write without response), TX ...0013... (notify),
 * packets as in lamp_ble_frame.h. At most CONFIG_BT_NIMBLE_MAX_CONNECTIONS phones. Each connection lives in a slot
 * (0..GW_GATT_SLOTS-1) with a generation that changes with every connection, so a late message never reaches the
 * next phone. Complete messages go to gw_route_submit(); the gateway never parses them here.
 *
 * Brief scans (gw_gatt_scan) hear the lights: their connectable advertisements go to gw_route_ble_seen(), scan
 * responses with a name to gw_route_ble_name(). Advertising keeps running during a scan.
 *
 * Central role (gw_gatt_light_*): one connection to a light at a time, for the relay and the directory push (see
 * ../../README.md "Bluetooth relay"). The gateway writes the light's RX e42c0002-... without response and subscribes
 * to its TX e42c0003-..., with the same packet framing. Every complete message of the light goes to
 * gw_route_light_msg(), the end of the connection to gw_route_light_down() (NimBLE host task). The caller (route.c)
 * makes sure only one task uses the light connection at a time.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "sdkconfig.h"

/* At most 2 phones; the third connection (CONFIG_BT_NIMBLE_MAX_CONNECTIONS = 3) is the gateway's own one to a light
 * (relay or directory push). One slot more than phones: a slot whose route is still closing never blocks a new phone. */
#define GW_GATT_PHONES 2
#define GW_GATT_SLOTS (GW_GATT_PHONES + 1)
_Static_assert(CONFIG_BT_NIMBLE_MAX_CONNECTIONS >= GW_GATT_PHONES + 1, "2 phones and 1 light");

/** Start NimBLE and advertise under name (scan response). Call once. */
esp_err_t gw_gatt_start(const char *name);

/**
 * Send one message (1..4096 bytes) to the phone of (slot, gen) as notifications; blocks up to about 1 s while the
 * Bluetooth buffers are full. Any task except the NimBLE host task. One message at a time (internal lock), so
 * messages never interleave.
 * @return ESP_ERR_INVALID_STATE if that connection is gone or has not subscribed to TX
 */
esp_err_t gw_gatt_send(int slot, uint32_t gen, const uint8_t *msg, size_t len);

/** True while the connection (slot, gen) exists. */
bool gw_gatt_current(int slot, uint32_t gen);

/** ATT MTU of the connection (slot, gen); 0 if it is gone. */
uint16_t gw_gatt_mtu(int slot, uint32_t gen);

/** End the connection (slot, gen) if it still exists (the phone connects again). */
void gw_gatt_end(int slot, uint32_t gen);

/** RSSI of the connection (slot, gen) in dBm; false if it is gone or the controller has no value. */
bool gw_gatt_rssi(int slot, uint32_t gen, int8_t *rssi);

/**
 * Scan for ms milliseconds (active, interval and window 100 ms: all the time, every report) for the lights'
 * advertisements; returns at once, the scan ends by itself. Any task. A scan that already runs and a host that is not
 * synced yet are silent no-ops.
 * @return true if a scan started
 */
bool gw_gatt_scan(uint32_t ms);

/** True while a scan runs. */
bool gw_gatt_scanning(void);

/**
 * Connect to the light at its public address (most significant byte first) as central, exchange the MTU (517), find
 * its service and subscribe to its TX, all within timeout_ms. Blocks; any task except the NimBLE host task. tag (the
 * caller's number for this connection) comes back with every message and the end of it (gw_route_light_msg, _down),
 * so nothing of an older connection is taken for this one.
 * @return ESP_ERR_INVALID_STATE while a light connection exists or the host is not synced, ESP_ERR_TIMEOUT, ESP_FAIL
 */
esp_err_t gw_gatt_light_open(const uint8_t addr_msb[6], uint32_t timeout_ms, uint32_t tag);

/** True while the light connection is up (subscribed). */
bool gw_gatt_light_up(void);

/** True while a light connection exists or is being made (no Bluetooth scan then). */
bool gw_gatt_light_busy(void);

/** Send one message (1..4096 bytes) to the light; blocks up to about 1 s while the buffers are full. */
esp_err_t gw_gatt_light_send(const uint8_t *msg, size_t len);

/** RSSI of the light connection in dBm; false if it is gone or unknown. */
bool gw_gatt_light_rssi(int8_t *rssi);

/** ATT MTU of the light connection; 0 if it is gone. */
uint16_t gw_gatt_light_mtu(void);

/** End the light connection (if any) and wait up to 1 s for it to be gone. */
void gw_gatt_light_close(void);
