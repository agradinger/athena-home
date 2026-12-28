/*
 * Athena Gateway: lets the app reach a light over the home Wi-Fi or the gateway's own Bluetooth where the phone's
 * Bluetooth does not reach it (see ../../README.md). Phone --BLE-- gateway --TCP (the light's LAN link) or BLE (the
 * relay)-- light. The gateway holds no keys of the light and forwards the light's messages byte for byte; it has its
 * own identity key and, on the authority, the user management (um.c).
 */
#include <stdio.h>

#include "esp_app_desc.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "mdns.h"
#include "nvs_flash.h"
#include "console.h"
#include "gw_core.h"
#include "gatt.h"
#include "route.h"
#include "setup.h"
#include "um.h"
#include "wifi.h"

static const char *TAG = "gateway";

static char s_name[24];     /* "Athena Gateway XXXX": the last two bytes of the Bluetooth address */
static char s_hostname[24]; /* "athena-gateway-xxxx" */
static char s_id[13];       /* the Bluetooth address as 12 lowercase hex digits (gateway.hello id, mDNS TXT id) */

/* mDNS service _athena-gw._tcp (see ../../README.md "LAN announcement"): other gateways list this one in
 * gateway.lan. Port 4281 is nominal, nothing listens there. */
#define ANNOUNCE_SERVICE "_athena-gw"
#define ANNOUNCE_PORT 4281

void app_main(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_LOGW(TAG, "NVS damaged or from another version, erasing (the Wi-Fi must be set again)");
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    uint8_t mac[6] = { 0 };
    if (esp_read_mac(mac, ESP_MAC_BT) != ESP_OK) {
        ESP_LOGW(TAG, "no Bluetooth address");
    }
    snprintf(s_name, sizeof(s_name), "Athena Gateway %02X%02X", mac[4], mac[5]);
    snprintf(s_hostname, sizeof(s_hostname), "athena-gateway-%02x%02x", mac[4], mac[5]);
    gw_hex_id(mac, s_id);
    ESP_LOGI(TAG, "%s (%s), firmware %s", s_name, s_id, esp_app_get_description()->version);

    gw_setup_start();
    err = gw_um_start(mac); /* the Bluetooth address is the gateway's id in its certificate */
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "user management did not start: %s", esp_err_to_name(err));
    }
    err = gw_wifi_start(s_hostname);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Wi-Fi did not start: %s", esp_err_to_name(err));
    }
    err = mdns_init();
    if (err == ESP_OK) {
        err = mdns_hostname_set(s_hostname);
    }
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "mDNS: %s (gateway.route answers not_found)", esp_err_to_name(err));
    } else {
        mdns_txt_item_t txt[] = {
            { "id", s_id },
            { "name", s_name },
        };
        err = mdns_service_add(s_name, ANNOUNCE_SERVICE, "_tcp", ANNOUNCE_PORT, txt, sizeof(txt) / sizeof(txt[0]));
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "mDNS announcement: %s (other gateways do not list this one)", esp_err_to_name(err));
        }
    }
    err = gw_route_start(s_name, s_id);
    if (err == ESP_OK) {
        err = gw_gatt_start(s_name);
    }
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Bluetooth did not start: %s", esp_err_to_name(err));
    }
    err = gw_console_start();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "console did not start: %s", esp_err_to_name(err));
    }
    gw_route_log_ram("after the start");
}
