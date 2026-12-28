/*
 * Outdoor Light firmware: SK6812 RGBW matrix on a XIAO ESP32-S3.
 * Light comes on with the last brightness and colour (default: white, brightness 60 %); Wi-Fi, web and OTA follow.
 */
#include <stdbool.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_app_desc.h"
#include "esp_event.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_ota_ops.h"
#include "esp_timer.h"
#include "auth.h"
#include "ble.h"
#include "hub.h"
#include "lan.h"
#include "light.h"
#include "net.h"
#include "olp_link.h"
#include "ops.h"
#include "pair.h"
#include "phones.h"
#include "settings.h"
#include "status_led.h"
#include "trust.h"
#include "web.h"
#include "weblog.h"

#define ROLLBACK_TIMEOUT_MS (5 * 60 * 1000)
#define ROLLBACK_POLL_MS 1000

static const char *TAG = "main";

/* Free internal RAM (BLE and TLS compete for it). */
static void log_heap(const char *when)
{
    ESP_LOGI(TAG, "internal heap %s: %u bytes free, largest block %u", when,
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
             (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
}

/* Once after init: how much of the main task's stack was never used (trust_init and auth_init parse the directory). */
static void log_main_stack(void)
{
    ESP_LOGI(TAG, "main task stack after init: %u of %d bytes never used", (unsigned)uxTaskGetStackHighWaterMark(NULL),
             CONFIG_ESP_MAIN_TASK_STACK_SIZE);
}

static void log_nvs_stats(void)
{
    nvs_stats_t st;
    const esp_err_t err = nvs_get_stats(NULL, &st);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "NVS stats: %s", esp_err_to_name(err));
        return;
    }
    ESP_LOGI(TAG, "NVS entries: %u used, %u free, %u available, %u total, %u namespaces", (unsigned)st.used_entries,
             (unsigned)st.free_entries, (unsigned)st.available_entries, (unsigned)st.total_entries,
             (unsigned)st.namespace_count);
}

static bool ota_pending_verify(void)
{
    esp_ota_img_states_t state;
    const esp_partition_t *running = esp_ota_get_running_partition();
    return running != NULL && esp_ota_get_state_partition(running, &state) == ESP_OK &&
           state == ESP_OTA_IMG_PENDING_VERIFY;
}

void app_main(void)
{
    /* first: the web log is the only log once the light is built in */
    if (weblog_init() != ESP_OK) {
        ESP_LOGE(TAG, "web log: no memory, /api/log stays empty");
    }
    ESP_ERROR_CHECK(settings_init());

    /* 5 quick power cycles: factory reset before anything reads the settings */
    const bool factory_reset = settings_power_cycle_check();
    if (factory_reset) {
        ESP_ERROR_CHECK(settings_factory_reset());
    }
    log_nvs_stats();

    esp_err_t err = light_init();
    const bool light_ok = err == ESP_OK;
    if (err != ESP_OK) {
        /* keep going: web and OTA stay reachable to fix it */
        ESP_LOGE(TAG, "light init: %s", esp_err_to_name(err));
    }

    const bool pending = ota_pending_verify();
    if (pending) {
        ESP_LOGW(TAG, "new firmware: confirmed by HTTPS or a paired phone over Bluetooth (light working), else "
                      "rollback in 5 min");
    }

    err = hub_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "hub init: %s", esp_err_to_name(err));
    }
    err = trust_init(); /* before auth_init: a trusted light keeps the web logins of directory users */
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "user management init: %s", esp_err_to_name(err));
    }
    err = auth_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "auth init: %s", esp_err_to_name(err));
    }

    err = phones_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "phones init: %s", esp_err_to_name(err));
    }
    if (trust_state() == TRUST_TRUSTED) {
        /* a light trusted before phase 1b still has its phone table: a trusted light has no paired phones */
        uint8_t phones = 0;
        uint8_t admins = 0;
        phones_count(&phones, &admins);
        if (phones > 0) {
            ESP_LOGI(TAG, "trusted light: %u paired phones deleted (%s)", (unsigned)phones,
                     esp_err_to_name(phones_forget_all()));
        }
    }
    err = pair_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "pairing init: %s", esp_err_to_name(err));
    }

    /* restart timer and the Wi-Fi listener of the app's settings events; before Bluetooth and Wi-Fi */
    err = ops_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "ops init: %s", esp_err_to_name(err)); /* not fatal: only settings events are missing */
    }

    /* after light, hub, auth, phones and pairing (and so after a factory reset), before Wi-Fi; the app protocol
       (olp_worker) first, Bluetooth hands it every message */
    err = olp_link_start();
    if (err == ESP_OK) {
        err = ble_start();
    }
    const bool ble_ok = err == ESP_OK;
    if (err != ESP_OK) {
        /* keep going: Wi-Fi, HTTPS and OTA are the only way back in (without saved Wi-Fi: the setup hotspot) */
        ESP_LOGE(TAG, "Bluetooth start failed: %s. The app cannot connect; web and update keep working",
                 esp_err_to_name(err));
    }
    log_heap("after BLE start");

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    const net_identity_t identity = {
        .name = hub_name(),
        .slug = hub_slug(),
        .id = hub_id(),
        .version = esp_app_get_description()->version,
    };
    /* saved Wi-Fi: station; else Bluetooth only, or the setup hotspot if Bluetooth failed (net_boot_mode()) */
    err = net_start(factory_reset, ble_ok, ble_alive, &identity);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Wi-Fi start: %s", esp_err_to_name(err));
    }
    err = web_start();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "web start: %s", esp_err_to_name(err));
    }
    /* gateway links: normal mode only; the task opens its port only once HTTPS runs, so it never delays HTTPS or the
       confirmation below. A failure is only logged: Bluetooth, HTTPS and OTA work without it */
    if (!net_in_setup()) {
        err = lan_start();
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "gateway link start: %s", esp_err_to_name(err));
        }
    }
    err = status_led_start();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "status LED: %s", esp_err_to_name(err));
    }

    if (pending) {
        /*
         * Self-test of a new image: the light started AND either HTTPS runs (normal mode; the setup page does not
         * count) or a paired phone's sealed request came over direct Bluetooth (ble_had_authenticated_request(); a
         * gateway link never counts). The device is built in, with no USB: the web update and the app's update over
         * Bluetooth are the only ways to install a fix, so an image must prove that one of them works before it is
         * kept. A failed Bluetooth start was handled above and does not block HTTPS; a crash anywhere restarts the
         * unconfirmed image, and the bootloader then rolls back. If the light failed, the image is never confirmed,
         * but HTTPS, Bluetooth and the web log stay reachable for the 5 minutes.
         */
        if (!light_ok) {
            ESP_LOGE(TAG, "new firmware: the light did not start, it will roll back in 5 min");
        }
        const int64_t start_ms = esp_timer_get_time() / 1000;
        const char *by = NULL;
        while (by == NULL && esp_timer_get_time() / 1000 - start_ms < ROLLBACK_TIMEOUT_MS) {
            if (light_ok && !net_in_setup() && web_is_running()) {
                by = "HTTPS";
            } else if (light_ok && ble_had_authenticated_request()) {
                by = "Bluetooth";
            } else {
                vTaskDelay(pdMS_TO_TICKS(ROLLBACK_POLL_MS));
            }
        }
        if (by != NULL) {
            err = esp_ota_mark_app_valid_cancel_rollback();
            ESP_LOGI(TAG, "firmware confirmed by %s: %s", by, esp_err_to_name(err));
        } else {
            ESP_LOGE(TAG, "%s within 5 min: rolling back",
                     light_ok ? "no HTTPS and no paired phone over Bluetooth" : "light not working");
            esp_ota_mark_app_invalid_rollback_and_reboot();
        }
    }

    /* HTTPS (or the setup page) running: returns at once after the check above */
    if (web_wait_running(pdMS_TO_TICKS(ROLLBACK_TIMEOUT_MS))) {
        log_heap(net_in_setup() ? "after setup server start" : "after HTTPS start");
    }
    log_main_stack();
}
