idf_component_register(SRCS "app_main.c" "auth.c" "ble.c" "cmd.c" "fw.c" "fw_key.c" "hub.c" "lan.c" "light.c" "net.c"
                            "olp_link.c" "ops.c" "pair.c" "phones.c" "settings.c" "status_led.c" "tls.c" "trust.c" "web.c"
                            "web_api.c" "web_sse.c" "weblog.c"
                       INCLUDE_DIRS "."
                       PRIV_REQUIRES lamp_core lamp_crypto olp_frame um_format esp_wifi esp_netif esp_event esp_http_server
                                     esp_https_server esp_timer app_update esp_app_format bootloader_support
                                     nvs_flash log esp_driver_gpio bt lwip esp_http_client esp_partition mbedtls
                       EMBED_TXTFILES "web/index.html" "web/setup.html" "web/manifest.webmanifest" "schema.json"
                                      "settings_schema.json"
                                      "../../../../app/ui.js"
                       EMBED_FILES "web/icon-192.png" "web/icon-512.png")
