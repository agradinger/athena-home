# OLP1 message framing (BLE GATT packets and the LAN stream) and the JSON nesting check of OLP1 readers. Pure C, no ESP-IDF dependencies: testable on the host
# (devices/outdoor-light/firmware/test_apps/host).
idf_component_register(SRCS "ble_frame.c" "lan_frame.c" "json_depth.c"
                       INCLUDE_DIRS "include")
