# Pure C parts of the gateway, no ESP-IDF dependencies (only the pure shared component um_format): host tested
# (test_apps/host/build.bat).
idf_component_register(SRCS "gate.c" "text.c" "scan.c" "lan.c" "um_store.c" "relay.c"
                       INCLUDE_DIRS "include"
                       REQUIRES um_format) # shared/components: the user management formats
