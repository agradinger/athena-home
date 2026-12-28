# User management formats (token, directory, certificate, boxes). Pure C, no ESP-IDF dependencies: testable on the
# host (devices/outdoor-light/firmware/test_apps/host and devices/gateway/firmware/test_apps/host).
idf_component_register(SRCS "um_format.c"
                       INCLUDE_DIRS "include")
