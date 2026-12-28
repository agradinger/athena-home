# Failure lock after wrong passwords. Pure C, no ESP-IDF dependencies: testable on the host
# (devices/outdoor-light/firmware/test_apps/host).
idf_component_register(SRCS "pw_lock.c"
                       INCLUDE_DIRS "include")
