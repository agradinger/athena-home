# Outdoor Light firmware (ESP-IDF v6.0)
cmake_minimum_required(VERSION 3.22)

# Components shared with other devices (olp_frame: BLE and LAN message framing)
set(EXTRA_COMPONENT_DIRS "../../../shared/components")

# Version: CI sets OUTDOOR_LIGHT_FW_VERSION=r<seq>-<sha7> (README "Build"); a local build keeps git describe (seq 0).
if(NOT "$ENV{OUTDOOR_LIGHT_FW_VERSION}" STREQUAL "")
    set(PROJECT_VER "$ENV{OUTDOOR_LIGHT_FW_VERSION}")
endif()

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
# Only build the components main actually depends on.
idf_build_set_property(MINIMAL_BUILD ON)
project(OutdoorLight)
