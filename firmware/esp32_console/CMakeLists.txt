# ESP-IDF project: the PQ-IoT verify-only client on an ESP32.
# Build:  . $IDF_PATH/export.sh && cd firmware/esp32_console && idf.py set-target esp32 && idf.py build flash monitor
# See firmware/esp32_console/README.md for the one-time enrollment (baking in the CA key + this device's cert).
cmake_minimum_required(VERSION 3.16)

# the two components below live next to main/, not in ESP-IDF
set(EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/components")

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(pq_iot_client)
