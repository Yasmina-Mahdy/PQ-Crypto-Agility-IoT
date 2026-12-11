# ESP32 joins the Kria AP and runs the secure gateway handshake over raw layer-2 frames (EtherType 0x88B5).
# Build:  . ~/.espressif/v6.1/esp-idf/export.sh && cd firmware/esp32_l2 && idf.py set-target esp32 && idf.py build
# Uses the same partition table as ../esp32_console so flashing this does not move the pq_keys partition.
cmake_minimum_required(VERSION 3.16)
# the trust module + minimal wolfCrypt components are shared with the main firmware
set(EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/../esp32_console/components")

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(l2_spike)
