# ESP32 joins the Kria AP and runs the secure gateway handshake over raw layer-2 frames (EtherType 0x88B5).
# Build:  . ~/.espressif/v6.1/esp-idf/export.sh && cd esp32_l2spike && idf.py set-target esp32 && idf.py build
# Uses the same partition table as ../esp32 so flashing this does not move the pq_keys partition.
cmake_minimum_required(VERSION 3.16)
# the trust module + minimal wolfCrypt components are shared with the main firmware
set(EXTRA_COMPONENT_DIRS "${CMAKE_CURRENT_LIST_DIR}/../esp32/components")

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(l2_spike)
