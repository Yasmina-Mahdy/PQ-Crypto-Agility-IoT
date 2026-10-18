# Spike: ESP32 joins the Kria AP and talks to the gateway over raw layer-2 frames (EtherType 0x88B5).
# Build:  . ~/.espressif/v6.1/esp-idf/export.sh && cd esp32_l2spike && idf.py set-target esp32 && idf.py build
# Uses the same partition table as ../esp32 so flashing this does not move the pq_keys partition.
cmake_minimum_required(VERSION 3.16)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(l2_spike)
