cmake_minimum_required(VERSION 3.16)
project(PQ-Crypto-Agility-IoT C)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# 64-bit file offsets: mmap() offsets on 32-bit ARM (PYNQ-Z2) must not be truncated
add_compile_definitions(_FILE_OFFSET_BITS=64)

enable_testing()

add_subdirectory(Crypto)
add_subdirectory(hal)
add_subdirectory(tests)
add_subdirectory(ca)
# risk_v2/ (the risk engine) builds with its own Makefile: make -C risk_v2 (tests: tools/risk_v2/run_all_tests.sh)
