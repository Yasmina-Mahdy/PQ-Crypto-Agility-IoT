cmake_minimum_required(VERSION 3.16)
project(PQ-Crypto-Agility-IoT C)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

enable_testing()

add_subdirectory(Crypto)
add_subdirectory(hal)
add_subdirectory(tests)
add_subdirectory(ca)
# risk_v2/ (the risk engine) builds with its own Makefile: make -C risk_v2 (tests: tools/risk_v2/run_all_tests.sh)
