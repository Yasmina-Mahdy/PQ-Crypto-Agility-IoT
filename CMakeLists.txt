cmake_minimum_required(VERSION 3.16)
project(PQ-Crypto-Agility-IoT C)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

enable_testing()

add_subdirectory(Crypto)
add_subdirectory(hal)
add_subdirectory(tests)
add_subdirectory(ca)
add_subdirectory(risk_engine)
