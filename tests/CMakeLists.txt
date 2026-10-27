# Cross-module tests (need crypto_api and, later, the HAL)
set(SODIUM_A ${CMAKE_SOURCE_DIR}/extern/libsodium/src/libsodium/.libs/libsodium.a)
set(SODIUM_INC ${CMAKE_SOURCE_DIR}/extern/libsodium/src/libsodium/include)

foreach(test_name aead hal_equiv hal_fallback seq_exhaustion hw_oversize aead_null session_wipe)
    add_executable(test_${test_name} test_${test_name}.c)
    target_link_libraries(test_${test_name} PRIVATE crypto_api hal ${SODIUM_A})
    target_include_directories(test_${test_name} PRIVATE ${SODIUM_INC})
    add_test(NAME test_${test_name} COMMAND test_${test_name})
endforeach()

# Multi-session stress (SW backend, single-threaded skeleton)
add_executable(multi_session_stress multi_session_stress.c)
target_link_libraries(multi_session_stress PRIVATE crypto_api hal ${SODIUM_A})
target_include_directories(multi_session_stress PRIVATE ${SODIUM_INC})
add_test(NAME multi_session_stress COMMAND multi_session_stress)

# Integration tests: end-to-end loopback, multi-thread sessions, failure cases
foreach(test_name e2e_loopback multi_thread failure_cases)
    add_executable(test_${test_name} test_${test_name}.c)
    target_link_libraries(test_${test_name} PRIVATE crypto_api hal ${SODIUM_A})
    target_include_directories(test_${test_name} PRIVATE ${SODIUM_INC} ${CMAKE_CURRENT_SOURCE_DIR})
    add_test(NAME test_${test_name} COMMAND test_${test_name})
endforeach()
