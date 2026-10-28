# Cross-module tests (need crypto_api and, later, the HAL)
set(SODIUM_A ${CMAKE_SOURCE_DIR}/extern/libsodium/src/libsodium/.libs/libsodium.a)
set(SODIUM_INC ${CMAKE_SOURCE_DIR}/extern/libsodium/src/libsodium/include)

foreach(test_name aead aead_len_cap hal_equiv hal_fallback hal_dispatch seq_exhaustion)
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

find_package(Threads REQUIRED)
# Backend error paths against a fake register file (AES_GCM_HW_SIM: no /dev/mem)
add_executable(test_hal_backend_sim test_hal_backend_sim.c
    ${CMAKE_SOURCE_DIR}/hal/hal.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_sw.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_hw.c
    ${CMAKE_SOURCE_DIR}/hal/aes_gcm_dma.c)
target_compile_definitions(test_hal_backend_sim PRIVATE AES_GCM_HW_SIM)
target_include_directories(test_hal_backend_sim PRIVATE ${CMAKE_SOURCE_DIR}/hal ${SODIUM_INC})
target_link_libraries(test_hal_backend_sim PRIVATE ${SODIUM_A} Threads::Threads)
add_test(NAME test_hal_backend_sim COMMAND test_hal_backend_sim)

# Cross-process hardware lock (fake accelerator in shared memory, fork()ed processes; no /dev/mem).
# The _nolock twin compiles hal.c with the flock removed and MUST fail: that proves the test detects interleaving.
foreach(variant "" _nolock)
    add_executable(test_hal_xproc${variant} test_hal_xproc.c
        ${CMAKE_SOURCE_DIR}/hal/hal.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_sw.c ${CMAKE_SOURCE_DIR}/hal/aes_gcm_hw.c
        ${CMAKE_SOURCE_DIR}/hal/aes_gcm_dma.c)
    target_include_directories(test_hal_xproc${variant} PRIVATE ${CMAKE_SOURCE_DIR}/hal ${SODIUM_INC})
    target_link_libraries(test_hal_xproc${variant} PRIVATE ${SODIUM_A} Threads::Threads)
    add_test(NAME test_hal_xproc${variant} COMMAND test_hal_xproc${variant})
endforeach()
target_compile_definitions(test_hal_xproc_nolock PRIVATE HAL_NO_XPROC_LOCK)
set_tests_properties(test_hal_xproc_nolock PROPERTIES WILL_FAIL TRUE)
