# Hardware abstraction layer for AES-256-GCM (SW via libsodium, HW via AXI-Lite, DMA).
# Not linked into crypto_api yet. Building the HAL only compiles; nothing here
# opens /dev/mem unless a program calls the HW/DMA entry points.
add_library(hal STATIC
    aes_gcm_sw.c
    hal.c
    aes_gcm_hw.c
    aes_gcm_dma.c
    fpga_personality.c
)

target_include_directories(hal
    PUBLIC  ${CMAKE_CURRENT_SOURCE_DIR}
            ${CMAKE_SOURCE_DIR}
    PRIVATE ${CMAKE_SOURCE_DIR}/extern/libsodium/src/libsodium/include
)

find_package(Threads REQUIRED)

target_link_libraries(hal
    PUBLIC ${CMAKE_SOURCE_DIR}/extern/libsodium/src/libsodium/.libs/libsodium.a
           Threads::Threads
)

# Software AES-GCM through OpenSSL: the unaccelerated software baseline (CPU AES/PMULL/SHA instructions masked at
# process start, see sw_baseline.h). Without OpenSSL, or with -DHAL_WITH_OPENSSL=OFF, nothing changes: the HAL
# software backend is libsodium's AES-GCM as before.
# -DPQ_OPENSSL_PREFIX=$PQ_DEPS/<arch>/openssl selects the static OpenSSL of tools/build_openssl.sh (the capability
# word can then be verified: PQ_BASELINE_STRICT).
option(HAL_WITH_OPENSSL "Build the OpenSSL AES-GCM software fallback if OpenSSL is found" ON)
if(HAL_WITH_OPENSSL)
    if(PQ_OPENSSL_PREFIX)
        set(OPENSSL_ROOT_DIR ${PQ_OPENSSL_PREFIX})
        set(OPENSSL_USE_STATIC_LIBS ON)
    endif()
    find_package(OpenSSL QUIET)
endif()
if(HAL_WITH_OPENSSL AND OPENSSL_FOUND)
    message(STATUS "hal: OpenSSL AES-GCM software fallback enabled")
    target_sources(hal PRIVATE aes_gcm_sw_openssl.c)   # includes sw_baseline.c
    target_compile_definitions(hal PUBLIC HAL_SW_AES_OPENSSL)
    if(PQ_OPENSSL_PREFIX)
        target_compile_definitions(hal PRIVATE PQ_BASELINE_STRICT=1)
    endif()
    target_link_libraries(hal PUBLIC OpenSSL::Crypto)
    set(HAL_HAVE_OPENSSL_FALLBACK ON PARENT_SCOPE)
else()
    message(STATUS "hal: OpenSSL AES-GCM software fallback disabled")
endif()
