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
