# Crypto API library
add_library(crypto_api
    src/crypto_api.c
    src/kem.c
    src/kdf.c
    src/utils.c
)

# Our headers (PUBLIC so Team C can include them)
target_include_directories(crypto_api
    PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include
           ${CMAKE_SOURCE_DIR}
)

# liboqs (PQ crypto — ML-KEM, ML-DSA)
target_include_directories(crypto_api
    PRIVATE ${CMAKE_SOURCE_DIR}/extern/liboqs/build/include
)
target_link_libraries(crypto_api
    PRIVATE ${CMAKE_SOURCE_DIR}/extern/liboqs/build/lib/liboqs.a
)

# libsodium (classical crypto — X25519, Ed25519, AES-GCM)
target_include_directories(crypto_api
    PRIVATE ${CMAKE_SOURCE_DIR}/extern/libsodium/src/libsodium/include
)
target_link_libraries(crypto_api
    PRIVATE ${CMAKE_SOURCE_DIR}/extern/libsodium/src/libsodium/.libs/libsodium.a
)

# AES-256-GCM goes through the hardware abstraction layer (SW libsodium / HW FPGA backends)
target_link_libraries(crypto_api PUBLIC hal)

# OpenSSL — transitive dep of liboqs
find_package(OpenSSL REQUIRED)
target_link_libraries(crypto_api PUBLIC OpenSSL::Crypto)

if(BUILD_TESTING)
    enable_testing()

    # Common test setup — applied via a helper macro
    set(TEST_LINK_LIBS
        crypto_api
        ${CMAKE_SOURCE_DIR}/extern/libsodium/src/libsodium/.libs/libsodium.a
    )
    set(TEST_INCLUDE_DIRS
        include
        ${CMAKE_SOURCE_DIR}/extern/libsodium/src/libsodium/include
    )

    foreach(test_name kem kdf kdf_binding utils)
        add_executable(test_${test_name} tests/test_${test_name}.c)
        target_link_libraries(test_${test_name} PRIVATE ${TEST_LINK_LIBS})
        target_include_directories(test_${test_name} PRIVATE ${TEST_INCLUDE_DIRS})
        add_test(NAME test_${test_name} COMMAND test_${test_name})
    endforeach()
endif()