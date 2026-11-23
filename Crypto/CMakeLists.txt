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

# liboqs (PQ crypto — ML-KEM, ML-DSA). -DPQ_LIBOQS_PREFIX=$PQ_DEPS/<arch>/liboqs selects the unaccelerated build of
# tools/build_liboqs.sh (NEON on, ARM AES/SHA2/SHA3 instructions off); without it the repo's extern/liboqs as before.
if(PQ_LIBOQS_PREFIX)
    set(PQ_OQS_INC ${PQ_LIBOQS_PREFIX}/include)
    set(PQ_OQS_LIB ${PQ_LIBOQS_PREFIX}/lib/liboqs.a)
else()
    set(PQ_OQS_INC ${CMAKE_SOURCE_DIR}/extern/liboqs/build/include)
    set(PQ_OQS_LIB ${CMAKE_SOURCE_DIR}/extern/liboqs/build/lib/liboqs.a)
endif()
target_include_directories(crypto_api
    PRIVATE ${PQ_OQS_INC}
)
target_link_libraries(crypto_api
    PRIVATE ${PQ_OQS_LIB}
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

# OpenSSL — software AES-256-GCM (through the HAL) and, in a stock liboqs build, a transitive dep of liboqs
if(PQ_OPENSSL_PREFIX)
    set(OPENSSL_ROOT_DIR ${PQ_OPENSSL_PREFIX})
    set(OPENSSL_USE_STATIC_LIBS ON)
endif()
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