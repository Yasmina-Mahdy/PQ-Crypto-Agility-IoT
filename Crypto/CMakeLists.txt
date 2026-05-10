# Crypto API library
add_library(crypto_api
    src/crypto_api.c
    src/kem.c
    src/kdf.c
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

# Test executable
# add_executable(test_kem tests/test_kem.c)
# target_link_libraries(test_kem PRIVATE crypto_api)
