# Only libsodium's X25519 and Ed25519 (ref10) code, compiled straight from the libsodium tree the gateway
# builds from (extern/libsodium), for a device built with CONFIG_DEVICE_CLASSICAL_SODIUM. On Xtensa wolfSSL
# forces its small, slow curve code; this is the fast ref10 implementation. ML-KEM / ML-DSA / AES / SHA-256 /
# HKDF stay on wolfCrypt (wolfcrypt_min). sodium_shim.c supplies the two helpers these files need.
get_filename_component(REPO_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../../.." ABSOLUTE)
set(S "${REPO_ROOT}/extern/libsodium/src/libsodium")

if(NOT CONFIG_DEVICE_CLASSICAL_SODIUM)
    idf_component_register()            # option off: nothing to build
    return()
endif()
if(NOT EXISTS "${S}/crypto_core/ed25519/ref10/ed25519_ref10.c")
    message(FATAL_ERROR "libsodium sources not found in ${S} (the gateway's extern/libsodium checkout)")
endif()

idf_component_register(SRCS "${S}/crypto_core/ed25519/ref10/ed25519_ref10.c"
                            "${S}/crypto_scalarmult/curve25519/scalarmult_curve25519.c"
                            "${S}/crypto_scalarmult/curve25519/ref10/x25519_ref10.c"
                            "${S}/crypto_sign/ed25519/ref10/keypair.c"
                            "${S}/crypto_sign/ed25519/ref10/sign.c"
                            "${S}/crypto_sign/ed25519/ref10/open.c"
                            "${S}/crypto_hash/sha512/hash_sha512.c"
                            "${S}/crypto_hash/sha512/cp/hash_sha512_cp.c"
                            "${S}/crypto_verify/verify.c"
                            "sodium_shim.c"
                       INCLUDE_DIRS "${S}/include"
                       PRIV_INCLUDE_DIRS "${S}/include/sodium" "${S}/crypto_scalarmult/curve25519"
                                         "${S}/crypto_sign/ed25519/ref10"
                       PRIV_REQUIRES esp_hw_support)
# CONFIGURED/DEV_MODE: the defines libsodium's own build passes (silences its "undocumented build" warnings);
# NATIVE_LITTLE_ENDIAN: the ESP32 is little-endian (faster loads/stores).
target_compile_definitions(${COMPONENT_LIB} PRIVATE CONFIGURED=1 DEV_MODE=1 NATIVE_LITTLE_ENDIAN=1)
target_compile_definitions(${COMPONENT_LIB} PUBLIC DEVICE_CLASSICAL_SODIUM)
target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-error -Wno-unused-function -Wno-cpp)
