# Minimal wolfCrypt (verify-only Ed25519 + ML-DSA-65 + SHA-256) built straight
# from the wolfSSL sources — no esp-wolfssl component needed. Which files and
# which settings: wolfcrypt_min/sources.txt and wolfcrypt_min/user_settings.h.
get_filename_component(REPO_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)

# wolfSSL sources: `make deps-wolfssl` clones them to this cache directory.
# Override with  idf.py -DWOLFSSL_ROOT=/path/to/wolfssl build  or the WOLFSSL_ROOT env var.
if(NOT DEFINED WOLFSSL_ROOT)
    if(DEFINED ENV{WOLFSSL_ROOT})
        set(WOLFSSL_ROOT "$ENV{WOLFSSL_ROOT}")
    else()
        set(WOLFSSL_ROOT "$ENV{HOME}/.cache/pq-crypto-agility-iot/wolfssl-src")
    endif()
endif()
if(NOT EXISTS "${WOLFSSL_ROOT}/wolfcrypt/src/ed25519.c")
    message(FATAL_ERROR "wolfSSL sources not found in ${WOLFSSL_ROOT}. "
        "Run `make deps-wolfssl` in the repo root, or pass -DWOLFSSL_ROOT=<wolfssl checkout>.")
endif()

file(STRINGS "${REPO_ROOT}/wolfcrypt_min/sources.txt" WC_NAMES REGEX "^[a-z0-9_]+$")
set(WC_SRCS "")
foreach(n IN LISTS WC_NAMES)
    list(APPEND WC_SRCS "${WOLFSSL_ROOT}/wolfcrypt/src/${n}.c")
endforeach()

idf_component_register(SRCS ${WC_SRCS}
                       INCLUDE_DIRS "include" "${REPO_ROOT}/wolfcrypt_min" "${WOLFSSL_ROOT}")

target_compile_definitions(${COMPONENT_LIB} PUBLIC WOLFSSL_USER_SETTINGS)
# third-party code: keep its warnings from failing the build
# (-Wno-cpp: on Xtensa wolfSSL #warns that it forces the small/constant-time Ed25519, which we select anyway)
target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-error -Wno-cpp -Wno-unused-function -Wno-maybe-uninitialized)
