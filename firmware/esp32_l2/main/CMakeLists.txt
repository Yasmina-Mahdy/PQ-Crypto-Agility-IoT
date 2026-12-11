get_filename_component(REPO_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)
idf_component_register(SRCS "main.c" "pq_bench.c"
                            "${REPO_ROOT}/session-management/l2_stream.c"
                            "${REPO_ROOT}/session-management/device_session.c"
                            "${REPO_ROOT}/risk_v2/src/wire/rv2_wire_codec.c"      # the stream layer codec: no risk engine on the device
                            "${REPO_ROOT}/Crypto/src/crypto_api_wolf.c"
                            "${REPO_ROOT}/trust/src/cert_verify.c"
                       INCLUDE_DIRS "${REPO_ROOT}" "${REPO_ROOT}/session-management" "${REPO_ROOT}/Crypto/include" "${REPO_ROOT}/risk_v2/include"
                       REQUIRES esp_wifi esp_netif esp_event nvs_flash esp_timer esp_system
                                pq_trust wolfcrypt_min sodium_classical)
target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-error -Wno-cpp)
# ESP-IDF's wpa_supplicant already exports a function named hmac_sha256: give ours another
# link name here (the call sites and the crypto_api.h declaration follow the macro).
target_compile_definitions(${COMPONENT_LIB} PRIVATE hmac_sha256=pq_hmac_sha256)
