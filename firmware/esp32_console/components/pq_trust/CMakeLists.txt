# The portable trust module + client console, compiled from the repo's own
# sources (no copies): trust/, apps/client_console.c. Platform port: trust_port_esp32.c —
# the device generates its own keys and keeps them, plus the certificate the CA
# issues, in the "pq_keys" flash partition (firmware/esp32_console/partitions.csv). Only the CA
# public key and the device's name/CN are compiled in (TRUST_NODE_CERT_STORE).
get_filename_component(REPO_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../../.." ABSOLUTE)
set(GEN "${REPO_ROOT}/trust/generated")
# Which device identity (name / CN) to compile in: trust/generated/<PQ_NODE>/node_id.h, written by
#   ./ca_tool embed --node <PQ_NODE> --cn <CN> --ca-only
# Default "client" (Client-Node-01). Another board: idf.py -DPQ_NODE=client2 ... (its own -B build dir).
if(NOT DEFINED PQ_NODE OR PQ_NODE STREQUAL "")
    set(PQ_NODE "client")
endif()
set(PQ_NODE "${PQ_NODE}" CACHE STRING "device identity directory under trust/generated")

if(NOT EXISTS "${GEN}/ca_pk.h" OR NOT EXISTS "${GEN}/${PQ_NODE}/node_id.h")
    message(FATAL_ERROR
        "Missing ${GEN}/ca_pk.h or ${GEN}/${PQ_NODE}/node_id.h.\n"
        "Write them on the PC, in the repo root (needs only the CA public key):\n"
        "  ./ca_tool init                              # once, if you have no CA yet\n"
        "  ./ca_tool embed --node ${PQ_NODE} --ca-only")
endif()

idf_component_register(
    SRCS "${REPO_ROOT}/apps/client_console.c"
         "${REPO_ROOT}/trust/src/der_min.c"
         "${REPO_ROOT}/trust/src/trust_verify.c"
         "${REPO_ROOT}/trust/src/trust_anchor.c"
         "${REPO_ROOT}/trust/src/trust_backend_wolfssl.c"
         "${REPO_ROOT}/trust/src/csr.c"
         "${REPO_ROOT}/trust/src/codec.c"
         "trust_port_esp32.c"
    INCLUDE_DIRS "include" "${REPO_ROOT}" "${REPO_ROOT}/apps" "${GEN}" "${GEN}/${PQ_NODE}"
    REQUIRES wolfcrypt_min sodium_classical esp_partition esp_hw_support esp_rom efuse bootloader_support)

# the cert comes from the flash partition, not from the firmware image
target_compile_definitions(${COMPONENT_LIB} PUBLIC TRUST_NODE_CERT_STORE)
# no RTC: until something sets the clock (SNTP), time() counts from 1970 and certificate dates are skipped
# with a warning instead of rejecting every certificate; once the clock is set they are enforced
target_compile_definitions(${COMPONENT_LIB} PRIVATE TRUST_CLOCK_OPTIONAL)

# regenerate when the CA key / device identity is re-embedded
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${GEN}/ca_pk.h" "${GEN}/${PQ_NODE}/node_id.h")
target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-error)
