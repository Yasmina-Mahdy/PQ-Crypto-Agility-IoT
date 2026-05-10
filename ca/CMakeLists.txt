add_library(ca
    src/ca.c
)

target_include_directories(ca
    PUBLIC ${CMAKE_SOURCE_DIR}
           ${CMAKE_SOURCE_DIR}/ca/include
)

target_link_libraries(ca
    PUBLIC crypto_api
)
