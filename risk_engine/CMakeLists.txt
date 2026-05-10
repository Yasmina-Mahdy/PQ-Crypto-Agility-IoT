add_library(risk_engine
    src/risk_api.c
    src/risk_collect.c
    src/risk_config.c
    src/risk_decision.c
    src/risk_ers.c
    src/risk_scores.c
    src/risk_session.c
)

target_include_directories(risk_engine
    PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include
)

find_package(Threads REQUIRED)

target_link_libraries(risk_engine
    PRIVATE Threads::Threads
)
