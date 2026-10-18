idf_component_register(SRCS "main.c" "../../session-management/l2_stream.c"
                       INCLUDE_DIRS "../../session-management"
                       REQUIRES esp_wifi esp_netif esp_event nvs_flash esp_timer esp_system)
