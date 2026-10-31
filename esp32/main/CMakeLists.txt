idf_component_register(SRCS "main.c" "net_enroll.c"
                       REQUIRES pq_trust esp_driver_uart esp_driver_usb_serial_jtag esp_wifi esp_netif esp_event nvs_flash lwip)
