idf_component_register(
    SRCS "main.c" "wifi_bridge.c" "dns_proxy.c"
    INCLUDE_DIRS "."
    PRIV_REQUIRES pocketcore esp_wifi esp_netif esp_event esp_timer nvs_flash lwip
)
