idf_component_register(
    SRCS "main.c" "wifi_bridge.c" "dns_proxy.c" "creds_store.c" "portal.c"
    INCLUDE_DIRS "."
    EMBED_TXTFILES "portal.html"
    PRIV_REQUIRES pocketcore esp_wifi esp_netif esp_event esp_timer esp_http_server
                  nvs_flash lwip
)
