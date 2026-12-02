idf_component_register(
    SRCS "main.c" "wifi_bridge.c" "dns_proxy.c" "creds_store.c" "portal.c" "blocklist_store.c" "display.c" "bypass_guard.c" "classifier.cc" "controls.c" "updater.c" "uplink_probe.c" "dot_client.c" "auth.c" "lv_mem_psram.c" "cardkb.c"
    INCLUDE_DIRS "." "lwip_hooks"
    EMBED_TXTFILES "portal.html" "update_pubkey.pem"
    PRIV_REQUIRES pocketcore esp_wifi esp_netif esp_event esp_timer esp_http_server
                  nvs_flash lwip esp_partition heap pocketui
                  esp32_s3_touch_amoled_1_8 espressif__esp-tflite-micro esp_driver_i2c
                  esp_http_client esp_https_ota app_update mbedtls esp_app_format wpa_supplicant esp-tls
)

# Flash the blocklist image with the app (`idf.py flash`), or on its own after
# rebuilding the list (`idf.py blocklist-flash`). A header-only image is
# created if none exists yet, so the device falls back to the built-in list.
set(blocklist_bin "${PROJECT_DIR}/blocklist/blocklist.bin")
if(NOT EXISTS "${blocklist_bin}")
    idf_build_get_property(python PYTHON)
    execute_process(
        COMMAND ${python} "${PROJECT_DIR}/../tools/build_blocklist.py" --empty --out "${blocklist_bin}"
        RESULT_VARIABLE rc)
    if(rc)
        message(FATAL_ERROR "could not create ${blocklist_bin}")
    endif()
endif()
esptool_py_flash_to_partition(flash "blocklist" "${blocklist_bin}")
esptool_py_custom_target(blocklist-flash blocklist "partition_table_bin")
esptool_py_flash_to_partition(blocklist-flash "blocklist" "${blocklist_bin}")

# The trained classifier (tools/ml/train.py) is checked in, so a normal
# `idf.py flash` includes it; `idf.py model-flash` updates only the model.
set(model_bin "${PROJECT_DIR}/model/model.bin")
if(EXISTS "${model_bin}")
    esptool_py_flash_to_partition(flash "model" "${model_bin}")
    esptool_py_custom_target(model-flash model "partition_table_bin")
    esptool_py_flash_to_partition(model-flash "model" "${model_bin}")
else()
    message(WARNING "no ${model_bin}: the AI classifier will be off (run tools/ml/train.py)")
endif()

# lv_mem_psram.c implements LVGL's allocator, which LVGL's own archive calls;
# that archive comes after ours on the link line, so pull the file in early.
target_link_libraries(${COMPONENT_LIB} INTERFACE "-u lv_malloc_core")
