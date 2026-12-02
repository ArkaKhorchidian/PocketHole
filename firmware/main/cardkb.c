#include "cardkb.h"

#include "bsp/esp-bsp.h"
#include "driver/i2c_master.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"

static const char *TAG = "cardkb";

#define PROBE_MS   1000  // while absent: is it there now?
#define POLL_MS    25    // while present: any key?
#define LOST_AFTER 5     // failed reads in a row = unplugged

static QueueHandle_t s_keys;
static volatile bool s_present;

static void cardkb_task(void *arg)
{
    i2c_master_bus_handle_t bus = bsp_i2c_get_handle();
    i2c_master_dev_handle_t dev = NULL;
    int fails = 0;
    for (;;) {
        if (!s_present) {
            vTaskDelay(pdMS_TO_TICKS(PROBE_MS));
            if (i2c_master_probe(bus, CARDKB_ADDR, 50) != ESP_OK) {
                continue;
            }
            if (!dev) {
                const i2c_device_config_t cfg = {
                    .dev_addr_length = I2C_ADDR_BIT_LEN_7,
                    .device_address = CARDKB_ADDR,
                    .scl_speed_hz = 100000,
                };
                if (i2c_master_bus_add_device(bus, &cfg, &dev) != ESP_OK) {
                    dev = NULL;
                    continue;
                }
            }
            xQueueReset(s_keys);
            fails = 0;
            s_present = true;
            ESP_LOGI(TAG, "keyboard connected");
            continue;
        }
        vTaskDelay(pdMS_TO_TICKS(POLL_MS));
        uint8_t c = 0;
        if (i2c_master_receive(dev, &c, 1, 50) != ESP_OK) {
            if (++fails >= LOST_AFTER) {
                s_present = false;
                xQueueReset(s_keys);
                ESP_LOGI(TAG, "keyboard unplugged");
            }
            continue;
        }
        fails = 0;
        if (c != 0 && c != 0xFF) {
            xQueueSend(s_keys, &c, 0);  // full: the UI is behind, drop the key
        }
    }
}

esp_err_t cardkb_start(void)
{
    if (!bsp_i2c_get_handle()) {
        return ESP_ERR_INVALID_STATE;
    }
    s_keys = xQueueCreate(32, 1);
    if (!s_keys || xTaskCreate(cardkb_task, "cardkb", 2560, NULL, 3, NULL) != pdPASS) {
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}

bool cardkb_present(void)
{
    return s_present;
}

bool cardkb_get_key(uint8_t *code)
{
    return s_keys && xQueueReceive(s_keys, code, 0) == pdTRUE;
}
