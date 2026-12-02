#include "uplink_probe.h"

#include <string.h>

#include "esp_http_client.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "wifi_bridge.h"

static const char *TAG = "uplink";

// The same check Android and Chrome OS use: anything but an empty 204 means
// something on the network answered for Google.
#define PROBE_URL        "http://connectivitycheck.gstatic.com/generate_204"
#define RECHECK_LOGIN_S  30    // waiting for someone to sign in
#define RECHECK_OK_S     600   // portals can expire sessions; look again now and then
#define RECHECK_DOWN_S   60

static TaskHandle_t s_task;
static volatile uplink_state_t s_state;
static char s_portal[200];
static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;

const char *uplink_state_name(uplink_state_t s)
{
    switch (s) {
    case UPLINK_ONLINE:         return "online";
    case UPLINK_LOGIN_REQUIRED: return "login_required";
    case UPLINK_NO_INTERNET:    return "no_internet";
    default:                    return "unknown";
    }
}

uplink_state_t uplink_probe_state(void)
{
    return s_state;
}

void uplink_probe_portal_url(char *out, size_t out_sz)
{
    taskENTER_CRITICAL(&s_mux);
    strlcpy(out, s_portal, out_sz);
    taskEXIT_CRITICAL(&s_mux);
}

void uplink_probe_recheck(void)
{
    if (s_task) {
        xTaskNotifyGive(s_task);
    }
}

typedef struct {
    char location[sizeof(s_portal)];
    int body_bytes;
} probe_ctx_t;

static esp_err_t on_event(esp_http_client_event_t *evt)
{
    probe_ctx_t *c = evt->user_data;
    if (evt->event_id == HTTP_EVENT_ON_HEADER && strcasecmp(evt->header_key, "Location") == 0) {
        strlcpy(c->location, evt->header_value, sizeof(c->location));
    } else if (evt->event_id == HTTP_EVENT_ON_DATA) {
        c->body_bytes += evt->data_len;
    }
    return ESP_OK;
}

static uplink_state_t probe(char *portal, size_t portal_sz)
{
    probe_ctx_t ctx = {0};
    esp_http_client_config_t cfg = {
        .url = PROBE_URL,
        .timeout_ms = 6000,
        .disable_auto_redirect = true,  // we want to see where it sends us
        .buffer_size = 2048,
        .event_handler = on_event,
        .user_data = &ctx,
    };
    esp_http_client_handle_t h = esp_http_client_init(&cfg);
    if (!h) {
        return UPLINK_UNKNOWN;
    }
    esp_err_t err = esp_http_client_perform(h);
    int status = esp_http_client_get_status_code(h);
    esp_http_client_cleanup(h);

    portal[0] = '\0';
    if (err != ESP_OK) {
        // DNS failure or nothing answering. Some portals also block all
        // traffic this way, but then there is no page to show anyway.
        return UPLINK_NO_INTERNET;
    }
    if (status == 204 && ctx.body_bytes == 0) {
        return UPLINK_ONLINE;
    }
    // A redirect to the login page, or the login page served in place.
    strlcpy(portal, ctx.location[0] ? ctx.location : PROBE_URL, portal_sz);
    return UPLINK_LOGIN_REQUIRED;
}

static void probe_task(void *arg)
{
    bool was_up = false;
    for (;;) {
        bool up = wifi_bridge_uplink_ready();
        if (!up) {
            s_state = UPLINK_UNKNOWN;
            was_up = false;
            ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(2000));
            continue;
        }
        if (!was_up) {
            vTaskDelay(pdMS_TO_TICKS(1500));  // let DHCP's DNS settle
            was_up = true;
        }

        char portal[sizeof(s_portal)];
        uplink_state_t prev = s_state;
        uplink_state_t now = probe(portal, sizeof(portal));
        taskENTER_CRITICAL(&s_mux);
        strcpy(s_portal, portal);
        taskEXIT_CRITICAL(&s_mux);
        s_state = now;
        if (now != prev) {
            if (now == UPLINK_LOGIN_REQUIRED) {
                ESP_LOGW(TAG, "the upstream Wi-Fi wants a sign-in (%s); passing traffic "
                              "through unfiltered until it's done", portal);
            } else {
                ESP_LOGI(TAG, "upstream: %s", uplink_state_name(now));
            }
        }

        int wait_s = now == UPLINK_ONLINE ? RECHECK_OK_S
                     : now == UPLINK_LOGIN_REQUIRED ? RECHECK_LOGIN_S
                                                    : RECHECK_DOWN_S;
        // Wake early on request, or poll the uplink so a reconnect re-probes.
        for (int t = 0; t < wait_s; t += 2) {
            if (ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(2000)) || !wifi_bridge_uplink_ready()) {
                break;
            }
        }
    }
}

esp_err_t uplink_probe_start(void)
{
    return xTaskCreate(probe_task, "uplink_probe", 4096, NULL, 3, &s_task) == pdPASS
               ? ESP_OK
               : ESP_ERR_NO_MEM;
}
