#include "dot_client.h"

#include <string.h>

#include "dns_msg.h"
#include "dotframe.h"
#include "esp_crt_bundle.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_tls.h"
#include "freertos/FreeRTOS.h"
#include "freertos/message_buffer.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "lwip/sockets.h"
#include "sdkconfig.h"
#include "wifi_bridge.h"

static const char *TAG = "dot";

#ifndef CONFIG_POCKETHOLE_DOT_HOST  // encryption turned off in menuconfig
#define CONFIG_POCKETHOLE_DOT_HOST ""
#define CONFIG_POCKETHOLE_DOT_IP ""
#endif

#define DOT_PORT         853
#define QUERY_MAX        512    // client queries are small; bigger ones go plain
#define QUEUE_DEPTH      16
#define INFLIGHT_MAX     24
#define INFLIGHT_TTL_US  (5LL * 1000 * 1000)   // the proxy gives up at 4 s
#define IDLE_CLOSE_US    (120LL * 1000 * 1000) // stop keeping it alive after this
#define KEEPALIVE_US     (8LL * 1000 * 1000)   // Cloudflare closes idle TLS after ~10 s
#define ANSWER_BUF_BYTES (48 * 1024)  // answers waiting for the DNS task (PSRAM)

typedef struct {
    uint16_t len;
    uint8_t data[QUERY_MAX];
} item_t;

typedef struct {
    bool used;
    int64_t sent_at;
    item_t q;
} inflight_t;

static QueueHandle_t s_queue;
static int s_reply_sock = -1;
static struct sockaddr_in s_reply_to;
static esp_tls_t *s_tls;
static dot_reader_t *s_reader;   // 16 KB: in PSRAM
static MessageBufferHandle_t s_answers;
static StaticMessageBuffer_t s_answers_struct;
static inflight_t s_inflight[INFLIGHT_MAX];
static int64_t s_last_activity;   // last real query/answer
static int64_t s_last_sent;       // last bytes written (incl. keepalives)
static volatile int64_t s_backoff_until;
static int s_consecutive_fails;
static dot_status_t s_status;

const char *dot_state_name(dot_state_t s)
{
    switch (s) {
    case DOT_IDLE:       return "idle";
    case DOT_CONNECTING: return "connecting";
    case DOT_UP:         return "up";
    case DOT_BACKOFF:    return "backoff";
    default:             return "off";
    }
}

void dot_client_get_status(dot_status_t *out)
{
    *out = s_status;
    int64_t left = s_backoff_until - esp_timer_get_time();
    out->retry_in_s = left > 0 ? (uint32_t)(left / 1000000) : 0;
    if (out->state == DOT_BACKOFF && left <= 0) {
        out->state = DOT_IDLE;  // will try again on the next query
    }
}

bool dot_client_usable(void)
{
    return s_queue && esp_timer_get_time() >= s_backoff_until;
}

size_t dot_client_take_answer(uint8_t *buf, size_t buf_sz)
{
    return s_answers ? xMessageBufferReceive(s_answers, buf, buf_sz, 0) : 0;
}

bool dot_client_send(const uint8_t *msg, size_t len)
{
    if (!dot_client_usable() || len == 0 || len > QUERY_MAX) {
        return false;
    }
    item_t it = {.len = (uint16_t)len};
    memcpy(it.data, msg, len);
    return xQueueSend(s_queue, &it, 0) == pdTRUE;
}

// ---- connection -------------------------------------------------------------

static void disconnect(void)
{
    if (s_tls) {
        esp_tls_conn_destroy(s_tls);
        s_tls = NULL;
    }
    dot_reader_init(s_reader);
    s_status.state = DOT_IDLE;
}

static void set_error(const char *e)
{
    strlcpy(s_status.last_error, e, sizeof(s_status.last_error));
}

static bool connect_tls(void)
{
    s_status.state = DOT_CONNECTING;
    esp_tls_cfg_t cfg = {
        .crt_bundle_attach = esp_crt_bundle_attach,
        .common_name = CONFIG_POCKETHOLE_DOT_HOST,  // SNI + certificate name check
        .timeout_ms = 4000,
    };
    s_tls = esp_tls_init();
    if (!s_tls) {
        set_error("out of memory");
        return false;
    }
    const char *ip = CONFIG_POCKETHOLE_DOT_IP;  // by address: no bootstrap DNS needed
    if (esp_tls_conn_new_sync(ip, (int)strlen(ip), DOT_PORT, &cfg, s_tls) != 1) {
        esp_tls_conn_destroy(s_tls);
        s_tls = NULL;
        set_error("TLS connection failed");
        return false;
    }
    dot_reader_init(s_reader);
    s_status.state = DOT_UP;
    s_status.connects++;
    s_consecutive_fails = 0;
    s_last_activity = esp_timer_get_time();
    set_error("");
    ESP_LOGI(TAG, "encrypted DNS up: %s (%s:%d)", CONFIG_POCKETHOLE_DOT_HOST, ip, DOT_PORT);
    return true;
}

// Port 853 is often blocked on hotel/office Wi-Fi: back off, plain DNS meanwhile.
static void connect_failed(void)
{
    static const int64_t backoff_s[] = {0, 5 * 60, 30 * 60, 2 * 3600};
    int i = s_consecutive_fails < 3 ? s_consecutive_fails : 3;
    s_consecutive_fails++;
    s_status.failures++;
    s_backoff_until = esp_timer_get_time() + backoff_s[i] * 1000000LL;
    s_status.state = backoff_s[i] ? DOT_BACKOFF : DOT_IDLE;
    memset(s_inflight, 0, sizeof(s_inflight));  // the proxy times these out
    ESP_LOGW(TAG, "can't reach %s on port %d%s", CONFIG_POCKETHOLE_DOT_HOST, DOT_PORT,
             backoff_s[i] ? "; using plain DNS for a while" : "; will retry once");
}

static bool write_all(const uint8_t *buf, size_t len)
{
    while (len) {
        ssize_t n = esp_tls_conn_write(s_tls, buf, len);
        if (n == ESP_TLS_ERR_SSL_WANT_WRITE || n == ESP_TLS_ERR_SSL_WANT_READ) {
            continue;
        }
        if (n <= 0) {
            return false;
        }
        buf += n;
        len -= (size_t)n;
    }
    return true;
}

static bool send_query(const item_t *it)
{
    uint8_t framed[QUERY_MAX + 2];
    size_t n = dot_frame(it->data, it->len, framed, sizeof(framed));
    if (!n || !write_all(framed, n)) {
        return false;
    }
    s_status.queries++;
    s_last_activity = s_last_sent = esp_timer_get_time();
    return true;
}

// The resolver drops idle connections after ~10 s, and a new TLS handshake
// costs the next lookup several hundred ms. While lookups are happening, a
// tiny query (". NS", ID 0, which the DNS proxy never uses) keeps it warm.
static bool send_keepalive(void)
{
    static const uint8_t ping[] = {0, 17, 0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
                                   0, 0, 2, 0, 1};  // len 17 | id 0, RD, 1 question, ". NS IN"
    if (!write_all(ping, sizeof(ping))) {
        return false;
    }
    s_last_sent = esp_timer_get_time();
    return true;
}

static void remember(const item_t *it)
{
    inflight_t *slot = &s_inflight[0];
    for (int i = 0; i < INFLIGHT_MAX; i++) {
        if (!s_inflight[i].used) {
            slot = &s_inflight[i];
            break;
        }
        if (s_inflight[i].sent_at < slot->sent_at) {
            slot = &s_inflight[i];  // full: replace the oldest
        }
    }
    slot->used = true;
    slot->sent_at = esp_timer_get_time();
    slot->q = *it;
}

// ---- answers ----------------------------------------------------------------

static void on_answer(const uint8_t *msg, size_t len, size_t full_len, void *ctx)
{
    if (len < DNS_HEADER_LEN) {
        return;
    }
    for (int i = 0; i < INFLIGHT_MAX; i++) {
        if (s_inflight[i].used && s_inflight[i].q.data[0] == msg[0] &&
            s_inflight[i].q.data[1] == msg[1]) {
            s_inflight[i].used = false;
            break;
        }
    }
    if (msg[0] == 0 && msg[1] == 0) {
        return;  // keepalive answer
    }
    s_status.answers++;
    s_last_activity = esp_timer_get_time();
    // Bigger than we keep (> DOT_MSG_MAX): all we can pass on is "truncated".
    static uint8_t tc[DNS_HEADER_LEN + DNS_MAX_NAME_LEN + 6];
    if (full_len > len) {
        len = dns_build_truncated_response(msg, len, tc, sizeof(tc));
        msg = tc;
        if (!len) {
            return;
        }
    }
    // The DNS proxy sizes the reply for its client (UDP or TCP).
    if (xMessageBufferSend(s_answers, msg, len, 0) != len) {
        return;  // backlog full; the proxy times the query out
    }
    static const uint8_t ring = 1;
    sendto(s_reply_sock, &ring, 1, 0, (struct sockaddr *)&s_reply_to, sizeof(s_reply_to));
}

// Read whatever has arrived; false if the connection broke.
static bool pump_reads(int timeout_ms)
{
    int fd;
    if (esp_tls_get_conn_sockfd(s_tls, &fd) != ESP_OK) {
        return false;
    }
    if (esp_tls_get_bytes_avail(s_tls) <= 0) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        struct timeval tv = {.tv_sec = 0, .tv_usec = timeout_ms * 1000};
        if (select(fd + 1, &rfds, NULL, NULL, &tv) <= 0) {
            return true;  // nothing yet
        }
    }
    uint8_t buf[1024];
    do {
        ssize_t n = esp_tls_conn_read(s_tls, buf, sizeof(buf));
        if (n == ESP_TLS_ERR_SSL_WANT_READ || n == ESP_TLS_ERR_SSL_WANT_WRITE) {
            return true;
        }
        if (n <= 0) {
            return false;  // closed by the server (idle timeout) or error
        }
        if (!dot_reader_feed(s_reader, buf, (size_t)n, on_answer, NULL)) {
            set_error("bad response framing");
            return false;
        }
    } while (esp_tls_get_bytes_avail(s_tls) > 0);
    return true;
}

static bool any_inflight(void)
{
    int64_t now = esp_timer_get_time();
    bool any = false;
    for (int i = 0; i < INFLIGHT_MAX; i++) {
        if (s_inflight[i].used && now - s_inflight[i].sent_at > INFLIGHT_TTL_US) {
            s_inflight[i].used = false;
        }
        any |= s_inflight[i].used;
    }
    return any;
}

static bool reconnect_and_resend(void)
{
    disconnect();
    if (!wifi_bridge_uplink_ready() || !connect_tls()) {
        connect_failed();
        return false;
    }
    for (int i = 0; i < INFLIGHT_MAX; i++) {
        if (s_inflight[i].used && !send_query(&s_inflight[i].q)) {
            return false;
        }
    }
    return true;
}

__attribute__((unused))  // not started when encryption is off
static void dot_task(void *arg)
{
    item_t it;
    for (;;) {
        if (!s_tls) {
            // Connect on demand: wait for the first query.
            if (xQueueReceive(s_queue, &it, portMAX_DELAY) != pdTRUE) {
                continue;
            }
            if (esp_timer_get_time() < s_backoff_until) {
                continue;  // raced with a failure; the proxy times it out
            }
            remember(&it);
            if (!reconnect_and_resend()) {
                disconnect();
            }
            continue;
        }

        // Connected: send what's queued, then read for a moment.
        bool ok = true;
        while (ok && xQueueReceive(s_queue, &it, 0) == pdTRUE) {
            remember(&it);
            ok = send_query(&it);
        }
        if (ok) {
            ok = pump_reads(10);
        }
        if (!ok) {
            // Server closed the connection (or it broke): reconnect if anything
            // is still waiting for an answer, otherwise wait for the next query.
            if (any_inflight()) {
                if (!reconnect_and_resend()) {
                    disconnect();
                }
            } else {
                disconnect();
            }
            continue;
        }
        int64_t now = esp_timer_get_time();
        if (!any_inflight() && now - s_last_activity > IDLE_CLOSE_US) {
            disconnect();  // quiet for a while: let it go, free the TLS buffers
        } else if (now - s_last_sent > KEEPALIVE_US && !send_keepalive()) {
            disconnect();
        }
    }
}

esp_err_t dot_client_start(uint16_t reply_port)
{
#if CONFIG_POCKETHOLE_DNS_ENCRYPTION_OFF
    s_status.state = DOT_OFF;
    return ESP_OK;
#else
    s_reply_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s_reply_sock < 0) {
        return ESP_FAIL;
    }
    s_reply_to.sin_family = AF_INET;
    s_reply_to.sin_port = htons(reply_port);
    s_reply_to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    s_queue = xQueueCreate(QUEUE_DEPTH, sizeof(item_t));
    uint32_t psram = MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT;
    s_reader = heap_caps_malloc(sizeof(*s_reader), psram);
    uint8_t *store = heap_caps_malloc(ANSWER_BUF_BYTES, psram);
    if (!s_queue || !s_reader || !store) {
        return ESP_ERR_NO_MEM;
    }
    dot_reader_init(s_reader);
    s_answers = xMessageBufferCreateStatic(ANSWER_BUF_BYTES, store, &s_answers_struct);
    s_status.state = DOT_IDLE;
    // TLS handshakes need a deep stack.
    if (xTaskCreate(dot_task, "dot", 8192, NULL, 5, NULL) != pdPASS) {
        return ESP_ERR_NO_MEM;
    }
    ESP_LOGI(TAG, "DNS-over-TLS to %s (%s)", CONFIG_POCKETHOLE_DOT_HOST, CONFIG_POCKETHOLE_DOT_IP);
    return ESP_OK;
#endif
}
