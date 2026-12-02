// DNS proxy for PocketHole's clients, over UDP and TCP on port 53.
//
// One task select()s on:
//   - srv:    UDP :53, client queries on the AP side
//   - tcp:    TCP :53 listener, plus up to TCP_CONN_MAX client connections
//             (RFC 7766: clients retry over TCP when a UDP reply is truncated)
//   - up:     UDP socket to the upstream resolver(s); also receives the
//             DNS-over-TLS client's 1-byte "answers waiting" doorbell
// Allowed queries get a fresh random transaction ID (to resist cache
// poisoning and avoid collisions between clients) and are tracked in a small
// pending table so answers can be routed back to the right client, sized
// for its transport (UDP: at most 1232 bytes, else "truncated"; TCP: full).

#include "dns_proxy.h"

#include <string.h>

#include "classifier.h"
#include "dns_msg.h"
#include "dot_client.h"
#include "dotframe.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_netif_ip_addr.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/sockets.h"
#include "sdkconfig.h"

static const char *TAG = "dns";

#ifndef DNS_PORT                // overridable for the host test harness (tests/proxy)
#define DNS_PORT           53
#endif
#ifndef UPSTREAM_PORT
#define UPSTREAM_PORT      53
#endif
#define DNS_BUF_SIZE       1500
#define UDP_REPLY_MAX      1232     // DNS Flag Day size; bigger -> TC, client retries over TCP
#define PENDING_SLOTS      32
#define PENDING_TIMEOUT_US (4 * 1000 * 1000)
#define TCP_CONN_MAX       4
#define TCP_IDLE_US        (10LL * 1000 * 1000)  // RFC 7766 suggests a few seconds

// Where a reply goes.
typedef struct {
    bool tcp;
    struct sockaddr_in addr;   // UDP client (also the TCP peer, for stats/logs)
    int slot;                  // TCP connection slot
    uint32_t gen;              // ...and its generation, so a reused slot never gets it
} client_t;

typedef struct {
    bool in_use;
    uint16_t client_id;
    uint16_t upstream_id;
    client_t client;
    uint32_t upstream;       // resolver this query went to (network byte order)
    int64_t sent_at;
    dns_query_t q;           // kept so we can SERVFAIL on timeout
    uint8_t head[DNS_HEADER_LEN + DNS_MAX_NAME_LEN + 6];
} pending_t;

typedef struct {
    int fd;                  // -1 = free
    uint32_t gen;
    struct sockaddr_in peer;
    int64_t last_active;
    dot_reader_t *reader;    // 16 KB each, PSRAM
} tcp_conn_t;

static dns_proxy_config_t s_cfg;
static int s_srv = -1, s_up = -1, s_tcp = -1;
static tcp_conn_t s_conns[TCP_CONN_MAX];

// Upstream resolver choice. 1.1.1.1 (or the configured one) normally; the
// network's own DNS while a sign-in page is pending, or for a while when the
// network blocks outside resolvers. Only touched by the DNS task.
#define PRIMARY_FAILS_TO_FALL_BACK 4
#define FALLBACK_HOLD_US           (10LL * 60 * 1000 * 1000)
static uint32_t s_primary;
static int s_primary_fails;
static int64_t s_fallback_until;
static volatile uint32_t s_upstream_now;      // for the dashboard
static volatile uint8_t s_upstream_reason;    // dns_upstream_reason_t

#if CONFIG_POCKETHOLE_DNS_ENCRYPTION_STRICT
#define IS_STRICT_DOT 1
#else
#define IS_STRICT_DOT 0
#endif

// Pseudo-address for "sent over DNS-over-TLS"; answers come from the DoT
// client's message buffer and are matched against it like any resolver.
#define UPSTREAM_DOT ((uint32_t)PP_HTONL(INADDR_LOOPBACK))

static uint32_t choose_upstream(bool passthrough)
{
    uint32_t net = s_cfg.network_dns ? s_cfg.network_dns() : 0;
    uint32_t pick = s_primary;
    uint8_t why = DNS_UPSTREAM_PRIMARY;
    if (net && passthrough) {
        pick = net;  // sign-in pages often only work with their own DNS
        why = DNS_UPSTREAM_SIGNIN;
#if !CONFIG_POCKETHOLE_DNS_ENCRYPTION_OFF
    } else if (dot_client_usable() || IS_STRICT_DOT) {
        pick = UPSTREAM_DOT;
        why = DNS_UPSTREAM_ENCRYPTED;
#endif
    } else if (net && esp_timer_get_time() < s_fallback_until) {
        pick = net;
        why = DNS_UPSTREAM_FALLBACK;
    }
    s_upstream_now = pick;
    s_upstream_reason = why;
    return pick;
}

void dns_proxy_upstream(uint32_t *addr, dns_upstream_reason_t *reason)
{
    *addr = s_upstream_now ? s_upstream_now : s_primary;
    *reason = (dns_upstream_reason_t)s_upstream_reason;
}

// Allow-list and device stats are changed/read from other tasks (portal,
// display) while the DNS task uses them.
static const hashset_t *s_allow;
static const hashset_t *s_block;
static SemaphoreHandle_t s_lists_mux;
static devstats_t *s_devstats;
static SemaphoreHandle_t s_dev_mux;
static dns_proxy_stats_t s_stats;
static pending_t s_pending[PENDING_SLOTS];

// Recently blocked names for the display, newest first. Written by the DNS
// task, read by the UI task.
static char s_recent[DNS_RECENT_MAX][DNS_RECENT_NAME_LEN];
static uint8_t s_recent_kind[DNS_RECENT_MAX];
static int s_recent_count;
static portMUX_TYPE s_recent_mux = portMUX_INITIALIZER_UNLOCKED;

static void remember_blocked(const char *name, dns_recent_kind_t kind)
{
    char entry[DNS_RECENT_NAME_LEN];
    size_t n = strlen(name);
    if (n < sizeof(entry)) {
        memcpy(entry, name, n + 1);
    } else {
        // Keep the tail: "...tracking.example.com" says more than the head.
        // (ASCII: the display's built-in fonts have no U+2026.)
        size_t keep = sizeof(entry) - 1 - 3;
        memcpy(entry, "...", 3);
        memcpy(entry + 3, name + n - keep, keep + 1);
    }

    taskENTER_CRITICAL(&s_recent_mux);
    // Move an existing entry to the front instead of listing it twice
    // (A and AAAA lookups for the same name arrive back to back).
    int at = s_recent_count < DNS_RECENT_MAX ? s_recent_count : DNS_RECENT_MAX - 1;
    for (int i = 0; i < s_recent_count; i++) {
        if (strcmp(s_recent[i], entry) == 0) {
            at = i;
            break;
        }
    }
    if (at == s_recent_count) {
        s_recent_count++;
    }
    memmove(s_recent[1], s_recent[0], (size_t)at * DNS_RECENT_NAME_LEN);
    memmove(&s_recent_kind[1], &s_recent_kind[0], (size_t)at);
    memcpy(s_recent[0], entry, sizeof(entry));
    s_recent_kind[0] = (uint8_t)kind;
    taskEXIT_CRITICAL(&s_recent_mux);
}

int dns_proxy_recent_blocked(char out[][DNS_RECENT_NAME_LEN], uint8_t *kinds, int max)
{
    taskENTER_CRITICAL(&s_recent_mux);
    int n = s_recent_count < max ? s_recent_count : max;
    memcpy(out, s_recent, (size_t)n * DNS_RECENT_NAME_LEN);
    if (kinds) {
        memcpy(kinds, s_recent_kind, (size_t)n);
    }
    taskEXIT_CRITICAL(&s_recent_mux);
    return n;
}

void dns_proxy_get_stats(dns_proxy_stats_t *out)
{
    *out = s_stats;  // word-sized fields; a torn read only skews a counter
}

// ---- replies ----------------------------------------------------------------

static void tcp_close(int slot)
{
    tcp_conn_t *c = &s_conns[slot];
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
        c->gen++;  // answers still on their way to the old connection are dropped
    }
}

// Send a reply to whoever asked, sized for the transport. `msg` may be
// rewritten (truncation).
static void reply(const client_t *to, const uint8_t *msg, size_t len)
{
    if (!to->tcp) {
        static uint8_t tc[DNS_HEADER_LEN + DNS_MAX_NAME_LEN + 6];
        if (len > UDP_REPLY_MAX) {
            // Too big for UDP: say so (TC), and the client asks again over TCP.
            len = dns_build_truncated_response(msg, len, tc, sizeof(tc));
            msg = tc;
            if (!len) {
                return;
            }
        }
        sendto(s_srv, msg, len, 0, (const struct sockaddr *)&to->addr, sizeof(to->addr));
        return;
    }
    tcp_conn_t *c = &s_conns[to->slot];
    if (c->fd < 0 || c->gen != to->gen) {
        return;  // that client went away
    }
    uint8_t prefix[2] = {(uint8_t)(len >> 8), (uint8_t)len};
    if (send(c->fd, prefix, 2, 0) != 2 || send(c->fd, msg, len, 0) != (ssize_t)len) {
        tcp_close(to->slot);
        return;
    }
    c->last_active = esp_timer_get_time();
}

// ---- pending upstream queries -------------------------------------------------

static void expire_pending(void)
{
    int64_t now = esp_timer_get_time();
    uint8_t resp[sizeof(((pending_t *)0)->head)];
    for (int i = 0; i < PENDING_SLOTS; i++) {
        pending_t *p = &s_pending[i];
        if (!p->in_use || now - p->sent_at < PENDING_TIMEOUT_US) {
            continue;
        }
        size_t n = dns_build_servfail_response(p->head, &p->q, resp, sizeof(resp));
        if (n) {
            reply(&p->client, resp, n);
        }
        p->in_use = false;
        s_stats.upstream_timeouts++;
        // Some networks (offices, schools) drop DNS to outside resolvers.
        if (p->upstream == s_primary && ++s_primary_fails >= PRIMARY_FAILS_TO_FALL_BACK &&
            now >= s_fallback_until && s_cfg.network_dns && s_cfg.network_dns()) {
            s_fallback_until = now + FALLBACK_HOLD_US;
            s_primary_fails = 0;
            ESP_LOGW(TAG, "%s isn't answering; using the network's DNS for 10 min",
                     CONFIG_POCKETHOLE_UPSTREAM_DNS);
        }
    }
}

static pending_t *alloc_pending(void)
{
    for (int i = 0; i < PENDING_SLOTS; i++) {
        if (!s_pending[i].in_use) {
            return &s_pending[i];
        }
    }
    return NULL;
}

static uint16_t new_upstream_id(void)
{
    for (;;) {
        uint16_t id = (uint16_t)esp_random();
        if (id == 0) {
            continue;  // reserved for DNS-over-TLS keepalives
        }
        bool clash = false;
        for (int i = 0; i < PENDING_SLOTS; i++) {
            if (s_pending[i].in_use && s_pending[i].upstream_id == id) {
                clash = true;
                break;
            }
        }
        if (!clash) {
            return id;
        }
    }
}

// ---- policy -----------------------------------------------------------------

typedef enum {
    VERDICT_FORWARD,    // on no list: the classifier gets a say
    VERDICT_ALLOWED,    // allow-listed: always forwarded, never scored
    VERDICT_BLOCK,
    VERDICT_BLOCK_DOH,
    VERDICT_NXDOMAIN,
} verdict_t;

static verdict_t classify(const char *name)
{
    // Opt-out canaries first: they must say "no such name" even if a user
    // allow-lists the parent domain.
    if (s_cfg.canary && hashset_matches(s_cfg.canary, name)) {
        return VERDICT_NXDOMAIN;
    }
    // Both lists can be swapped at runtime (dashboard edits, cloud updates);
    // the lock keeps the old ones alive until this lookup is done.
    xSemaphoreTake(s_lists_mux, portMAX_DELAY);
    bool allowed = s_allow && hashset_matches(s_allow, name);
    bool listed = !allowed && s_block && hashset_matches(s_block, name);
    xSemaphoreGive(s_lists_mux);
    if (allowed) {
        return VERDICT_ALLOWED;
    }
    if (s_cfg.doh_names && hashset_matches(s_cfg.doh_names, name)) {
        return VERDICT_BLOCK_DOH;
    }
    return listed ? VERDICT_BLOCK : VERDICT_FORWARD;
}

static void account(uint32_t ip, const char *blocked_name)
{
    if (!s_devstats) {
        return;
    }
    xSemaphoreTake(s_dev_mux, portMAX_DELAY);
    devstats_record(s_devstats, ip, blocked_name, (uint32_t)(esp_timer_get_time() / 1000000));
    xSemaphoreGive(s_dev_mux);
}

const hashset_t *dns_proxy_set_blocklist(const hashset_t *block)
{
    xSemaphoreTake(s_lists_mux, portMAX_DELAY);
    const hashset_t *old = s_block;
    s_block = block;
    xSemaphoreGive(s_lists_mux);
    return old;
}

const hashset_t *dns_proxy_set_allowlist(const hashset_t *allow)
{
    xSemaphoreTake(s_lists_mux, portMAX_DELAY);
    const hashset_t *old = s_allow;
    s_allow = allow;
    xSemaphoreGive(s_lists_mux);
    return old;
}

void dns_proxy_devstats_snapshot(devstats_t *out)
{
    if (!s_devstats) {
        devstats_init(out);
        return;
    }
    xSemaphoreTake(s_dev_mux, portMAX_DELAY);
    *out = *s_devstats;
    xSemaphoreGive(s_dev_mux);
}

// One query from a client (UDP datagram or one TCP message). `buf` is
// rewritten in place when forwarded.
static void handle_client_query(uint8_t *buf, size_t len, const client_t *from)
{
    const uint32_t ip = from->addr.sin_addr.s_addr;
    static uint8_t resp[DNS_BUF_SIZE];
    dns_query_t q;
    s_stats.queries++;
    if (from->tcp) {
        s_stats.tcp_queries++;
    }

    if (dns_parse_query(buf, len, &q) != DNS_PARSE_OK) {
        s_stats.dropped++;
        return;
    }

    if (s_cfg.captive_active && s_cfg.captive_active()) {
        // Setup mode / uplink down: point every name at the portal so the
        // phone's captive-network check opens the setup page.
        size_t n = dns_build_captive_response(buf, &q, (const uint8_t *)&s_cfg.portal_ip,
                                              resp, sizeof(resp));
        if (n) {
            reply(from, resp, n);
        }
        s_stats.captive++;
        account(ip, NULL);
        ESP_LOGD(TAG, "CAPTIVE %s (type %u)", q.qname, q.qtype);
        return;
    }

    verdict_t v = classify(q.qname);
    if (v == VERDICT_NXDOMAIN) {
        size_t n = dns_build_nxdomain_response(buf, &q, resp, sizeof(resp));
        if (n) {
            reply(from, resp, n);
        }
        s_stats.canary++;
        account(ip, NULL);
        ESP_LOGI(TAG, "NXDOMAIN %s (opt-out signal)", q.qname);
        return;
    }
    // Paused by the user, or the upstream Wi-Fi's sign-in page is pending:
    // let everything through (the sign-in page may need "tracker" domains).
    bool passthrough = s_cfg.passthrough && s_cfg.passthrough();
    bool paused = passthrough || (s_cfg.paused && s_cfg.paused());
    if (paused && (v == VERDICT_BLOCK || v == VERDICT_BLOCK_DOH)) {
        s_stats.paused++;
        v = VERDICT_ALLOWED;
    }
    // Not on any list: ask the classifier about new ad/tracking domains.
    dns_recent_kind_t kind = DNS_RECENT_LIST;
    if (v == VERDICT_FORWARD && !paused) {
        float p;
        classifier_verdict_t ai = classifier_check(q.qname, &p);
        if (ai == CLASSIFIER_BLOCK) {
            v = VERDICT_BLOCK;
            kind = DNS_RECENT_AI_BLOCK;
            s_stats.ai_blocked++;
            ESP_LOGI(TAG, "AI BLOCK %s (p=%.4f)", q.qname, p);
        } else if (ai == CLASSIFIER_FLAG) {
            s_stats.ai_flagged++;
            remember_blocked(q.qname, DNS_RECENT_AI_FLAG);
            ESP_LOGI(TAG, "AI FLAG %s (p=%.4f), resolving anyway", q.qname, p);
        }
    }
    if (v == VERDICT_BLOCK || v == VERDICT_BLOCK_DOH) {
        size_t n = dns_build_sinkhole_response(buf, &q, CONFIG_POCKETHOLE_BLOCK_TTL,
                                               resp, sizeof(resp));
        if (n) {
            reply(from, resp, n);
        }
        s_stats.blocked++;
        if (v == VERDICT_BLOCK_DOH) {
            s_stats.doh_names++;
        }
        remember_blocked(q.qname, kind);
        account(ip, q.qname);
        if (kind == DNS_RECENT_LIST) {
            ESP_LOGI(TAG, "BLOCK %s (type %u) from " IPSTR "%s", q.qname, q.qtype,
                     IP2STR((esp_ip4_addr_t *)&ip), from->tcp ? " (TCP)" : "");
        }
        return;
    }

    account(ip, NULL);
    pending_t *p = alloc_pending();
    if (!p) {
        s_stats.dropped++;
        ESP_LOGW(TAG, "pending table full, dropping %s", q.qname);
        return;
    }
    p->in_use = true;
    p->client_id = q.id;
    p->upstream_id = new_upstream_id();
    p->client = *from;
    p->sent_at = esp_timer_get_time();
    p->upstream = choose_upstream(passthrough);
    p->q = q;
    size_t head_len = q.question_end < sizeof(p->head) ? q.question_end : sizeof(p->head);
    memcpy(p->head, buf, head_len);

    buf[0] = (uint8_t)(p->upstream_id >> 8);
    buf[1] = (uint8_t)p->upstream_id;
    if (p->upstream == UPSTREAM_DOT) {
        if (dot_client_send(buf, len)) {
            s_stats.forwarded++;
            return;
        }
        if (IS_STRICT_DOT) {
            p->sent_at = 0;  // fail closed: SERVFAIL rather than leak in plain text
            return;
        }
        p->upstream = s_primary;  // auto: plain DNS for this one
        s_upstream_reason = DNS_UPSTREAM_PRIMARY;
    }
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(UPSTREAM_PORT),
                             .sin_addr.s_addr = p->upstream};
    if (sendto(s_up, buf, len, 0, (struct sockaddr *)&to, sizeof(to)) < 0) {
        ESP_LOGW(TAG, "upstream send failed (errno %d)", errno);
        p->sent_at = 0;  // let expire_pending() SERVFAIL it right away
        return;
    }
    s_stats.forwarded++;
    ESP_LOGD(TAG, "FWD %s (type %u)", q.qname, q.qtype);
}

static void handle_upstream_answer(uint8_t *buf, size_t len, uint32_t from)
{
    if (len < DNS_HEADER_LEN) {
        return;
    }
    uint16_t id = (uint16_t)((buf[0] << 8) | buf[1]);
    for (int i = 0; i < PENDING_SLOTS; i++) {
        pending_t *p = &s_pending[i];
        // Must come from the resolver we asked (anti-spoofing).
        if (p->in_use && p->upstream_id == id && p->upstream == from) {
            if (from == s_primary) {
                s_primary_fails = 0;
            }
            buf[0] = (uint8_t)(p->client_id >> 8);
            buf[1] = (uint8_t)p->client_id;
            reply(&p->client, buf, len);
            p->in_use = false;
            return;
        }
    }
    // Late or unsolicited answer: ignore.
}

// ---- TCP clients -------------------------------------------------------------

typedef struct {
    int slot;
} tcp_ctx_t;

static void on_tcp_query(const uint8_t *msg, size_t len, size_t full_len, void *ctx)
{
    tcp_ctx_t *t = ctx;
    if (full_len != len) {
        return;  // a 16 KB "query" is not a query
    }
    tcp_conn_t *c = &s_conns[t->slot];
    client_t from = {.tcp = true, .addr = c->peer, .slot = t->slot, .gen = c->gen};
    c->last_active = esp_timer_get_time();
    // The reader's buffer is ours until the next feed; forwarding rewrites the ID.
    handle_client_query((uint8_t *)msg, len, &from);
}

static void tcp_accept(void)
{
    struct sockaddr_in peer;
    socklen_t plen = sizeof(peer);
    int fd = accept(s_tcp, (struct sockaddr *)&peer, &plen);
    if (fd < 0) {
        return;
    }
    // A free slot, or the quietest connection makes room.
    int slot = 0;
    for (int i = 0; i < TCP_CONN_MAX; i++) {
        if (s_conns[i].fd < 0) {
            slot = i;
            break;
        }
        if (s_conns[i].last_active < s_conns[slot].last_active) {
            slot = i;
        }
    }
    tcp_close(slot);
    struct timeval to = {.tv_sec = 2, .tv_usec = 0};  // never let one client stall the proxy
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &to, sizeof(to));
    tcp_conn_t *c = &s_conns[slot];
    c->fd = fd;
    c->peer = peer;
    c->last_active = esp_timer_get_time();
    dot_reader_init(c->reader);
}

static void tcp_read(int slot)
{
    tcp_conn_t *c = &s_conns[slot];
    uint8_t buf[512];
    int n = recv(c->fd, buf, sizeof(buf), 0);
    if (n <= 0) {
        tcp_close(slot);
        return;
    }
    tcp_ctx_t ctx = {.slot = slot};
    if (!dot_reader_feed(c->reader, buf, (size_t)n, on_tcp_query, &ctx)) {
        tcp_close(slot);
    }
}

static void tcp_expire(void)
{
    int64_t now = esp_timer_get_time();
    for (int i = 0; i < TCP_CONN_MAX; i++) {
        if (s_conns[i].fd >= 0 && now - s_conns[i].last_active > TCP_IDLE_US) {
            tcp_close(i);
        }
    }
}

// ---- sockets & task -----------------------------------------------------------

static int open_server_socket(int type)
{
    int s = socket(AF_INET, type, type == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP);
    if (s < 0) {
        return -1;
    }
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons(DNS_PORT),
        .sin_addr.s_addr = htonl(INADDR_ANY),
    };
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
        (type == SOCK_STREAM && listen(s, TCP_CONN_MAX) < 0)) {
        close(s);
        return -1;
    }
    return s;
}

// Unconnected: queries go to whichever resolver choose_upstream() picks.
// Bound to a known port so the DoT client can ring it.
static int open_upstream_socket(uint16_t *port)
{
    s_primary = inet_addr(CONFIG_POCKETHOLE_UPSTREAM_DNS);
    int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s < 0) {
        return -1;
    }
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = 0,
                               .sin_addr.s_addr = htonl(INADDR_ANY)};
    socklen_t alen = sizeof(addr);
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
        getsockname(s, (struct sockaddr *)&addr, &alen) < 0) {
        close(s);
        return -1;
    }
    *port = ntohs(addr.sin_port);
    return s;
}

static void dns_task(void *arg)
{
    static uint8_t buf[DNS_BUF_SIZE];
    // DoT answers can be up to DOT_MSG_MAX (TCP clients get them whole).
    uint8_t *big = heap_caps_malloc(DOT_MSG_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    s_srv = open_server_socket(SOCK_DGRAM);
    s_tcp = open_server_socket(SOCK_STREAM);
    uint16_t up_port = 0;
    s_up = open_upstream_socket(&up_port);
    if (s_srv < 0 || s_up < 0 || !big) {
        ESP_LOGE(TAG, "socket setup failed (errno %d)", errno);
        vTaskDelete(NULL);
        return;
    }
    if (s_tcp < 0) {
        ESP_LOGW(TAG, "no DNS over TCP (errno %d); UDP only", errno);
    }
    for (int i = 0; i < TCP_CONN_MAX; i++) {
        s_conns[i].fd = -1;
        s_conns[i].reader = heap_caps_malloc(sizeof(dot_reader_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (!s_conns[i].reader) {
            s_tcp = -1;  // can't serve TCP without buffers
        }
    }
    dot_client_start(up_port);
    ESP_LOGI(TAG, "listening on :53 (UDP%s), upstream %s, %u blocked / %u allowed entries",
             s_tcp >= 0 ? " + TCP" : "", CONFIG_POCKETHOLE_UPSTREAM_DNS,
             (unsigned)(s_block ? s_block->count : 0), (unsigned)(s_allow ? s_allow->count : 0));

    for (;;) {
        fd_set rfds;
        FD_ZERO(&rfds);
        int maxfd = s_srv > s_up ? s_srv : s_up;
        FD_SET(s_srv, &rfds);
        FD_SET(s_up, &rfds);
        if (s_tcp >= 0) {
            FD_SET(s_tcp, &rfds);
            maxfd = s_tcp > maxfd ? s_tcp : maxfd;
        }
        for (int i = 0; i < TCP_CONN_MAX; i++) {
            if (s_conns[i].fd >= 0) {
                FD_SET(s_conns[i].fd, &rfds);
                maxfd = s_conns[i].fd > maxfd ? s_conns[i].fd : maxfd;
            }
        }
        struct timeval tv = {.tv_sec = 1, .tv_usec = 0};
        int r = select(maxfd + 1, &rfds, NULL, NULL, &tv);

        if (r > 0 && FD_ISSET(s_up, &rfds)) {
            struct sockaddr_in src;
            socklen_t srclen = sizeof(src);
            int n = recvfrom(s_up, buf, sizeof(buf), 0, (struct sockaddr *)&src, &srclen);
            if (n == 1 && src.sin_addr.s_addr == UPSTREAM_DOT) {
                // Doorbell from the DoT client: collect everything waiting.
                size_t m;
                while ((m = dot_client_take_answer(big, DOT_MSG_MAX)) > 0) {
                    handle_upstream_answer(big, m, UPSTREAM_DOT);
                }
            } else if (n > 0 && src.sin_addr.s_addr != UPSTREAM_DOT) {
                if (n == (int)sizeof(buf)) {
                    // Filled the buffer: the datagram was probably cut. Never
                    // pass on a cut message (TCP clients would take it as whole).
                    static uint8_t tc[DNS_HEADER_LEN + DNS_MAX_NAME_LEN + 6];
                    n = (int)dns_build_truncated_response(buf, (size_t)n, tc, sizeof(tc));
                    if (n > 0) {
                        memcpy(buf, tc, (size_t)n);
                    }
                }
                if (n > 0) {
                    handle_upstream_answer(buf, (size_t)n, src.sin_addr.s_addr);
                }
            }
        }
        if (r > 0 && FD_ISSET(s_srv, &rfds)) {
            struct sockaddr_in from;
            socklen_t fromlen = sizeof(from);
            int n = recvfrom(s_srv, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fromlen);
            if (n > 0) {
                client_t c = {.tcp = false, .addr = from};
                handle_client_query(buf, (size_t)n, &c);
            }
        }
        if (r > 0 && s_tcp >= 0 && FD_ISSET(s_tcp, &rfds)) {
            tcp_accept();
        }
        for (int i = 0; r > 0 && i < TCP_CONN_MAX; i++) {
            if (s_conns[i].fd >= 0 && FD_ISSET(s_conns[i].fd, &rfds)) {
                tcp_read(i);
            }
        }
        expire_pending();
        tcp_expire();
    }
}

esp_err_t dns_proxy_start(const dns_proxy_config_t *cfg)
{
    s_cfg = *cfg;
    s_lists_mux = xSemaphoreCreateMutex();
    s_dev_mux = xSemaphoreCreateMutex();
    s_allow = cfg->allowlist;
    s_block = cfg->blocklist;
    // ~11 KB: keep it out of internal RAM.
    s_devstats = heap_caps_malloc(sizeof(devstats_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!s_devstats) {
        s_devstats = malloc(sizeof(devstats_t));
    }
    if (s_devstats) {
        devstats_init(s_devstats);
    }
    // 8 KB: TFLite Micro inference runs on this task.
    BaseType_t ok = xTaskCreate(dns_task, "dns_proxy", 8192, NULL, 5, NULL);
    return ok == pdPASS ? ESP_OK : ESP_ERR_NO_MEM;
}
