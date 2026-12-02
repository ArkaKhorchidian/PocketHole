#include "bypass_guard.h"

#include <string.h>

#include "bypass.h"
#include "esp_log.h"
#include "esp_netif_net_stack.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "lwip/icmp.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/sys.h"
#include "lwip/tcpip.h"
#include "pockethole_lwip_hooks.h"
#include "sdkconfig.h"

static const char *TAG = "bypass";

// At most this many ICMP rejections per 100 ms; a QUIC stream to a blocked
// resolver would otherwise get one ICMP per packet. Excess packets are just
// dropped (the client has already been told).
#define ICMP_BURST 10

#ifdef CONFIG_POCKETHOLE_BYPASS_REDIRECT_DNS
#define OPT_REDIRECT_DNS true
#else
#define OPT_REDIRECT_DNS false
#endif
#ifdef CONFIG_POCKETHOLE_BYPASS_BLOCK_DOT
#define OPT_BLOCK_DOT true
#else
#define OPT_BLOCK_DOT false
#endif
#ifdef CONFIG_POCKETHOLE_BYPASS_BLOCK_DOH
#define OPT_BLOCK_DOH true
#else
#define OPT_BLOCK_DOH false
#endif

// Everything below is touched only from the lwIP tcpip thread (the input hook
// and netif->output both run there), so no locking is needed. The stats are
// read from other tasks; word-sized counters make torn reads harmless.
static struct netif *s_ap_netif;
static netif_output_fn s_orig_output;
static volatile bool s_enabled;
static bp_config_t s_cfg;
static bp_conntrack_t s_ct;
static bypass_stats_t s_stats;
static uint32_t s_icmp_window_ms;
static int s_icmp_in_window;

void bypass_guard_get_stats(bypass_stats_t *out)
{
    *out = s_stats;
}

static void reject(struct pbuf *p)
{
    uint32_t now = sys_now();
    if (now - s_icmp_window_ms >= 100) {
        s_icmp_window_ms = now;
        s_icmp_in_window = 0;
    }
    if (s_icmp_in_window < ICMP_BURST) {
        s_icmp_in_window++;
        icmp_dest_unreach(p, ICMP_DUR_PORT);
    }
    pbuf_free(p);
}

int pockethole_ip4_input_hook(struct pbuf *p, struct netif *inp)
{
    if (!s_enabled || inp != s_ap_netif) {
        return 0;
    }
    switch (bp_ingress(&s_cfg, &s_ct, p->payload, p->len, sys_now())) {
    case BP_REDIRECTED:
        s_stats.dns_redirected++;
        return 0;  // rewritten in place; lwIP now delivers it to our :53
    case BP_REJECT_DNS_TCP:
        s_stats.dns_tcp_rejected++;
        reject(p);
        return 1;
    case BP_REJECT_DOT:
        s_stats.dot_rejected++;
        reject(p);
        return 1;
    case BP_REJECT_DOH:
        s_stats.doh_rejected++;
        reject(p);
        return 1;
    default:
        return 0;
    }
}

// Wraps the AP interface's output: DNS replies to redirected queries get the
// resolver the client originally asked as their source address.
static err_t ap_output(struct netif *netif, struct pbuf *p, const ip4_addr_t *ipaddr)
{
    if (s_enabled) {
        bp_egress(&s_cfg, &s_ct, p->payload, p->len, sys_now());
    }
    return s_orig_output(netif, p, ipaddr);
}

typedef struct {
    struct netif *netif;
    SemaphoreHandle_t done;
} install_ctx_t;

static void install_in_tcpip_thread(void *arg)
{
    install_ctx_t *c = arg;
    s_ap_netif = c->netif;
    s_orig_output = c->netif->output;
    c->netif->output = ap_output;
    s_enabled = true;
    xSemaphoreGive(c->done);
}

esp_err_t bypass_guard_start(esp_netif_t *ap, uint32_t ap_ip)
{
    s_cfg = (bp_config_t){
        .ap_ip = ap_ip,
        .redirect_dns = OPT_REDIRECT_DNS,
        .block_dns_tcp = OPT_REDIRECT_DNS,
        .block_dot = OPT_BLOCK_DOT,
        .block_doh_ips = OPT_BLOCK_DOH,
        .doh = bp_default_doh,
        .doh_count = bp_default_doh_count,
    };
    if (!s_cfg.redirect_dns && !s_cfg.block_dot && !s_cfg.block_doh_ips) {
        ESP_LOGI(TAG, "all packet rules disabled");
        return ESP_OK;
    }

    struct netif *nif = esp_netif_get_netif_impl(ap);
    if (!nif) {
        return ESP_ERR_INVALID_STATE;
    }
    install_ctx_t ctx = {.netif = nif, .done = xSemaphoreCreateBinary()};
    if (!ctx.done) {
        return ESP_ERR_NO_MEM;
    }
    // netif->output may only be swapped from the tcpip thread.
    if (tcpip_callback(install_in_tcpip_thread, &ctx) != ERR_OK) {
        vSemaphoreDelete(ctx.done);
        return ESP_FAIL;
    }
    xSemaphoreTake(ctx.done, portMAX_DELAY);
    vSemaphoreDelete(ctx.done);

    ESP_LOGI(TAG, "on: redirect DNS %s, block DoT %s, block DoH IPs %s (%u ranges)",
             s_cfg.redirect_dns ? "yes" : "no", s_cfg.block_dot ? "yes" : "no",
             s_cfg.block_doh_ips ? "yes" : "no", (unsigned)s_cfg.doh_count);
    return ESP_OK;
}
