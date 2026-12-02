#include "bypass.h"

#include <string.h>

#define PROTO_TCP 6
#define PROTO_UDP 17

// Public DNS-over-HTTPS / DNS-over-TLS resolvers. Blocking HTTPS to these
// addresses stops apps that hard-code a DoH server by IP; DoH by hostname is
// handled at the DNS level (see bypass_domains.c).
const bp_cidr_t bp_default_doh[] = {
    // Google
    {{8, 8, 8, 8}, 32}, {{8, 8, 4, 4}, 32},
    // Cloudflare (incl. 1.1.1.2/3 family filters)
    {{1, 1, 1, 1}, 32}, {{1, 0, 0, 1}, 32}, {{1, 1, 1, 2}, 32}, {{1, 0, 0, 2}, 32},
    {{1, 1, 1, 3}, 32}, {{1, 0, 0, 3}, 32}, {{162, 159, 36, 1}, 32}, {{162, 159, 46, 1}, 32},
    // Quad9
    {{9, 9, 9, 9}, 32}, {{149, 112, 112, 112}, 32}, {{9, 9, 9, 10}, 32},
    {{149, 112, 112, 10}, 32}, {{9, 9, 9, 11}, 32}, {{149, 112, 112, 11}, 32},
    // OpenDNS / Cisco Umbrella
    {{208, 67, 222, 222}, 32}, {{208, 67, 220, 220}, 32},
    {{208, 67, 222, 123}, 32}, {{208, 67, 220, 123}, 32},
    // AdGuard
    {{94, 140, 14, 0}, 24}, {{94, 140, 15, 0}, 24},
    // CleanBrowsing
    {{185, 228, 168, 0}, 24}, {{185, 228, 169, 0}, 24},
    // NextDNS anycast
    {{45, 90, 28, 0}, 24}, {{45, 90, 30, 0}, 24},
    // Mullvad
    {{194, 242, 2, 0}, 24},
    // Control D
    {{76, 76, 2, 0}, 24}, {{76, 76, 10, 0}, 24},
    // DNS.SB
    {{185, 222, 222, 222}, 32}, {{45, 11, 45, 11}, 32},
};
const size_t bp_default_doh_count = sizeof(bp_default_doh) / sizeof(bp_default_doh[0]);

static uint16_t be16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

static void wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

uint16_t bp_inet_checksum(const void *data, size_t len)
{
    const uint8_t *p = data;
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < len; i += 2) {
        sum += be16(p + i);
    }
    if (len & 1) {
        sum += (uint32_t)p[len - 1] << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return (uint16_t)~sum;
}

bool bp_cidr_match(const bp_cidr_t *list, size_t n, uint32_t addr)
{
    uint32_t a = be32((const uint8_t *)&addr);
    for (size_t i = 0; i < n; i++) {
        uint32_t mask = list[i].prefix ? 0xFFFFFFFFu << (32 - list[i].prefix) : 0;
        if ((a & mask) == (be32(list[i].addr) & mask)) {
            return true;
        }
    }
    return false;
}

// RFC 1624 incremental update of a ones-complement checksum when a 4-byte
// field covered by it changes from `from` to `to`.
static void csum_replace4(uint8_t *csum, const uint8_t from[4], const uint8_t to[4])
{
    uint32_t sum = (uint16_t)~be16(csum);
    sum += (uint16_t)~be16(from) + (uint16_t)~be16(from + 2);
    sum += be16(to) + be16(to + 2);
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    wr16(csum, (uint16_t)~sum);
}

static void refresh_ip_checksum(uint8_t *ip, size_t ihl)
{
    wr16(ip + 10, 0);
    wr16(ip + 10, bp_inet_checksum(ip, ihl));
}

// Replace a UDP packet's source or destination address (at `addr_off`),
// fixing the IP header checksum and the UDP checksum (whose pseudo-header
// covers both addresses).
static void udp_rewrite_addr(uint8_t *ip, size_t ihl, size_t addr_off, const uint8_t to[4])
{
    uint8_t from[4];
    memcpy(from, ip + addr_off, 4);
    memcpy(ip + addr_off, to, 4);
    refresh_ip_checksum(ip, ihl);
    uint8_t *ucsum = ip + ihl + 6;
    if (be16(ucsum) != 0) {  // 0 = sender didn't checksum; leave it so
        csum_replace4(ucsum, from, to);
        if (be16(ucsum) == 0) {
            wr16(ucsum, 0xFFFF);  // 0 is reserved for "no checksum"
        }
    }
}

typedef struct {
    size_t ihl;
    uint8_t proto;
    uint32_t src, dst;  // network byte order
    uint16_t sport, dport;
} l4_view_t;

// Parse IPv4 + the first 4 bytes of TCP/UDP. False for anything we leave
// alone: other protocols, non-first fragments, truncated headers.
static bool parse(const uint8_t *pkt, size_t len, l4_view_t *v)
{
    if (len < 20 || (pkt[0] >> 4) != 4) {
        return false;
    }
    v->ihl = (size_t)(pkt[0] & 0x0F) * 4;
    v->proto = pkt[9];
    if (v->ihl < 20 || (v->proto != PROTO_TCP && v->proto != PROTO_UDP)) {
        return false;
    }
    if (be16(pkt + 6) & 0x1FFF) {
        return false;  // non-first fragment: no transport header
    }
    size_t need = v->ihl + (v->proto == PROTO_UDP ? 8 : 4);
    if (len < need) {
        return false;
    }
    memcpy(&v->src, pkt + 12, 4);
    memcpy(&v->dst, pkt + 16, 4);
    v->sport = be16(pkt + v->ihl);
    v->dport = be16(pkt + v->ihl + 2);
    return true;
}

static void ct_remember(bp_conntrack_t *ct, uint32_t client_ip, uint16_t client_port,
                        uint32_t orig_dst, uint32_t now_ms)
{
    bp_ct_entry_t *slot = NULL;
    for (int i = 0; i < BP_CONNTRACK_SIZE; i++) {
        bp_ct_entry_t *e = &ct->e[i];
        if (e->used && e->client_ip == client_ip && e->client_port == client_port) {
            slot = e;  // same client socket asking again
            break;
        }
        if (!slot && (!e->used || now_ms - e->t_ms > BP_CONNTRACK_TTL_MS)) {
            slot = e;
        }
    }
    if (!slot) {  // full: evict the oldest
        slot = &ct->e[0];
        for (int i = 1; i < BP_CONNTRACK_SIZE; i++) {
            if (now_ms - ct->e[i].t_ms > now_ms - slot->t_ms) {
                slot = &ct->e[i];
            }
        }
    }
    slot->used = true;
    slot->client_ip = client_ip;
    slot->client_port = client_port;
    slot->orig_dst = orig_dst;
    slot->t_ms = now_ms;
}

bp_verdict_t bp_ingress(const bp_config_t *cfg, bp_conntrack_t *ct,
                        uint8_t *pkt, size_t len, uint32_t now_ms)
{
    l4_view_t v;
    if (!parse(pkt, len, &v) || v.dst == cfg->ap_ip) {
        return BP_PASS;  // traffic to PocketHole itself is always fine
    }

    if (v.dport == 53) {
        if (v.proto == PROTO_UDP && cfg->redirect_dns) {
            ct_remember(ct, v.src, v.sport, v.dst, now_ms);
            udp_rewrite_addr(pkt, v.ihl, 16, (const uint8_t *)&cfg->ap_ip);
            return BP_REDIRECTED;
        }
        if (v.proto == PROTO_TCP && cfg->block_dns_tcp) {
            return BP_REJECT_DNS_TCP;
        }
        return BP_PASS;
    }
    if (v.dport == 853 && cfg->block_dot) {
        return BP_REJECT_DOT;
    }
    if (v.dport == 443 && cfg->block_doh_ips && bp_cidr_match(cfg->doh, cfg->doh_count, v.dst)) {
        return BP_REJECT_DOH;
    }
    return BP_PASS;
}

bool bp_egress(const bp_config_t *cfg, bp_conntrack_t *ct,
               uint8_t *pkt, size_t len, uint32_t now_ms)
{
    l4_view_t v;
    if (!parse(pkt, len, &v) || v.proto != PROTO_UDP || v.sport != 53 || v.src != cfg->ap_ip) {
        return false;
    }
    for (int i = 0; i < BP_CONNTRACK_SIZE; i++) {
        bp_ct_entry_t *e = &ct->e[i];
        if (!e->used || e->client_ip != v.dst || e->client_port != v.dport) {
            continue;
        }
        e->used = false;  // one reply per redirected query
        if (now_ms - e->t_ms > BP_CONNTRACK_TTL_MS) {
            return false;
        }
        udp_rewrite_addr(pkt, v.ihl, 12, (const uint8_t *)&e->orig_dst);
        return true;
    }
    return false;
}
