// Bypass protection: packet-level rules for traffic from PocketHole's Wi-Fi
// clients. Plain C over raw IPv4 packets, so it is host-testable; the lwIP
// glue in main/bypass_guard.c calls it from the IPv4 input hook (client ->
// PocketHole) and from the AP interface's output path (PocketHole -> client).
//
//   UDP 53 to any other resolver (e.g. a TV hard-coded to 8.8.8.8)
//       -> destination rewritten to PocketHole, so the local filter answers.
//          The reply's source is rewritten back to the resolver the client
//          asked, otherwise the client would ignore it.
//   TCP 53 to another resolver      -> rejected (clients retry over UDP)
//   TCP/UDP 853 anywhere but here   -> rejected (DNS-over-TLS / -QUIC)
//   TCP/UDP 443 to known DoH IPs    -> rejected (DNS-over-HTTPS by IP)
//
// "Rejected" means the glue answers with ICMP port-unreachable so the client
// gives up at once and falls back to plain DNS, instead of timing out.
//
// All addresses are IPv4 in network byte order, as they appear in packets.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BP_CONNTRACK_SIZE   32
#define BP_CONNTRACK_TTL_MS 10000

typedef struct {
    uint8_t addr[4]; // dotted-quad order, e.g. {8, 8, 8, 8}
    uint8_t prefix;  // 0..32
} bp_cidr_t;

typedef struct {
    uint32_t ap_ip;          // PocketHole's own address on the AP side
    bool redirect_dns;
    bool block_dns_tcp;
    bool block_dot;
    bool block_doh_ips;
    const bp_cidr_t *doh;    // DoH resolver addresses
    size_t doh_count;
} bp_config_t;

typedef struct {
    bool used;
    uint32_t client_ip;
    uint16_t client_port;    // host byte order
    uint32_t orig_dst;       // resolver the client addressed
    uint32_t t_ms;
} bp_ct_entry_t;

typedef struct {
    bp_ct_entry_t e[BP_CONNTRACK_SIZE];
} bp_conntrack_t;

typedef enum {
    BP_PASS = 0,
    BP_REDIRECTED,        // packet rewritten in place; let it continue
    BP_REJECT_DNS_TCP,
    BP_REJECT_DOT,
    BP_REJECT_DOH,
} bp_verdict_t;

// Built-in list of public DoH/DoT resolver addresses.
extern const bp_cidr_t bp_default_doh[];
extern const size_t bp_default_doh_count;

// Inspect (and possibly rewrite) a packet a client sent to PocketHole's AP.
// `pkt` starts at the IPv4 header; `len` is the contiguous bytes available.
bp_verdict_t bp_ingress(const bp_config_t *cfg, bp_conntrack_t *ct,
                        uint8_t *pkt, size_t len, uint32_t now_ms);

// Rewrite a DNS reply PocketHole is about to send to a client whose query
// was redirected. Returns true if the packet was changed.
bool bp_egress(const bp_config_t *cfg, bp_conntrack_t *ct,
               uint8_t *pkt, size_t len, uint32_t now_ms);

bool bp_cidr_match(const bp_cidr_t *list, size_t n, uint32_t addr);

// Internet checksum over `len` bytes (for tests and the IP header).
uint16_t bp_inet_checksum(const void *data, size_t len);

#ifdef __cplusplus
}
#endif
