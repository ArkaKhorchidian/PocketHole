// Minimal DNS wire-format helpers: parse the question of a query and build
// a sinkhole response. Plain C, host-testable.
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DNS_HEADER_LEN   12
#define DNS_MAX_NAME_LEN 253

#define DNS_TYPE_A     1
#define DNS_TYPE_AAAA  28
#define DNS_TYPE_HTTPS 65
#define DNS_CLASS_IN   1

typedef struct {
    uint16_t id;
    uint16_t qtype;
    uint16_t qclass;
    char qname[DNS_MAX_NAME_LEN + 1];  // lowercase, no trailing dot; "" for root
    size_t question_end;               // offset just past the first question
} dns_query_t;

typedef enum {
    DNS_PARSE_OK = 0,
    DNS_PARSE_TOO_SHORT,
    DNS_PARSE_NOT_QUERY,   // QR bit set or opcode != QUERY
    DNS_PARSE_NO_QUESTION,
    DNS_PARSE_BAD_NAME,    // malformed label, compression, or too long
} dns_parse_result_t;

// Parse the header and first question of a DNS query.
dns_parse_result_t dns_parse_query(const uint8_t *buf, size_t len, dns_query_t *out);

// Build a "blocked" response for a parsed query:
//   A    -> 0.0.0.0
//   AAAA -> ::
//   other types -> NOERROR with no answers (NODATA)
// Any EDNS/additional records from the query are dropped.
// Returns the response length, or 0 if out_sz is too small.
size_t dns_build_sinkhole_response(const uint8_t *query, const dns_query_t *q,
                                   uint32_t ttl, uint8_t *out, size_t out_sz);

// Captive-portal answer: A -> `ipv4` (network byte order) with TTL 0 so
// clients re-ask once the uplink is back; every other type gets NODATA so
// clients don't try IPv6. Returns the length, or 0 if out_sz is too small.
size_t dns_build_captive_response(const uint8_t *query, const dns_query_t *q,
                                  const uint8_t ipv4[4], uint8_t *out, size_t out_sz);

// NXDOMAIN ("no such name"). Used for opt-out canary domains, where an
// answer of 0.0.0.0 would read as "exists" and keep the feature on.
size_t dns_build_nxdomain_response(const uint8_t *query, const dns_query_t *q,
                                   uint8_t *out, size_t out_sz);

// Shrink an answer that is too big for a UDP reply: keep the header and the
// question, drop all records, set TC ("truncated") so the client knows.
// Returns the new length, or 0 if `resp` is malformed or out_sz too small.
size_t dns_build_truncated_response(const uint8_t *resp, size_t len, uint8_t *out, size_t out_sz);

// Build a SERVFAIL response (used when upstream is unreachable).
size_t dns_build_servfail_response(const uint8_t *query, const dns_query_t *q,
                                   uint8_t *out, size_t out_sz);

#ifdef __cplusplus
}
#endif
