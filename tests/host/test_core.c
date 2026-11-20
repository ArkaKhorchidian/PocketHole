// Host-side unit tests for the pocketcore component (no ESP32 needed).
// Run: make -C tests/host

#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "default_blocklist.h"
#include "dns_msg.h"
#include "hashset.h"

static int failures;
#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++;                                                 \
        }                                                               \
    } while (0)

// Build a standard query for `name` with the given type; returns length.
static size_t make_query(uint8_t *buf, uint16_t id, const char *name, uint16_t qtype, int with_edns)
{
    size_t p = 0;
    buf[p++] = id >> 8; buf[p++] = id & 0xff;
    buf[p++] = 0x01; buf[p++] = 0x00;          // RD
    buf[p++] = 0; buf[p++] = 1;                // QDCOUNT
    buf[p++] = 0; buf[p++] = 0;
    buf[p++] = 0; buf[p++] = 0;
    buf[p++] = 0; buf[p++] = with_edns ? 1 : 0;
    const char *s = name;
    while (*s) {
        const char *dot = strchr(s, '.');
        size_t n = dot ? (size_t)(dot - s) : strlen(s);
        buf[p++] = (uint8_t)n;
        memcpy(buf + p, s, n);
        p += n;
        s += n;
        if (*s == '.') s++;
    }
    buf[p++] = 0;
    buf[p++] = qtype >> 8; buf[p++] = qtype & 0xff;
    buf[p++] = 0; buf[p++] = 1;                // IN
    if (with_edns) {
        const uint8_t opt[] = {0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0};
        memcpy(buf + p, opt, sizeof(opt));
        p += sizeof(opt);
    }
    return p;
}

static void test_hashset(void)
{
    hashset_t set;
    const char *list[] = {"doubleclick.net", "ads.example.com", "doubleclick.net"};
    CHECK(hashset_init_from_strings(&set, list, 3));
    CHECK(set.count == 2);  // duplicate removed

    CHECK(hashset_matches(&set, "doubleclick.net"));
    CHECK(hashset_matches(&set, "ad.doubleclick.net"));
    CHECK(hashset_matches(&set, "a.b.c.doubleclick.net"));
    CHECK(hashset_matches(&set, "DoubleClick.NET"));
    CHECK(!hashset_matches(&set, "notdoubleclick.net"));
    CHECK(!hashset_matches(&set, "net"));
    CHECK(hashset_matches(&set, "x.ads.example.com"));
    CHECK(!hashset_matches(&set, "example.com"));
    CHECK(!hashset_matches(&set, ""));
    CHECK(hashset_contains_exact(&set, "doubleclick.net"));
    CHECK(!hashset_contains_exact(&set, "ad.doubleclick.net"));
    hashset_free(&set);

    hashset_t empty;
    hashset_init_sorted(&empty, NULL, 0);
    CHECK(!hashset_matches(&empty, "doubleclick.net"));
}

static void test_default_list(void)
{
    hashset_t set;
    CHECK(hashset_init_from_strings(&set, pockethole_default_blocklist,
                                    pockethole_default_blocklist_len));
    CHECK(set.count == pockethole_default_blocklist_len);  // no duplicates
    CHECK(hashset_matches(&set, "securepubads.g.doubleclick.net"));
    CHECK(!hashset_matches(&set, "en.wikipedia.org"));
    CHECK(!hashset_matches(&set, "google.com"));
    hashset_free(&set);
}

static void test_parse(void)
{
    uint8_t buf[512];
    dns_query_t q;
    size_t n = make_query(buf, 0xBEEF, "Ads.DoubleClick.net", DNS_TYPE_A, 1);
    CHECK(dns_parse_query(buf, n, &q) == DNS_PARSE_OK);
    CHECK(q.id == 0xBEEF);
    CHECK(strcmp(q.qname, "ads.doubleclick.net") == 0);
    CHECK(q.qtype == DNS_TYPE_A);
    CHECK(q.qclass == DNS_CLASS_IN);
    CHECK(q.question_end == n - 11);

    CHECK(dns_parse_query(buf, 5, &q) == DNS_PARSE_TOO_SHORT);
    CHECK(dns_parse_query(buf, 20, &q) == DNS_PARSE_TOO_SHORT);  // truncated name

    uint8_t resp[512];
    memcpy(resp, buf, n);
    resp[2] |= 0x80;  // QR set -> it's a response
    CHECK(dns_parse_query(resp, n, &q) == DNS_PARSE_NOT_QUERY);

    // Compression pointer in the question is rejected.
    uint8_t bad[] = {0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1};
    CHECK(dns_parse_query(bad, sizeof(bad), &q) == DNS_PARSE_BAD_NAME);

    // Root query (".") parses to an empty name.
    uint8_t root[] = {0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1};
    CHECK(dns_parse_query(root, sizeof(root), &q) == DNS_PARSE_OK);
    CHECK(q.qname[0] == '\0');
}

static void test_sinkhole(void)
{
    uint8_t buf[512], out[512];
    dns_query_t q;

    size_t n = make_query(buf, 0x1234, "ads.doubleclick.net", DNS_TYPE_A, 1);
    CHECK(dns_parse_query(buf, n, &q) == DNS_PARSE_OK);
    size_t r = dns_build_sinkhole_response(buf, &q, 60, out, sizeof(out));
    CHECK(r == q.question_end + 16);
    CHECK(out[0] == 0x12 && out[1] == 0x34);
    CHECK(out[2] == 0x81 && out[3] == 0x80);   // QR RD RA, NOERROR
    CHECK(out[7] == 1);                        // ANCOUNT
    CHECK(out[11] == 0);                       // EDNS dropped
    const uint8_t *rr = out + q.question_end;
    CHECK(rr[0] == 0xC0 && rr[1] == 0x0C);
    CHECK(rr[3] == DNS_TYPE_A);
    CHECK(rr[9] == 60);                        // TTL low byte
    CHECK(rr[11] == 4);
    CHECK(rr[12] == 0 && rr[13] == 0 && rr[14] == 0 && rr[15] == 0);

    n = make_query(buf, 1, "ads.doubleclick.net", DNS_TYPE_AAAA, 0);
    CHECK(dns_parse_query(buf, n, &q) == DNS_PARSE_OK);
    r = dns_build_sinkhole_response(buf, &q, 60, out, sizeof(out));
    CHECK(r == q.question_end + 12 + 16);

    n = make_query(buf, 1, "ads.doubleclick.net", DNS_TYPE_HTTPS, 0);
    CHECK(dns_parse_query(buf, n, &q) == DNS_PARSE_OK);
    r = dns_build_sinkhole_response(buf, &q, 60, out, sizeof(out));
    CHECK(r == q.question_end);                // NODATA
    CHECK(out[7] == 0);

    CHECK(dns_build_sinkhole_response(buf, &q, 60, out, 10) == 0);  // too small

    r = dns_build_servfail_response(buf, &q, out, sizeof(out));
    CHECK(r == q.question_end && (out[3] & 0x0F) == 2);
}

int main(void)
{
    test_hashset();
    test_default_list();
    test_parse();
    test_sinkhole();
    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    printf("all host tests passed\n");
    return 0;
}
