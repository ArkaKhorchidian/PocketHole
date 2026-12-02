// Host-side unit tests for the pocketcore component (no ESP32 needed).
// Run: make -C tests/host

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "auth_core.h"
#define PBKDF2_1234_HEX "c41892d2ceec337a4279f5fad0221e9c160182318f46d81616410f17ac895a36"  // hashlib.pbkdf2_hmac, see test_auth_core
#include "blfile.h"
#include "bloom.h"
#include "bypass.h"
#include "bypass_domains.h"
#include "default_blocklist.h"
#include "devstats.h"
#include "dotframe.h"
#include "mlfeat.h"
#include "manifest.h"
#include "mlfile.h"
#include "sigverify.h"
#include "dns_msg.h"
#include "hashset.h"
#include "webutil.h"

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

static void test_captive(void)
{
    uint8_t buf[512], out[512];
    dns_query_t q;
    const uint8_t ip[4] = {192, 168, 44, 1};

    size_t n = make_query(buf, 7, "captive.apple.com", DNS_TYPE_A, 1);
    CHECK(dns_parse_query(buf, n, &q) == DNS_PARSE_OK);
    size_t r = dns_build_captive_response(buf, &q, ip, out, sizeof(out));
    CHECK(r == q.question_end + 16);
    CHECK(out[7] == 1);
    const uint8_t *rr = out + q.question_end;
    CHECK(rr[3] == DNS_TYPE_A);
    CHECK(rr[6] == 0 && rr[7] == 0 && rr[8] == 0 && rr[9] == 0);  // TTL 0
    CHECK(memcmp(rr + 12, ip, 4) == 0);

    n = make_query(buf, 7, "captive.apple.com", DNS_TYPE_AAAA, 0);
    CHECK(dns_parse_query(buf, n, &q) == DNS_PARSE_OK);
    r = dns_build_captive_response(buf, &q, ip, out, sizeof(out));
    CHECK(r == q.question_end && out[7] == 0);  // NODATA, no IPv6
}

static void test_form(void)
{
    char v[33];
    CHECK(form_get_field("ssid=Home+WiFi&password=p%40ss%26word", "ssid", v, sizeof(v)));
    CHECK(strcmp(v, "Home WiFi") == 0);
    CHECK(form_get_field("ssid=Home+WiFi&password=p%40ss%26word", "password", v, sizeof(v)));
    CHECK(strcmp(v, "p@ss&word") == 0);
    CHECK(form_get_field("xssid=a&ssid=b", "ssid", v, sizeof(v)) && strcmp(v, "b") == 0);
    CHECK(form_get_field("ssid=&password=x", "ssid", v, sizeof(v)) && v[0] == '\0');
    CHECK(form_get_field("password", "password", v, sizeof(v)) && v[0] == '\0');
    CHECK(!form_get_field("a=1", "ssid", v, sizeof(v)));
    CHECK(!form_get_field("ssid=%4", "ssid", v, sizeof(v)));     // truncated escape
    CHECK(!form_get_field("ssid=%zz", "ssid", v, sizeof(v)));    // bad hex
    CHECK(!form_get_field("ssid=a%00b", "ssid", v, sizeof(v)));  // embedded NUL
    CHECK(form_get_field("ssid=%C3%A9", "ssid", v, sizeof(v)) && strcmp(v, "\xc3\xa9") == 0);
    char small[4];
    CHECK(!form_get_field("ssid=abcd", "ssid", small, sizeof(small)));
    CHECK(form_get_field("ssid=abc", "ssid", small, sizeof(small)));
}

static void test_json_escape(void)
{
    char out[64];
    const char in[] = "a\"b\\c\n\x01" "d";
    CHECK(json_escape(in, strlen(in), out, sizeof(out)));
    CHECK(strcmp(out, "a\\\"b\\\\c\\n\\u0001d") == 0);
    char tiny[4];
    CHECK(!json_escape("\"\"", 2, tiny, sizeof(tiny)));
    CHECK(strlen(tiny) < sizeof(tiny));
    CHECK(json_escape("ok", 2, tiny, sizeof(tiny)) && strcmp(tiny, "ok") == 0);
}

// Build an image in memory the same way tools/build_blocklist.py does.
static size_t make_image(uint8_t *buf, const uint64_t *h, uint32_t n)
{
    memset(buf, 0, BLFILE_HEADER_SIZE);
    memcpy(buf, "PHBL", 4);
    buf[4] = BLFILE_VERSION;
    buf[6] = BLFILE_HEADER_SIZE;
    memcpy(buf + 8, &n, 4);
    memcpy(buf + BLFILE_HEADER_SIZE, h, n * 8);
    uint32_t crc = blfile_crc32(buf + BLFILE_HEADER_SIZE, n * 8);
    memcpy(buf + 16, &crc, 4);
    return BLFILE_HEADER_SIZE + n * 8;
}

static void test_blfile(void)
{
    CHECK(blfile_crc32((const uint8_t *)"123456789", 9) == 0xCBF43926u);  // standard check value

    static _Alignas(8) uint8_t img[BLFILE_HEADER_SIZE + 3 * 8];
    uint64_t h[3] = {5, 10, 99};
    size_t len = make_image(img, h, 3);
    blfile_info_t info;
    CHECK(blfile_parse(img, len, &info) == BLFILE_OK);
    CHECK(info.count == 3 && info.hashes[2] == 99);

    CHECK(blfile_parse(img, len - 1, &info) == BLFILE_TRUNCATED);
    img[BLFILE_HEADER_SIZE] ^= 1;
    CHECK(blfile_parse(img, len, &info) == BLFILE_BAD_CRC);
    img[BLFILE_HEADER_SIZE] ^= 1;

    uint64_t unsorted[3] = {5, 99, 10};
    make_image(img, unsorted, 3);
    CHECK(blfile_parse(img, len, &info) == BLFILE_NOT_SORTED);
    uint64_t dup[3] = {5, 5, 10};
    make_image(img, dup, 3);
    CHECK(blfile_parse(img, len, &info) == BLFILE_NOT_SORTED);

    uint8_t erased[64];
    memset(erased, 0xFF, sizeof(erased));
    CHECK(blfile_parse(erased, sizeof(erased), &info) == BLFILE_NO_IMAGE);

    make_image(img, h, 0);  // header-only image is valid and empty
    CHECK(blfile_parse(img, BLFILE_HEADER_SIZE, &info) == BLFILE_OK && info.count == 0);
    img[4] = 2;
    CHECK(blfile_parse(img, len, &info) == BLFILE_BAD_VERSION);
}

static uint64_t splitmix(uint64_t *s)
{
    uint64_t z = (*s += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static void test_bloom(void)
{
    // 64 KB filter, 100k items (~5.2 bits/item): theory says ~9-10% FPs.
    const uint32_t n = 100000, nbits = 64 * 1024 * 8;
    uint8_t *bits = malloc(nbits / 8);
    bloom_t b;
    uint8_t k = bloom_optimal_k(nbits, n);
    CHECK(k == 4);
    bloom_init(&b, bits, nbits, k);
    uint64_t seed = 1;
    for (uint32_t i = 0; i < n; i++) bloom_add(&b, splitmix(&seed));
    seed = 1;
    uint32_t missing = 0;
    for (uint32_t i = 0; i < n; i++) missing += !bloom_maybe(&b, splitmix(&seed));
    CHECK(missing == 0);  // no false negatives, ever
    uint32_t fp = 0;
    for (uint32_t i = 0; i < n; i++) fp += bloom_maybe(&b, splitmix(&seed));
    printf("  bloom: 100k items in 64 KB, k=%u, false positives %.2f%%\n", k, 100.0 * fp / n);
    CHECK(fp < n * 12 / 100);

    // A hash set with the filter attached answers exactly like one without.
    const char *list[] = {"doubleclick.net", "ads.example.com"};
    hashset_t set;
    CHECK(hashset_init_from_strings(&set, list, 2));
    bloom_init(&b, bits, 1024, bloom_optimal_k(1024, 2));
    hashset_attach_bloom(&set, &b);
    CHECK(hashset_matches(&set, "x.doubleclick.net"));
    CHECK(hashset_matches(&set, "ads.example.com"));
    CHECK(!hashset_matches(&set, "example.com"));
    hashset_free(&set);
    free(bits);
}

// Load an image produced by tools/build_blocklist.py from the fixtures and
// check the Python and C sides agree on hashing and pruning.
static void test_built_image(const char *path)
{
    FILE *f = fopen(path, "rb");
    CHECK(f != NULL);
    if (!f) return;
    static _Alignas(8) uint8_t img[4096];
    size_t len = fread(img, 1, sizeof(img), f);
    fclose(f);

    blfile_info_t info;
    blfile_result_t r = blfile_parse(img, len, &info);
    CHECK(r == BLFILE_OK);
    if (r != BLFILE_OK) return;
    hashset_t set;
    hashset_init_sorted(&set, info.hashes, info.count);

    // Blocked, from each input format (and their subdomains).
    CHECK(hashset_matches(&set, "tracker.example.net"));
    CHECK(hashset_matches(&set, "deep.sub.tracker.example.net"));
    CHECK(hashset_matches(&set, "ads.example.net"));
    CHECK(hashset_matches(&set, "mixed.case.example.org"));
    CHECK(hashset_matches(&set, "wild.example.com"));
    CHECK(hashset_matches(&set, "x.wild.example.com"));
    CHECK(hashset_matches(&set, "metrics.example.io"));
    CHECK(hashset_matches(&set, "pixel.example.co.uk"));
    // Not blocked: parents, skipped adblock rules, junk, allow-list, exceptions.
    CHECK(!hashset_matches(&set, "example.net"));
    CHECK(!hashset_matches(&set, "cdn.example.com"));
    CHECK(!hashset_matches(&set, "thirdparty.example.com"));
    CHECK(!hashset_matches(&set, "localhost"));
    CHECK(!hashset_matches(&set, "captive.apple.com"));
    CHECK(!hashset_matches(&set, "ads.allowed-parent.com"));
    // Cosmetic rules name the sites they style, not hosts to block.
    CHECK(!hashset_matches(&set, "cosmetic-site.example.org"));
    CHECK(!hashset_matches(&set, "a-site.example.org"));
    CHECK(!hashset_matches(&set, "procedural.example.org"));
    // Six survive: sub.tracker.example.net is pruned (its parent is listed),
    // captive.apple.com and ads.allowed-parent.com are allow-listed. The
    // @@||ok.metrics.example.io^ exception names a *child*, so the parent stays
    // (and still covers it on the device: suffix blocking can't carve holes).
    CHECK(info.count == 6);
}

// ---- bypass protection ----------------------------------------------------

static uint32_t ip4(uint8_t a, uint8_t b, uint8_t c, uint8_t d)
{
    uint8_t x[4] = {a, b, c, d};
    uint32_t v;
    memcpy(&v, x, 4);
    return v;  // network byte order, like in a packet
}

// IPv4 + TCP/UDP header (+ payload) with valid checksums. Returns length.
static size_t make_pkt(uint8_t *p, uint8_t proto, uint32_t src, uint16_t sport,
                       uint32_t dst, uint16_t dport, const char *payload)
{
    size_t plen = payload ? strlen(payload) : 0;
    size_t l4 = proto == 17 ? 8 : 20;
    size_t total = 20 + l4 + plen;
    memset(p, 0, total);
    p[0] = 0x45;
    p[2] = (uint8_t)(total >> 8);
    p[3] = (uint8_t)total;
    p[8] = 64;
    p[9] = proto;
    memcpy(p + 12, &src, 4);
    memcpy(p + 16, &dst, 4);
    uint16_t c = bp_inet_checksum(p, 20);
    p[10] = (uint8_t)(c >> 8);
    p[11] = (uint8_t)c;
    uint8_t *u = p + 20;
    u[0] = (uint8_t)(sport >> 8); u[1] = (uint8_t)sport;
    u[2] = (uint8_t)(dport >> 8); u[3] = (uint8_t)dport;
    if (proto == 17) {
        u[4] = (uint8_t)((8 + plen) >> 8);
        u[5] = (uint8_t)(8 + plen);
        memcpy(u + 8, payload, plen);
        // UDP checksum over pseudo-header + UDP
        uint8_t ph[12 + 8 + 128];
        memcpy(ph, p + 12, 8);
        ph[8] = 0; ph[9] = 17; ph[10] = u[4]; ph[11] = u[5];
        memcpy(ph + 12, u, 8 + plen);
        c = bp_inet_checksum(ph, 12 + 8 + plen);
        if (c == 0) c = 0xFFFF;
        u[6] = (uint8_t)(c >> 8);
        u[7] = (uint8_t)c;
    } else {
        u[12] = 0x50;  // data offset
        u[13] = 0x02;  // SYN
    }
    return total;
}

static int ip_ok(const uint8_t *p)
{
    return bp_inet_checksum(p, 20) == 0;
}

static int udp_ok(const uint8_t *p, size_t total)
{
    uint8_t ph[12 + 8 + 128];
    size_t ul = total - 20;
    memcpy(ph, p + 12, 8);
    ph[8] = 0; ph[9] = 17; ph[10] = (uint8_t)(ul >> 8); ph[11] = (uint8_t)ul;
    memcpy(ph + 12, p + 20, ul);
    return bp_inet_checksum(ph, 12 + ul) == 0;
}

static void test_bypass(void)
{
    const uint32_t ap = ip4(192, 168, 44, 1), tv = ip4(192, 168, 44, 23);
    const uint32_t gdns = ip4(8, 8, 8, 8), web = ip4(93, 184, 216, 34);
    bp_config_t cfg = {.ap_ip = ap, .redirect_dns = true, .block_dns_tcp = true,
                       .block_dot = true, .block_doh_ips = true,
                       .doh = bp_default_doh, .doh_count = bp_default_doh_count};
    bp_conntrack_t ct;
    memset(&ct, 0, sizeof(ct));
    uint8_t p[256];
    size_t n;

    CHECK(bp_cidr_match(bp_default_doh, bp_default_doh_count, gdns));
    CHECK(bp_cidr_match(bp_default_doh, bp_default_doh_count, ip4(94, 140, 14, 59)));  // /24
    CHECK(!bp_cidr_match(bp_default_doh, bp_default_doh_count, web));

    // TV asks 8.8.8.8 directly: redirected to PocketHole, checksums still valid.
    n = make_pkt(p, 17, tv, 40000, gdns, 53, "query-bytes");
    CHECK(bp_ingress(&cfg, &ct, p, n, 1000) == BP_REDIRECTED);
    CHECK(memcmp(p + 16, &ap, 4) == 0);
    CHECK(ip_ok(p) && udp_ok(p, n));

    // PocketHole's reply goes back with 8.8.8.8 as the source.
    n = make_pkt(p, 17, ap, 53, tv, 40000, "answer-bytes!");
    CHECK(bp_egress(&cfg, &ct, p, n, 1100));
    CHECK(memcmp(p + 12, &gdns, 4) == 0);
    CHECK(ip_ok(p) && udp_ok(p, n));
    // ...exactly once: a second reply to the same socket is left alone.
    n = make_pkt(p, 17, ap, 53, tv, 40000, "dup");
    CHECK(!bp_egress(&cfg, &ct, p, n, 1200));

    // Replies to clients that asked PocketHole directly are untouched.
    n = make_pkt(p, 17, tv, 40001, ap, 53, "q");
    CHECK(bp_ingress(&cfg, &ct, p, n, 1300) == BP_PASS);
    n = make_pkt(p, 17, ap, 53, tv, 40001, "a");
    CHECK(!bp_egress(&cfg, &ct, p, n, 1300));

    // Stale entries don't rewrite.
    n = make_pkt(p, 17, tv, 40002, gdns, 53, "q");
    CHECK(bp_ingress(&cfg, &ct, p, n, 5000) == BP_REDIRECTED);
    n = make_pkt(p, 17, ap, 53, tv, 40002, "a");
    CHECK(!bp_egress(&cfg, &ct, p, n, 5000 + BP_CONNTRACK_TTL_MS + 1));

    // A UDP checksum of 0 ("none") stays 0.
    n = make_pkt(p, 17, tv, 40003, gdns, 53, "q");
    p[26] = p[27] = 0;
    CHECK(bp_ingress(&cfg, &ct, p, n, 6000) == BP_REDIRECTED);
    CHECK(p[26] == 0 && p[27] == 0 && ip_ok(p));

    // More clients than table slots: newest still works (oldest evicted).
    for (int i = 0; i < BP_CONNTRACK_SIZE + 5; i++) {
        n = make_pkt(p, 17, tv, (uint16_t)(50000 + i), gdns, 53, "q");
        bp_ingress(&cfg, &ct, p, n, (uint32_t)(7000 + i));
    }
    n = make_pkt(p, 17, ap, 53, tv, (uint16_t)(50000 + BP_CONNTRACK_SIZE + 4), "a");
    CHECK(bp_egress(&cfg, &ct, p, n, 7100));
    n = make_pkt(p, 17, ap, 53, tv, 50000, "a");
    CHECK(!bp_egress(&cfg, &ct, p, n, 7100));

    // Rejections.
    n = make_pkt(p, 6, tv, 40010, gdns, 53, NULL);
    CHECK(bp_ingress(&cfg, &ct, p, n, 8000) == BP_REJECT_DNS_TCP);
    n = make_pkt(p, 6, tv, 40011, web, 853, NULL);
    CHECK(bp_ingress(&cfg, &ct, p, n, 8000) == BP_REJECT_DOT);
    n = make_pkt(p, 17, tv, 40012, web, 853, "quic");
    CHECK(bp_ingress(&cfg, &ct, p, n, 8000) == BP_REJECT_DOT);
    n = make_pkt(p, 6, tv, 40013, ip4(1, 1, 1, 1), 443, NULL);
    CHECK(bp_ingress(&cfg, &ct, p, n, 8000) == BP_REJECT_DOH);
    n = make_pkt(p, 17, tv, 40014, ip4(1, 1, 1, 1), 443, "h3");
    CHECK(bp_ingress(&cfg, &ct, p, n, 8000) == BP_REJECT_DOH);

    // Normal traffic and traffic to PocketHole itself pass.
    n = make_pkt(p, 6, tv, 40020, web, 443, NULL);
    CHECK(bp_ingress(&cfg, &ct, p, n, 8000) == BP_PASS);
    n = make_pkt(p, 6, tv, 40021, ap, 853, NULL);  // Android probing us for DoT
    CHECK(bp_ingress(&cfg, &ct, p, n, 8000) == BP_PASS);
    n = make_pkt(p, 6, tv, 40022, web, 80, NULL);
    CHECK(bp_ingress(&cfg, &ct, p, n, 8000) == BP_PASS);

    // Non-first fragments and truncated headers are never touched.
    n = make_pkt(p, 17, tv, 40030, gdns, 53, "q");
    p[7] = 0x10;  // fragment offset != 0
    CHECK(bp_ingress(&cfg, &ct, p, n, 9000) == BP_PASS);
    n = make_pkt(p, 17, tv, 40031, gdns, 53, "q");
    CHECK(bp_ingress(&cfg, &ct, p, 24, 9000) == BP_PASS);

    // Each rule can be switched off.
    bp_config_t off = cfg;
    off.redirect_dns = off.block_dns_tcp = off.block_dot = off.block_doh_ips = false;
    n = make_pkt(p, 17, tv, 40040, gdns, 53, "q");
    CHECK(bp_ingress(&off, &ct, p, n, 9000) == BP_PASS);
    n = make_pkt(p, 6, tv, 40041, web, 853, NULL);
    CHECK(bp_ingress(&off, &ct, p, n, 9000) == BP_PASS);
    n = make_pkt(p, 6, tv, 40042, gdns, 443, NULL);
    CHECK(bp_ingress(&off, &ct, p, n, 9000) == BP_PASS);
}

static void test_bypass_dns(void)
{
    uint8_t buf[512], out[512];
    dns_query_t q;
    size_t n = make_query(buf, 9, "use-application-dns.net", DNS_TYPE_A, 0);
    CHECK(dns_parse_query(buf, n, &q) == DNS_PARSE_OK);
    size_t r = dns_build_nxdomain_response(buf, &q, out, sizeof(out));
    CHECK(r == q.question_end && (out[3] & 0x0F) == 3 && out[7] == 0);

    hashset_t canary, doh;
    CHECK(hashset_init_from_strings(&canary, bypass_canary_domains, bypass_canary_domains_len));
    CHECK(hashset_init_from_strings(&doh, bypass_doh_domains, bypass_doh_domains_len));
    CHECK(hashset_matches(&canary, "use-application-dns.net"));
    CHECK(hashset_matches(&canary, "mask-h2.icloud.com"));
    CHECK(!hashset_matches(&canary, "icloud.com"));
    CHECK(hashset_matches(&doh, "mozilla.cloudflare-dns.com"));
    CHECK(hashset_matches(&doh, "dns.google"));
    CHECK(!hashset_matches(&doh, "google.com"));
    CHECK(!hashset_matches(&doh, "cloudflare.com"));
    hashset_free(&canary);
    hashset_free(&doh);
}

// Compare mlfeat_extract() with tools/ml/features.py on shared vectors, so
// the model sees the same inputs on the device as in training.
static void test_mlfeat_vectors(const char *path)
{
    FILE *f = fopen(path, "r");
    CHECK(f != NULL);
    if (!f) return;
    char line[2048];
    uint32_t buckets = 0;
    int cases = 0;
    static float v[4096 + MLFEAT_NUMERIC];
    while (fgets(line, sizeof(line), f)) {
        if (line[0] == '#') {
            const char *b = strstr(line, "buckets=");
            if (b) buckets = (uint32_t)atoi(b + 8);
            continue;
        }
        char *name = strtok(line, "|");
        char *slots = strtok(NULL, "|");
        char *nums = strtok(NULL, "|\n");
        if (!name || !slots || !nums || !buckets) continue;
        int set = mlfeat_extract(name, buckets, v);
        int expected = 0;
        for (char *t = strtok(slots, " "); t; t = strtok(NULL, " ")) {
            int slot = atoi(t);
            expected++;
            if (v[slot] != 1.0f) {
                fprintf(stderr, "  %s: slot %d missing\n", name, slot);
                failures++;
            }
        }
        CHECK(set == expected);  // and nothing extra set
        int i = 0;
        for (char *t = strtok(nums, " "); t && i < MLFEAT_NUMERIC; t = strtok(NULL, " "), i++) {
            float want = strtof(t, NULL);
            if (fabsf(v[buckets + i] - want) > 1e-5f) {
                fprintf(stderr, "  %s: numeric[%d] = %f, python %f\n", name, i, v[buckets + i], want);
                failures++;
            }
        }
        CHECK(i == MLFEAT_NUMERIC);
        cases++;
    }
    fclose(f);
    CHECK(cases >= 10);
}

static void test_mlfile(void)
{
    static _Alignas(16) uint8_t img[MLFILE_HEADER_SIZE + 32];
    const uint8_t blob[32] = "TFL3-not-really-a-model-but-ok.";
    uint32_t v;
    float f;
    memset(img, 0, sizeof(img));
    memcpy(img, "PHML", 4);
    img[4] = 1;
    img[6] = MLFILE_HEADER_SIZE;
    v = MLFEAT_VERSION; memcpy(img + 8, &v, 4);
    v = 4096;           memcpy(img + 12, &v, 4);
    v = sizeof(blob);   memcpy(img + 16, &v, 4);
    v = blfile_crc32(blob, sizeof(blob)); memcpy(img + 20, &v, 4);
    f = 5.8f;           memcpy(img + 24, &f, 4);  // flag logit
    f = 8.5f;           memcpy(img + 28, &f, 4);  // block logit
    f = 0.62f;          memcpy(img + 40, &f, 4);
    memcpy(img + MLFILE_HEADER_SIZE, blob, sizeof(blob));

    mlfile_info_t info;
    CHECK(mlfile_parse(img, sizeof(img), &info) == MLFILE_OK);
    CHECK(info.buckets == 4096 && info.tflite_len == sizeof(blob));
    CHECK(info.flag_logit > 5.79f && info.block_logit > 8.49f && info.guard_count == 0);
    CHECK(info.test_recall > 0.61f && info.test_recall < 0.63f);
    CHECK(((uintptr_t)info.tflite & 15) == 0);  // TFLM wants 16-byte alignment

    CHECK(mlfile_parse(img, sizeof(img) - 1, &info) == MLFILE_TRUNCATED);
    img[MLFILE_HEADER_SIZE + 3] ^= 1;
    CHECK(mlfile_parse(img, sizeof(img), &info) == MLFILE_BAD_CRC);
    img[MLFILE_HEADER_SIZE + 3] ^= 1;
    v = MLFEAT_VERSION + 1; memcpy(img + 8, &v, 4);
    CHECK(mlfile_parse(img, sizeof(img), &info) == MLFILE_FEATURE_MISMATCH);
    v = MLFEAT_VERSION; memcpy(img + 8, &v, 4);
    f = 9.0f; memcpy(img + 24, &f, 4);  // flag above block
    CHECK(mlfile_parse(img, sizeof(img), &info) == MLFILE_BAD_PARAMS);
    v = 1; memcpy(img + 52, &v, 4);     // guard pointing into the model
    v = 64; memcpy(img + 48, &v, 4);
    CHECK(mlfile_parse(img, sizeof(img), &info) == MLFILE_BAD_GUARD);
    v = 0xFFFFFF00u; memcpy(img + 48, &v, 4);  // guard past the end
    CHECK(mlfile_parse(img, sizeof(img), &info) == MLFILE_TRUNCATED);
    CHECK(mlfile_parse((const uint8_t *)"no model\n", 9, &info) == MLFILE_NO_IMAGE);
}

// The trained model shipped in firmware/model/model.bin must parse, and its
// popular-site guard must cover big sites but not ad networks.
static void test_real_model(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        printf("  (no %s, skipping)\n", path);
        return;
    }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *img = aligned_alloc(16, ((size_t)n + 15) & ~(size_t)15);
    CHECK(fread(img, 1, (size_t)n, f) == (size_t)n);
    fclose(f);

    mlfile_info_t info;
    mlfile_result_t r = mlfile_parse(img, (size_t)n, &info);
    CHECK(r == MLFILE_OK);
    if (r == MLFILE_OK) {
        hashset_t guard;
        hashset_init_sorted(&guard, info.guard, info.guard_count);
        CHECK(info.guard_count > 10000);
        CHECK(hashset_matches(&guard, "www.google.com"));
        CHECK(hashset_matches(&guard, "steamcommunity.com"));
        CHECK(!hashset_matches(&guard, "doubleclick.net"));
        CHECK(!hashset_matches(&guard, "x7k2q9zp-not-popular.example-adtech.com"));
        CHECK(info.block_logit >= info.flag_logit);
        printf("  model: %u KB, %u buckets, %u guard sites, flag p>=%.4f, block p>=%.4f\n",
               (unsigned)(info.tflite_len / 1024), (unsigned)info.buckets,
               (unsigned)info.guard_count, 1.0 / (1.0 + exp(-info.flag_logit)),
               1.0 / (1.0 + exp(-info.block_logit)));
    }
    free(img);
}

static void test_domain_normalize(void)
{
    char d[64];
    CHECK(domain_normalize("Ads.Example.com", d, sizeof(d)) && strcmp(d, "ads.example.com") == 0);
    CHECK(domain_normalize("https://www.Example.com:8443/path?q=1", d, sizeof(d)) &&
          strcmp(d, "www.example.com") == 0);
    CHECK(domain_normalize("*.example.com.", d, sizeof(d)) && strcmp(d, "example.com") == 0);
    CHECK(domain_normalize("  example.co.uk\n", d, sizeof(d)) && strcmp(d, "example.co.uk") == 0);
    CHECK(!domain_normalize("localhost", d, sizeof(d)));
    CHECK(!domain_normalize("a..b", d, sizeof(d)));
    CHECK(!domain_normalize(".example.com", d, sizeof(d)));
    CHECK(!domain_normalize("exa mple.com", d, sizeof(d)) || strcmp(d, "exa") != 0);
    CHECK(!domain_normalize("<script>.com", d, sizeof(d)));
    CHECK(!domain_normalize("", d, sizeof(d)));
    char tiny[8];
    CHECK(!domain_normalize("example.com", tiny, sizeof(tiny)));
}

static void test_devstats(void)
{
    static devstats_t s;
    devstats_init(&s);
    const uint32_t phone = ip4(192, 168, 44, 10), tv = ip4(192, 168, 44, 11);

    for (int i = 0; i < 5; i++) devstats_record(&s, phone, NULL, 100);
    for (int i = 0; i < 3; i++) devstats_record(&s, phone, "ads.example.com", 101);
    devstats_record(&s, phone, "pixel.example.net", 102);
    for (int i = 0; i < 4; i++) devstats_record(&s, tv, "ads.example.com", 103);

    const devstats_device_t *p = devstats_find(&s, phone);
    CHECK(p && p->queries == 9 && p->blocked == 4 && p->last_seen_s == 102);
    devstats_top_t top[DEVSTATS_DEVICE_TOP];
    memcpy(top, p->top, sizeof(top));
    CHECK(devstats_sort_top(top, DEVSTATS_DEVICE_TOP) == 2);
    CHECK(strcmp(top[0].name, "ads.example.com") == 0 && top[0].count == 3);

    devstats_top_t g[DEVSTATS_GLOBAL_TOP];
    memcpy(g, s.global, sizeof(g));
    CHECK(devstats_sort_top(g, DEVSTATS_GLOBAL_TOP) == 2);
    CHECK(strcmp(g[0].name, "ads.example.com") == 0 && g[0].count == 7);
    CHECK(!devstats_find(&s, ip4(192, 168, 44, 99)));

    // Space-Saving: a heavy hitter survives a flood of one-off names.
    devstats_init(&s);
    char name[32];
    for (int i = 0; i < 500; i++) {
        snprintf(name, sizeof(name), "rare%d.example", i);
        devstats_record(&s, phone, name, 200);
        if (i % 3 == 0) devstats_record(&s, phone, "heavy.tracker.com", 200);
    }
    memcpy(top, devstats_find(&s, phone)->top, sizeof(top));
    devstats_sort_top(top, DEVSTATS_DEVICE_TOP);
    CHECK(strcmp(top[0].name, "heavy.tracker.com") == 0 && top[0].count >= 167);

    // Full table: the least recently seen device is evicted.
    devstats_init(&s);
    for (uint8_t i = 0; i < DEVSTATS_MAX_DEVICES; i++) {
        devstats_record(&s, ip4(10, 0, 0, i), NULL, 1000u + i);
    }
    devstats_record(&s, ip4(10, 0, 0, 0), NULL, 2000);   // refresh the first
    devstats_record(&s, ip4(10, 0, 0, 200), NULL, 2001); // newcomer
    CHECK(devstats_find(&s, ip4(10, 0, 0, 0)) != NULL);
    CHECK(devstats_find(&s, ip4(10, 0, 0, 1)) == NULL);  // oldest went
    CHECK(devstats_find(&s, ip4(10, 0, 0, 200)) != NULL);

    // Long names are truncated, not overflowed.
    char longname[200];
    memset(longname, 'a', sizeof(longname) - 1);
    longname[sizeof(longname) - 1] = '\0';
    devstats_record(&s, phone, longname, 3000);
    CHECK(strlen(devstats_find(&s, phone)->top[0].name) == DEVSTATS_NAME_LEN - 1);
}

static void test_manifest_parse(void)
{
    const char *good =
        "pockethole-manifest 1\n"
        "seq 42\n"
        "issued 1796200000\n"
        "future-thing whatever\n"
        "blocklist 2026120201 1197472 "
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff "
        "https://example.com/blocklist-2026120201.bin\r\n"
        "firmware 0.8.0 1490000 "
        "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100 "
        "https://example.com/firmware-0.8.0.bin\n";
    manifest_t m;
    CHECK(manifest_parse(good, strlen(good), &m));
    CHECK(m.seq == 42 && m.issued == 1796200000u);
    CHECK(m.blocklist.present && m.blocklist.serial == 2026120201u && m.blocklist.size == 1197472);
    CHECK(m.blocklist.sha256[0] == 0x00 && m.blocklist.sha256[31] == 0xff);
    CHECK(strcmp(m.blocklist.url, "https://example.com/blocklist-2026120201.bin") == 0);
    CHECK(!m.model.present);
    CHECK(m.firmware.present && strcmp(m.firmware.version, "0.8.0") == 0);

    const char *bad[] = {
        "pockethole-manifest 2\nseq 1\n",                       // unknown format
        "pockethole-manifest 1\n",                              // no seq
        "pockethole-manifest 1\nseq -1\n",
        "pockethole-manifest 1\nseq 1\nblocklist 1 10 abc https://x\n",            // short sha
        "pockethole-manifest 1\nseq 1\nmodel x 10 "
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff https://x\n",  // serial
        "pockethole-manifest 1\nseq 1\nmodel 1 0 "
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff https://x\n",  // size 0
        "pockethole-manifest 1\nseq 1\nmodel 1 10 "
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff https://x extra\n",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        CHECK(!manifest_parse(bad[i], strlen(bad[i]), &m));
    }

    CHECK(manifest_version_compare("0.10.1", "0.9.7") > 0);
    CHECK(manifest_version_compare("v0.8.0", "0.8.0") == 0);
    CHECK(manifest_version_compare("0.8", "0.8.1") < 0);
    CHECK(manifest_version_compare("1.0.0", "0.99.99") > 0);
}

static uint8_t *read_file(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = malloc((size_t)n + 1);
    *len = fread(buf, 1, (size_t)n, f);
    buf[*len] = 0;
    fclose(f);
    return buf;
}

// Manifest signed by tools/publish/make_manifest.py; verified with mbedTLS
// exactly as on the device.
static void test_signed_manifest(const char *dir)
{
    char path[256];
    size_t flen, plen, mlen, slen;
    uint8_t sig[80];
    snprintf(path, sizeof(path), "%s/manifest.txt", dir);
    uint8_t *msg = read_file(path, &flen);
    snprintf(path, sizeof(path), "%s/test_pub.pem", dir);
    uint8_t *pub = read_file(path, &plen);
    CHECK(msg && pub);
    if (!msg || !pub) return;

    CHECK(manifest_split_signature((const char *)msg, flen, &mlen, sig, sizeof(sig), &slen));
    CHECK(slen >= 64 && slen <= 72 && mlen < flen);
    CHECK(sig_verify_p256((const char *)pub, msg, mlen, sig, slen));
    manifest_t m;
    CHECK(manifest_parse((const char *)msg, mlen, &m));
    CHECK(m.seq == 7 && m.blocklist.serial == 2026120201u && m.model.present && !m.firmware.present);

    msg[mlen - 2] ^= 1;  // any change to the text breaks the signature
    CHECK(!sig_verify_p256((const char *)pub, msg, mlen, sig, slen));
    msg[mlen - 2] ^= 1;
    sig[slen / 2] ^= 1;
    CHECK(!sig_verify_p256((const char *)pub, msg, mlen, sig, slen));
    sig[slen / 2] ^= 1;
    const char *other =
        "-----BEGIN PUBLIC KEY-----\n"
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEXR2k6vdEQ2lPvVjQi6bt0qG3n8pq\n"
        "1j1mK2m4xS2y1n7qyxYV7dZ0m9y5pQ5S4ZfS0kGkGQqVwJr6b4dV6ShPnA==\n"
        "-----END PUBLIC KEY-----\n";
    CHECK(!sig_verify_p256(other, msg, mlen, sig, slen));  // wrong / garbage key
    // No / broken signature line.
    const char *unsigned_m = "pockethole-manifest 1\nseq 1\n";
    CHECK(!manifest_split_signature(unsigned_m, strlen(unsigned_m), &mlen, sig, sizeof(sig), &slen));
    const char *bad_hex = "pockethole-manifest 1\nseq 1\nsig 30zz\n";
    CHECK(!manifest_split_signature(bad_hex, strlen(bad_hex), &mlen, sig, sizeof(sig), &slen));
    free(msg);
    free(pub);
}

typedef struct {
    int count;
    size_t lens[8], full[8];
    uint8_t first[8];
} dot_seen_t;

static void dot_collect(const uint8_t *msg, size_t len, size_t full_len, void *ctx)
{
    dot_seen_t *s = ctx;
    if (s->count < 8) {
        s->lens[s->count] = len;
        s->full[s->count] = full_len;
        s->first[s->count] = msg[0];
    }
    s->count++;
}

static void test_dotframe(void)
{
    uint8_t a[300], b[40], stream[400];
    memset(a, 0xAA, sizeof(a));
    memset(b, 0xBB, sizeof(b));
    size_t n1 = dot_frame(a, sizeof(a), stream, sizeof(stream));
    size_t n2 = dot_frame(b, sizeof(b), stream + n1, sizeof(stream) - n1);
    CHECK(n1 == 302 && n2 == 42 && stream[0] == 0x01 && stream[1] == 0x2C);
    CHECK(dot_frame(a, sizeof(a), stream, 100) == 0);  // too small

    // Every split point: one byte at a time, two messages back to back.
    static dot_reader_t r;
    dot_seen_t seen = {0};
    dot_reader_init(&r);
    for (size_t i = 0; i < n1 + n2; i++) {
        CHECK(dot_reader_feed(&r, stream + i, 1, dot_collect, &seen));
    }
    CHECK(seen.count == 2 && seen.lens[0] == 300 && seen.lens[1] == 40);
    CHECK(seen.first[0] == 0xAA && seen.first[1] == 0xBB);

    // All at once.
    memset(&seen, 0, sizeof(seen));
    dot_reader_init(&r);
    CHECK(dot_reader_feed(&r, stream, n1 + n2, dot_collect, &seen) && seen.count == 2);

    // A zero length is a protocol error.
    const uint8_t zero[] = {0, 0};
    dot_reader_init(&r);
    CHECK(!dot_reader_feed(&r, zero, 2, dot_collect, &seen));

    // An answer bigger than DOT_MSG_MAX keeps its first DOT_MSG_MAX bytes and
    // the stream carries on with the next message.
    enum { BIG = DOT_MSG_MAX + 3000 };
    static uint8_t big[BIG + 2 + 42];
    static uint8_t bigmsg[BIG];
    memset(bigmsg, 0xCC, sizeof(bigmsg));
    size_t bn = dot_frame(bigmsg, sizeof(bigmsg), big, sizeof(big));
    bn += dot_frame(b, sizeof(b), big + bn, sizeof(big) - bn);
    memset(&seen, 0, sizeof(seen));
    dot_reader_init(&r);
    for (size_t off = 0; off < bn; off += 700) {  // in TLS-record-ish chunks
        size_t n = bn - off < 700 ? bn - off : 700;
        CHECK(dot_reader_feed(&r, big + off, n, dot_collect, &seen));
    }
    CHECK(seen.count == 2);
    CHECK(seen.lens[0] == DOT_MSG_MAX && seen.full[0] == BIG && seen.first[0] == 0xCC);

    // A real 5148-byte answer (microsoft.com TXT) now fits whole.
    static uint8_t mid[5148 + 2];
    memset(bigmsg, 0xDD, 5148);
    size_t mn = dot_frame(bigmsg, 5148, mid, sizeof(mid));
    dot_seen_t seen2 = {0};
    dot_reader_init(&r);
    CHECK(dot_reader_feed(&r, mid, mn, dot_collect, &seen2));
    CHECK(seen2.count == 1 && seen2.lens[0] == 5148 && seen2.full[0] == 5148);
    CHECK(seen.lens[1] == 40 && seen.full[1] == 40 && seen.first[1] == 0xBB);

    // Truncating an oversized answer keeps header + question, sets TC.
    uint8_t q[512], resp[600], out[600];
    dns_query_t dq;
    size_t qn = make_query(q, 0x4242, "big.example.com", DNS_TYPE_A, 0);
    CHECK(dns_parse_query(q, qn, &dq) == DNS_PARSE_OK);
    memcpy(resp, q, qn);
    resp[2] |= 0x80;          // QR
    resp[7] = 30;             // ANCOUNT 30 (records follow)
    memset(resp + qn, 0x11, 400);
    size_t tn = dns_build_truncated_response(resp, qn + 400, out, sizeof(out));
    CHECK(tn == dq.question_end);
    CHECK((out[2] & 0x02) && (out[2] & 0x80) && out[7] == 0 && out[0] == 0x42);
    CHECK(dns_build_truncated_response(resp, 8, out, sizeof(out)) == 0);
}

static void test_auth_core(void)
{
    CHECK(auth_pin_valid("1234") && auth_pin_valid("12345678"));
    CHECK(!auth_pin_valid("123") && !auth_pin_valid("123456789") && !auth_pin_valid("12a4"));
    CHECK(!auth_pin_valid("") && !auth_pin_valid(NULL) && !auth_pin_valid("12 34"));

    // PBKDF2-HMAC-SHA256 against Python's hashlib.pbkdf2_hmac("sha256",
    // b"1234", bytes(range(16)), 2000).hex()
    uint8_t salt[AUTH_SALT_LEN], h1[AUTH_HASH_LEN], h2[AUTH_HASH_LEN];
    for (int i = 0; i < AUTH_SALT_LEN; i++) salt[i] = (uint8_t)i;
    CHECK(auth_hash_pin("1234", salt, 2000, h1));
    char hex[65];
    for (int i = 0; i < 32; i++) snprintf(hex + 2 * i, 3, "%02x", h1[i]);
    CHECK(strcmp(hex, PBKDF2_1234_HEX) == 0);
    CHECK(auth_hash_pin("1235", salt, 2000, h2) && !auth_ct_equal(h1, h2, 32));
    CHECK(auth_ct_equal(h1, h1, 32));

    char v[40];
    CHECK(auth_cookie_get("a=1; ph_session=deadbeef; b=2", "ph_session", v, sizeof(v)) &&
          strcmp(v, "deadbeef") == 0);
    CHECK(auth_cookie_get("ph_session=x", "ph_session", v, sizeof(v)) && strcmp(v, "x") == 0);
    CHECK(!auth_cookie_get("xph_session=1; other=2", "ph_session", v, sizeof(v)));
    CHECK(!auth_cookie_get(NULL, "ph_session", v, sizeof(v)));
    char tiny[4];
    CHECK(!auth_cookie_get("ph_session=toolongvalue", "ph_session", tiny, sizeof(tiny)));

    // Rate limiting: 4 free mistakes, then growing lockouts, per client.
    static auth_limiter_t l;
    memset(&l, 0, sizeof(l));
    const uint32_t me = 0x0a2ca8c0, other = 0x0b2ca8c0;
    for (int i = 0; i < 4; i++) auth_limiter_fail(&l, me, 100);
    CHECK(auth_limiter_wait(&l, me, 100) == 0);
    auth_limiter_fail(&l, me, 100);
    CHECK(auth_limiter_wait(&l, me, 100) == 30);
    CHECK(auth_limiter_wait(&l, me, 129) == 1 && auth_limiter_wait(&l, me, 130) == 0);
    CHECK(auth_limiter_wait(&l, other, 100) == 0);  // others unaffected
    auth_limiter_fail(&l, me, 130);
    CHECK(auth_limiter_wait(&l, me, 130) == 60);
    auth_limiter_fail(&l, me, 200);
    CHECK(auth_limiter_wait(&l, me, 200) == 300);
    auth_limiter_fail(&l, me, 600);
    CHECK(auth_limiter_wait(&l, me, 600) == 900);
    auth_limiter_success(&l, me);
    CHECK(auth_limiter_wait(&l, me, 600) == 0);
    // Many clients guessing can't flush out a locked one.
    for (int i = 0; i < 5; i++) auth_limiter_fail(&l, me, 1000);
    for (uint32_t ip = 1; ip <= 40; ip++) auth_limiter_fail(&l, ip, 1001);
    CHECK(auth_limiter_wait(&l, me, 1001) > 0);
}

int main(int argc, char **argv)
{
    test_hashset();
    test_default_list();
    test_parse();
    test_sinkhole();
    test_captive();
    test_form();
    test_json_escape();
    test_blfile();
    test_bloom();
    test_bypass();
    test_bypass_dns();
    test_mlfile();
    test_devstats();
    test_domain_normalize();
    test_manifest_parse();
    test_dotframe();
    test_auth_core();
    if (argc > 1) {
        test_built_image(argv[1]);
    }
    if (argc > 2) {
        test_mlfeat_vectors(argv[2]);
    }
    if (argc > 3) {
        test_real_model(argv[3]);
    }
    if (argc > 4) {
        test_signed_manifest(argv[4]);
    }
    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    printf("all host tests passed\n");
    return 0;
}
