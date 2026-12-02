// Host-side unit tests for the pocketcore component (no ESP32 needed).
// Run: make -C tests/host

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "blfile.h"
#include "bloom.h"
#include "default_blocklist.h"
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
    if (argc > 1) {
        test_built_image(argv[1]);
    }
    if (failures) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return 1;
    }
    printf("all host tests passed\n");
    return 0;
}
