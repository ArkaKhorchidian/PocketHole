#include "dns_msg.h"

#include <string.h>

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

static void wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

dns_parse_result_t dns_parse_query(const uint8_t *buf, size_t len, dns_query_t *out)
{
    if (len < DNS_HEADER_LEN) {
        return DNS_PARSE_TOO_SHORT;
    }
    uint16_t flags = rd16(buf + 2);
    if ((flags & 0x8000) || ((flags >> 11) & 0x0F) != 0) {
        return DNS_PARSE_NOT_QUERY;
    }
    if (rd16(buf + 4) == 0) {
        return DNS_PARSE_NO_QUESTION;
    }

    out->id = rd16(buf);
    size_t pos = DNS_HEADER_LEN;
    size_t name_len = 0;

    for (;;) {
        if (pos >= len) {
            return DNS_PARSE_TOO_SHORT;
        }
        uint8_t lab = buf[pos++];
        if (lab == 0) {
            break;
        }
        if (lab & 0xC0) {
            // Compression pointers never appear in a well-formed question.
            return DNS_PARSE_BAD_NAME;
        }
        if (pos + lab > len) {
            return DNS_PARSE_TOO_SHORT;
        }
        size_t need = name_len + (name_len ? 1 : 0) + lab;
        if (need > DNS_MAX_NAME_LEN) {
            return DNS_PARSE_BAD_NAME;
        }
        if (name_len) {
            out->qname[name_len++] = '.';
        }
        for (uint8_t i = 0; i < lab; i++) {
            char c = (char)buf[pos + i];
            if (c >= 'A' && c <= 'Z') {
                c = (char)(c - 'A' + 'a');
            }
            if (c == '\0' || c == '.') {
                return DNS_PARSE_BAD_NAME;
            }
            out->qname[name_len++] = c;
        }
        pos += lab;
    }
    out->qname[name_len] = '\0';

    if (pos + 4 > len) {
        return DNS_PARSE_TOO_SHORT;
    }
    out->qtype = rd16(buf + pos);
    out->qclass = rd16(buf + pos + 2);
    out->question_end = pos + 4;
    return DNS_PARSE_OK;
}

// Copy header + question, set response flags, zero all counts except QD.
static size_t write_response_head(const uint8_t *query, const dns_query_t *q,
                                  uint8_t rcode, uint8_t *out, size_t out_sz)
{
    if (out_sz < q->question_end) {
        return 0;
    }
    memcpy(out, query, q->question_end);
    uint16_t qflags = rd16(query + 2);
    uint16_t rd = qflags & 0x0100;
    // QR=1, opcode=0, AA=0, TC=0, RD=copied, RA=1, rcode.
    wr16(out + 2, (uint16_t)(0x8000 | rd | 0x0080 | (rcode & 0x0F)));
    wr16(out + 4, 1);  // QDCOUNT
    wr16(out + 6, 0);  // ANCOUNT
    wr16(out + 8, 0);  // NSCOUNT
    wr16(out + 10, 0); // ARCOUNT
    return q->question_end;
}

// Append one answer RR (name = pointer to the question) if the query's type
// matches `rtype`; otherwise leave a NODATA response.
static size_t build_answer(const uint8_t *query, const dns_query_t *q, uint16_t rtype,
                           const uint8_t *rdata, uint16_t rdlen, uint32_t ttl,
                           uint8_t *out, size_t out_sz)
{
    size_t pos = write_response_head(query, q, 0, out, out_sz);
    if (pos == 0) {
        return 0;
    }
    if (q->qclass != DNS_CLASS_IN || q->qtype != rtype) {
        return pos;  // NODATA
    }
    size_t rr_len = 2 + 2 + 2 + 4 + 2 + rdlen;
    if (pos + rr_len > out_sz) {
        return 0;
    }
    uint8_t *rr = out + pos;
    wr16(rr, 0xC000 | DNS_HEADER_LEN);  // name: pointer to the question
    wr16(rr + 2, rtype);
    wr16(rr + 4, DNS_CLASS_IN);
    wr32(rr + 6, ttl);
    wr16(rr + 10, rdlen);
    memcpy(rr + 12, rdata, rdlen);
    wr16(out + 6, 1);                   // ANCOUNT
    return pos + rr_len;
}

size_t dns_build_sinkhole_response(const uint8_t *query, const dns_query_t *q,
                                   uint32_t ttl, uint8_t *out, size_t out_sz)
{
    static const uint8_t zeros[16] = {0};
    uint16_t rtype = q->qtype == DNS_TYPE_AAAA ? DNS_TYPE_AAAA : DNS_TYPE_A;
    return build_answer(query, q, rtype, zeros, rtype == DNS_TYPE_AAAA ? 16 : 4,
                        ttl, out, out_sz);
}

size_t dns_build_captive_response(const uint8_t *query, const dns_query_t *q,
                                  const uint8_t ipv4[4], uint8_t *out, size_t out_sz)
{
    return build_answer(query, q, DNS_TYPE_A, ipv4, 4, 0, out, out_sz);
}

size_t dns_build_nxdomain_response(const uint8_t *query, const dns_query_t *q,
                                   uint8_t *out, size_t out_sz)
{
    return write_response_head(query, q, 3, out, out_sz);
}

size_t dns_build_truncated_response(const uint8_t *resp, size_t len, uint8_t *out, size_t out_sz)
{
    if (len < DNS_HEADER_LEN || rd16(resp + 4) != 1) {
        return 0;
    }
    size_t pos = DNS_HEADER_LEN;
    for (;;) {  // skip the question name (never compressed)
        if (pos >= len) {
            return 0;
        }
        uint8_t lab = resp[pos++];
        if (lab == 0) {
            break;
        }
        if ((lab & 0xC0) || pos + lab > len) {
            return 0;
        }
        pos += lab;
    }
    pos += 4;  // type + class
    if (pos > len || pos > out_sz) {
        return 0;
    }
    memcpy(out, resp, pos);
    out[2] |= 0x02;    // TC
    wr16(out + 6, 0);  // ANCOUNT
    wr16(out + 8, 0);  // NSCOUNT
    wr16(out + 10, 0); // ARCOUNT
    return pos;
}

size_t dns_build_servfail_response(const uint8_t *query, const dns_query_t *q,
                                   uint8_t *out, size_t out_sz)
{
    return write_response_head(query, q, 2, out, out_sz);
}
