#include "dotframe.h"

#include <string.h>

void dot_reader_init(dot_reader_t *r)
{
    r->have = 0;
    r->msg_len = 0;
}

bool dot_reader_feed(dot_reader_t *r, const uint8_t *data, size_t len, dot_msg_cb cb, void *ctx)
{
    while (len) {
        if (r->have < 2) {  // length prefix
            r->buf[r->have++] = *data++;
            len--;
            if (r->have == 2) {
                r->msg_len = ((size_t)r->buf[0] << 8) | r->buf[1];
                if (r->msg_len == 0) {
                    return false;
                }
            }
            continue;
        }
        size_t got = r->have - 2, want = r->msg_len - got;
        size_t take = want < len ? want : len;
        if (got < DOT_MSG_MAX) {  // keep up to DOT_MSG_MAX bytes, skip the rest
            size_t keep = DOT_MSG_MAX - got < take ? DOT_MSG_MAX - got : take;
            memcpy(r->buf + r->have, data, keep);
        }
        r->have += take;
        data += take;
        len -= take;
        if (r->have - 2 == r->msg_len) {
            size_t kept = r->msg_len < DOT_MSG_MAX ? r->msg_len : DOT_MSG_MAX;
            cb(r->buf + 2, kept, r->msg_len, ctx);
            r->have = 0;
            r->msg_len = 0;
        }
    }
    return true;
}

size_t dot_frame(const uint8_t *msg, size_t len, uint8_t *out, size_t out_sz)
{
    if (len == 0 || len > 0xFFFF || len + 2 > out_sz) {
        return 0;
    }
    out[0] = (uint8_t)(len >> 8);
    out[1] = (uint8_t)len;
    memcpy(out + 2, msg, len);
    return len + 2;
}
