// DNS over a stream (TCP / TLS, RFC 7858 / RFC 1035 4.2.2): every message
// is preceded by a 2-byte big-endian length. TLS reads can split a message
// or carry several; dot_reader reassembles them. Plain C, host-testable.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DOT_MSG_MAX 16384  // bytes kept per message; bigger ones are cut (see below)

// `len` bytes of the message are in `msg`; `full_len` is its real size. When
// full_len > len the message was bigger than DOT_MSG_MAX and only its start
// was kept (enough for the header and question, i.e. to answer "truncated").
typedef void (*dot_msg_cb)(const uint8_t *msg, size_t len, size_t full_len, void *ctx);

typedef struct {
    uint8_t buf[DOT_MSG_MAX + 2];
    size_t have;      // bytes of the current frame received (length prefix included)
    size_t msg_len;   // current message length, once known
} dot_reader_t;

void dot_reader_init(dot_reader_t *r);

// Feed received bytes; `cb` runs once per complete message. Returns false
// on a protocol error (zero length): drop the connection.
bool dot_reader_feed(dot_reader_t *r, const uint8_t *data, size_t len, dot_msg_cb cb, void *ctx);

// Prefix `msg` with its length into `out`. Returns bytes written, 0 if too big.
size_t dot_frame(const uint8_t *msg, size_t len, uint8_t *out, size_t out_sz);

#ifdef __cplusplus
}
#endif
