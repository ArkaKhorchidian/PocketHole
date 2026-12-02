// DNS-over-TLS (RFC 7858) from PocketHole to its upstream resolver, so the
// network PocketHole joins can't read or tamper with lookups. One persistent
// TLS connection, queries pipelined. Answers (up to DOT_MSG_MAX, full size)
// wait in a message buffer; a 1-byte datagram from 127.0.0.1 to the DNS
// proxy's upstream socket rings its select() loop to collect them.
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

typedef enum {
    DOT_OFF = 0,     // turned off in menuconfig
    DOT_IDLE,        // ready; connects on the next query
    DOT_CONNECTING,
    DOT_UP,
    DOT_BACKOFF,     // couldn't connect (port 853 blocked?); plain DNS for now
} dot_state_t;

typedef struct {
    dot_state_t state;
    uint32_t connects;
    uint32_t queries;
    uint32_t answers;
    uint32_t failures;       // connection attempts that failed
    uint32_t retry_in_s;     // while in backoff
    char last_error[48];
} dot_status_t;

// Start the client; doorbells are sent to 127.0.0.1:reply_port.
esp_err_t dot_client_start(uint16_t reply_port);

// Worth sending queries to right now (on, and not backing off).
bool dot_client_usable(void);

// Queue a query (copied). False if it can't be taken: caller falls back.
bool dot_client_send(const uint8_t *msg, size_t len);

// Take the next waiting answer (after a doorbell). Returns its length, 0 if none.
size_t dot_client_take_answer(uint8_t *buf, size_t buf_sz);

void dot_client_get_status(dot_status_t *out);

const char *dot_state_name(dot_state_t s);
