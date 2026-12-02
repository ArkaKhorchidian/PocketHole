// DNS-over-TLS (RFC 7858) from PocketHole to its upstream resolver, so the
// network PocketHole joins can't read or tamper with lookups. One persistent
// TLS connection, queries pipelined; answers come back to the DNS proxy on a
// loopback UDP socket (source 127.0.0.1), so its select() loop needs no
// changes.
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

// Start the client; answers are delivered to 127.0.0.1:reply_port.
esp_err_t dot_client_start(uint16_t reply_port);

// Worth sending queries to right now (on, and not backing off).
bool dot_client_usable(void);

// Queue a query (copied). False if it can't be taken: caller falls back.
bool dot_client_send(const uint8_t *msg, size_t len);

void dot_client_get_status(dot_status_t *out);

const char *dot_state_name(dot_state_t s);
