// Runs the firmware's real dns_proxy.c on the host, with FreeRTOS/ESP-IDF
// stand-ins (stubs/), against a fake upstream resolver (run.py).
//
//   UPSTREAM_IP=<non-loopback IP of the fake resolver>  DOT=0|1  ./harness
//
// DOT=1 emulates the DNS-over-TLS client the same way the firmware's does it:
// queries go out over TCP (to the fake resolver), full-size answers wait in a
// queue, and a 1-byte doorbell from 127.0.0.1 tells the proxy to collect them.

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "classifier.h"
#include "dns_proxy.h"
#include "dot_client.h"
#include "dotframe.h"
#include "freertos/task.h"
#include "lwip/sockets.h"

// ---- FreeRTOS / ESP-IDF stand-ins -------------------------------------------

typedef struct {
    TaskFunction_t fn;
    void *arg;
} thread_arg_t;

static void *thread_main(void *p)
{
    thread_arg_t a = *(thread_arg_t *)p;
    free(p);
    a.fn(a.arg);
    return NULL;
}

BaseType_t xTaskCreate(TaskFunction_t fn, const char *name, uint32_t stack, void *arg,
                       int prio, TaskHandle_t *handle)
{
    thread_arg_t *a = malloc(sizeof(*a));
    a->fn = fn;
    a->arg = arg;
    pthread_t t;
    return pthread_create(&t, NULL, thread_main, a) == 0 ? pdPASS : 0;
}

int64_t esp_timer_get_time(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

uint32_t esp_random(void)
{
    return arc4random();
}

const char *harness_upstream_ip(void)
{
    const char *ip = getenv("UPSTREAM_IP");
    return ip ? ip : "192.0.2.1";
}

classifier_verdict_t classifier_check(const char *name, float *prob)
{
    if (prob) {
        *prob = -1.0f;
    }
    return CLASSIFIER_SKIP;
}

// ---- emulated DNS-over-TLS client -------------------------------------------

typedef struct msg {
    struct msg *next;
    size_t len;
    uint8_t data[];
} msg_t;

static bool s_dot;
static uint16_t s_doorbell_port;
static pthread_mutex_t s_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t s_cv = PTHREAD_COND_INITIALIZER;
static msg_t *s_queries, *s_answers;

static void push(msg_t **list, const uint8_t *data, size_t len)
{
    msg_t *m = malloc(sizeof(*m) + len);
    m->next = NULL;
    m->len = len;
    memcpy(m->data, data, len);
    while (*list) {
        list = &(*list)->next;
    }
    *list = m;
}

static void *dot_worker(void *arg)
{
    int bell = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(s_doorbell_port),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    for (;;) {
        pthread_mutex_lock(&s_mu);
        while (!s_queries) {
            pthread_cond_wait(&s_cv, &s_mu);
        }
        msg_t *q = s_queries;
        s_queries = q->next;
        pthread_mutex_unlock(&s_mu);

        int fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in up = {.sin_family = AF_INET, .sin_port = htons(UPSTREAM_PORT),
                                 .sin_addr.s_addr = inet_addr(harness_upstream_ip())};
        uint8_t framed[2 + 512], hdr[2];
        size_t n = dot_frame(q->data, q->len, framed, sizeof(framed));
        free(q);
        if (connect(fd, (struct sockaddr *)&up, sizeof(up)) == 0 && send(fd, framed, n, 0) == (ssize_t)n &&
            recv(fd, hdr, 2, MSG_WAITALL) == 2) {
            size_t len = ((size_t)hdr[0] << 8) | hdr[1];
            uint8_t *ans = malloc(len);
            if (recv(fd, ans, len, MSG_WAITALL) == (ssize_t)len) {
                pthread_mutex_lock(&s_mu);
                push(&s_answers, ans, len);
                pthread_mutex_unlock(&s_mu);
                const uint8_t ring = 1;
                sendto(bell, &ring, 1, 0, (struct sockaddr *)&to, sizeof(to));
            }
            free(ans);
        }
        close(fd);
    }
    return NULL;
}

esp_err_t dot_client_start(uint16_t reply_port)
{
    s_dot = getenv("DOT") && atoi(getenv("DOT"));
    s_doorbell_port = reply_port;
    if (s_dot) {
        pthread_t t;
        pthread_create(&t, NULL, dot_worker, NULL);
    }
    return ESP_OK;
}

bool dot_client_usable(void)
{
    return s_dot;
}

bool dot_client_send(const uint8_t *msg, size_t len)
{
    if (!s_dot) {
        return false;
    }
    pthread_mutex_lock(&s_mu);
    push(&s_queries, msg, len);
    pthread_cond_signal(&s_cv);
    pthread_mutex_unlock(&s_mu);
    return true;
}

size_t dot_client_take_answer(uint8_t *buf, size_t buf_sz)
{
    pthread_mutex_lock(&s_mu);
    msg_t *m = s_answers;
    size_t n = 0;
    if (m && m->len <= buf_sz) {
        s_answers = m->next;
        memcpy(buf, m->data, m->len);
        n = m->len;
        free(m);
    }
    pthread_mutex_unlock(&s_mu);
    return n;
}

// ---- main ---------------------------------------------------------------------

int main(void)
{
    static hashset_t block, allow;
    const char *blocked[] = {"ads.example.com"};
    hashset_init_from_strings(&block, blocked, 1);
    hashset_init_sorted(&allow, NULL, 0);
    dns_proxy_config_t cfg = {.blocklist = &block, .allowlist = &allow};
    if (dns_proxy_start(&cfg) != ESP_OK) {
        return 1;
    }
    for (;;) {
        pause();
    }
}
