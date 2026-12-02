#include "devstats.h"

#include <stdlib.h>
#include <string.h>

void devstats_init(devstats_t *s)
{
    memset(s, 0, sizeof(*s));
}

// Space-Saving: bump a tracked name, take a free slot, or replace the
// smallest count (inheriting it, so counts stay upper bounds).
static void top_add(devstats_top_t *top, int k, const char *name)
{
    int free_slot = -1, min_slot = 0;
    for (int i = 0; i < k; i++) {
        if (top[i].count == 0) {
            if (free_slot < 0) {
                free_slot = i;
            }
            continue;
        }
        if (strncmp(top[i].name, name, DEVSTATS_NAME_LEN) == 0) {
            top[i].count++;
            return;
        }
        if (top[i].count < top[min_slot].count || top[min_slot].count == 0) {
            min_slot = i;
        }
    }
    int slot = free_slot >= 0 ? free_slot : min_slot;
    uint32_t base = free_slot >= 0 ? 0 : top[slot].count;
    strncpy(top[slot].name, name, DEVSTATS_NAME_LEN - 1);
    top[slot].name[DEVSTATS_NAME_LEN - 1] = '\0';
    top[slot].count = base + 1;
}

static devstats_device_t *device_for(devstats_t *s, uint32_t ip, uint32_t now_s)
{
    devstats_device_t *free_d = NULL, *oldest = &s->dev[0];
    for (int i = 0; i < DEVSTATS_MAX_DEVICES; i++) {
        devstats_device_t *d = &s->dev[i];
        if (d->used && d->ip == ip) {
            return d;
        }
        if (!d->used && !free_d) {
            free_d = d;
        }
        if (d->used && d->last_seen_s < oldest->last_seen_s) {
            oldest = d;
        }
    }
    devstats_device_t *d = free_d ? free_d : oldest;
    memset(d, 0, sizeof(*d));
    d->used = true;
    d->ip = ip;
    d->first_seen_s = now_s;
    return d;
}

void devstats_record(devstats_t *s, uint32_t ip, const char *blocked_name, uint32_t now_s)
{
    devstats_device_t *d = device_for(s, ip, now_s);
    d->queries++;
    d->last_seen_s = now_s;
    if (blocked_name && *blocked_name) {
        d->blocked++;
        top_add(d->top, DEVSTATS_DEVICE_TOP, blocked_name);
        top_add(s->global, DEVSTATS_GLOBAL_TOP, blocked_name);
    }
}

static int cmp_top(const void *a, const void *b)
{
    const devstats_top_t *x = a, *y = b;
    if (x->count != y->count) {
        return x->count < y->count ? 1 : -1;
    }
    return strcmp(x->name, y->name);
}

int devstats_sort_top(devstats_top_t *top, int k)
{
    qsort(top, (size_t)k, sizeof(*top), cmp_top);
    int n = 0;
    while (n < k && top[n].count) {
        n++;
    }
    return n;
}

const devstats_device_t *devstats_find(const devstats_t *s, uint32_t ip)
{
    for (int i = 0; i < DEVSTATS_MAX_DEVICES; i++) {
        if (s->dev[i].used && s->dev[i].ip == ip) {
            return &s->dev[i];
        }
    }
    return NULL;
}
