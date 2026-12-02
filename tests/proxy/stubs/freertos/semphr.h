#pragma once
#include <stdlib.h>
#include "freertos/FreeRTOS.h"
typedef pthread_mutex_t *SemaphoreHandle_t;
static inline SemaphoreHandle_t xSemaphoreCreateMutex(void)
{
    pthread_mutex_t *m = malloc(sizeof(*m));
    pthread_mutex_init(m, NULL);
    return m;
}
#define xSemaphoreTake(m, t) (pthread_mutex_lock(m), pdTRUE)
#define xSemaphoreGive(m) pthread_mutex_unlock(m)
