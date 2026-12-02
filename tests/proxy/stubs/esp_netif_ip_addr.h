#pragma once
#include <stdint.h>
typedef struct { uint32_t addr; } esp_ip4_addr_t;
#define IPSTR "%d.%d.%d.%d"
#define IP2STR(a) ((uint8_t *)&(a)->addr)[0], ((uint8_t *)&(a)->addr)[1], \
                  ((uint8_t *)&(a)->addr)[2], ((uint8_t *)&(a)->addr)[3]
