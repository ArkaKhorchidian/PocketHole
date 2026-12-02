#pragma once
const char *harness_upstream_ip(void);
#define CONFIG_POCKETHOLE_UPSTREAM_DNS harness_upstream_ip()
#define CONFIG_POCKETHOLE_BLOCK_TTL 60
#define CONFIG_POCKETHOLE_DNS_ENCRYPTION_AUTO 1
