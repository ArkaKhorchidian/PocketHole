// Injected into the lwIP build via ESP_IDF_LWIP_HOOK_FILENAME (see the
// project CMakeLists.txt). lwIP calls the IPv4 input hook for every packet
// right after the version check, before routing and NAPT.
#pragma once

#ifdef __cplusplus
extern "C" {
#endif

struct pbuf;
struct netif;

// Returns 1 if the packet was consumed (and freed), 0 to let lwIP continue.
int pockethole_ip4_input_hook(struct pbuf *p, struct netif *inp);

#define LWIP_HOOK_IP4_INPUT(p, inp) pockethole_ip4_input_hook((p), (inp))

#ifdef __cplusplus
}
#endif
