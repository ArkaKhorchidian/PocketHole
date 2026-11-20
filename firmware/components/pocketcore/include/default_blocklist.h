// Small built-in blocklist used until the flash blocklist partition is
// populated by the cloud builder. Each entry also blocks its subdomains.
#pragma once

#include <stddef.h>

extern const char *const pockethole_default_blocklist[];
extern const size_t pockethole_default_blocklist_len;
