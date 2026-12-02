// DNS-level bypass protection lists.
#pragma once

#include <stddef.h>

// Answered with NXDOMAIN. These are the documented opt-out signals:
//   use-application-dns.net        Firefox turns off its automatic DoH
//   mask.icloud.com, mask-h2...    iCloud Private Relay is turned off on
//                                  this network (it would skip the filter)
extern const char *const bypass_canary_domains[];
extern const size_t bypass_canary_domains_len;

// Public DoH/DoT resolver hostnames, sinkholed (with subdomains) so browsers
// and apps can't reach them by name and fall back to plain DNS.
extern const char *const bypass_doh_domains[];
extern const size_t bypass_doh_domains_len;
