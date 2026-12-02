#include "bypass_domains.h"

const char *const bypass_canary_domains[] = {
    "use-application-dns.net",
    "mask.icloud.com",
    "mask-h2.icloud.com",
};
const size_t bypass_canary_domains_len =
    sizeof(bypass_canary_domains) / sizeof(bypass_canary_domains[0]);

const char *const bypass_doh_domains[] = {
    // Google
    "dns.google", "dns.google.com", "dns64.dns.google",
    // Cloudflare (covers mozilla./chrome./family./security. subdomains)
    "cloudflare-dns.com", "one.one.one.one", "1dot1dot1dot1.cloudflare-dns.com",
    // Quad9
    "dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net",
    // OpenDNS / Cisco Umbrella
    "doh.opendns.com", "doh.familyshield.opendns.com", "dns.umbrella.com",
    // AdGuard
    "dns.adguard.com", "dns.adguard-dns.com", "dns-family.adguard.com", "unfiltered.adguard-dns.com",
    // NextDNS, Mullvad, Control D, CleanBrowsing, DNS.SB, LibreDNS
    "dns.nextdns.io", "doh.mullvad.net", "dns.mullvad.net", "dns.controld.com",
    "freedns.controld.com", "doh.cleanbrowsing.org", "doh.dns.sb", "doh.libredns.gr",
    // ISP / regional resolvers browsers auto-upgrade to
    "doh.xfinity.com", "dns.alidns.com", "doh.pub", "dns.twnic.tw",
};
const size_t bypass_doh_domains_len = sizeof(bypass_doh_domains) / sizeof(bypass_doh_domains[0]);
