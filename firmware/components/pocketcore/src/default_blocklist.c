#include "default_blocklist.h"

// Conservative seed list of well-known ad / tracker domains. Subdomains are
// matched too, so "doubleclick.net" also covers "ad.doubleclick.net".
const char *const pockethole_default_blocklist[] = {
    // Google ads
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "pagead2.googlesyndication.com",
    "googletagservices.com",
    "app-measurement.com",
    // Ad exchanges / networks
    "adnxs.com",
    "criteo.com",
    "criteo.net",
    "taboola.com",
    "outbrain.com",
    "amazon-adsystem.com",
    "adsrvr.org",
    "rubiconproject.com",
    "pubmatic.com",
    "openx.net",
    "casalemedia.com",
    "smartadserver.com",
    "moatads.com",
    "media.net",
    "advertising.com",
    "ads.yahoo.com",
    "ads-twitter.com",
    "ads.linkedin.com",
    "adcolony.com",
    "applovin.com",
    "unityads.unity3d.com",
    "inmobi.com",
    // Analytics / tracking
    "scorecardresearch.com",
    "quantserve.com",
    "hotjar.com",
    "mixpanel.com",
    "branch.io",
    "appsflyer.com",
    "adjust.com",
    "kochava.com",
    "chartbeat.com",
    "newrelic.com",
    "crashlytics.com",
    // Smart TV telemetry
    "samsungads.com",
    "ads.roku.com",
    "logs.roku.com",
    "lgtvsdp.com",
};

const size_t pockethole_default_blocklist_len =
    sizeof(pockethole_default_blocklist) / sizeof(pockethole_default_blocklist[0]);
