# PocketHole

A plug-and-play ad-blocking Wi-Fi access point on the ESP32 (Adafruit Feather HUZZAH32).
PocketHole joins an existing Wi-Fi network as a station, rebroadcasts its own SSID, and answers
every DNS lookup from its clients. Ad and tracker domains resolve to `0.0.0.0` / `::`; everything
else goes to the upstream resolver.

EECS E4764 Fall '26 AIoT, Group 15: Andre Mai, Arka Khorchidian, Kristian Dimitrov Nikolov.

## Status

| Feature (from proposal) | State |
|---|---|
| Wi-Fi bridge (AP + STA, lwIP NAPT) | ✅ milestone 1 |
| DNS ad & tracker blocking (UDP 53 proxy, suffix match) | ✅ milestone 1, built-in seed list |
| Zero-config captive setup portal | ✅ milestone 2 |
| 100k+ domain blocklist in flash + Bloom filter | ⏳ partition reserved (`blocklist`, 832 KB) |
| On-device TinyML classifier | ⏳ partition reserved (`model`, 64 KB) |
| Bypass protection (DNS hijack, DoH/DoT blocking) | ⏳ |
| Cloud sync & OTA | ⏳ dual OTA slots in partition table |
| Dashboard & controls | 🟡 portal shows uplink + query/block counts; per-device stats, allow-list, LED to come |

## Layout

```
firmware/                     ESP-IDF v5.5 project
  main/
    main.c                    boot: NVS, netif, blocklist, start bridge + DNS + portal
    wifi_bridge.c             SoftAP + STA, NAPT, DHCP DNS, trial-then-save credential switching
    dns_proxy.c               UDP/53 proxy: captive -> portal IP, block -> sinkhole, else forward
    creds_store.c             upstream SSID/password in NVS
    portal.c / portal.html    HTTP setup page + JSON API, 302 for captive-network checks
    Kconfig.projbuild         PocketHole settings (SSIDs, AP IP, upstream DNS)
  components/pocketcore/      pure C, no IDF deps (host-testable)
    hashset.c                 sorted 64-bit FNV-1a hashes, binary search, parent-domain match
    dns_msg.c                 DNS query parsing + sinkhole/captive/SERVFAIL responses
    webutil.c                 form-urlencoded parsing, JSON string escaping
    default_blocklist.c       seed list of ~45 ad/tracker domains
  partitions.csv              4 MB: nvs, 2x 1.5 MB OTA, blocklist, model
tests/host/                   unit tests for pocketcore, run on your laptop
```

## Build & flash

One-time: install [ESP-IDF v5.5](https://docs.espressif.com/projects/esp-idf/en/v5.5/esp32/get-started/).

```bash
. ~/esp/esp-idf-v5.5.6/export.sh
cd firmware
idf.py build
idf.py -p /dev/cu.usbserial-XXXX flash monitor
```

> macOS note: if `export.sh` complains about a missing Python venv or SSL certificates, the
> python.org Python is shadowing Homebrew's. Prefix the shell with
> `export PATH=/opt/homebrew/opt/python@3.12/libexec/bin:$PATH` before sourcing `export.sh`.

For development you can skip the portal by setting a fallback network in
`idf.py menuconfig` → PocketHole. It is used only when nothing is saved in NVS. `firmware/sdkconfig`
is git-ignored because it would store that password; shared defaults live in `sdkconfig.defaults`.

## Try it

1. Join the `PocketHole` network (default password `pockethole`).
2. With no saved network your phone shows a "Sign in to network" sheet; if not, open
   `http://192.168.44.1`. Pick your Wi-Fi and enter its password. PocketHole tests the
   credentials and saves them only once it gets an IP; a wrong password or missing network is
   reported on the page and the previous network is kept. Your phone may drop off PocketHole
   for a moment while the AP moves to the upstream network's channel.
3. Once connected, the same page shows the uplink, query/block counts, and lets you switch or
   forget the network (forget reboots into setup mode).
4. Test:
   ```bash
   dig @192.168.44.1 ads.doubleclick.net    # -> 0.0.0.0
   dig @192.168.44.1 en.wikipedia.org       # -> real address
   ```
5. Watch the serial monitor for `BLOCK ...` lines and the 30 s stats summary.

## Host tests

```bash
make -C tests/host
```

Builds `pocketcore` with ASan/UBSan and checks hashing, suffix matching, DNS parsing, sinkhole and captive
responses, form decoding and JSON escaping.

## How the setup portal works

- **Captive mode** is on when no network is configured, or the uplink has been down for more than
  20 s. The DNS proxy then answers every `A` query with `192.168.44.1` (TTL 0, `AAAA` gets no
  data), and the HTTP server 302-redirects every unknown path to `/`. That is what makes iOS,
  Android, macOS and Windows open their captive-network sheet.
- **Credentials** are tried live: `POST /api/connect` swaps the station config, and on
  `GOT_IP` they are written to NVS. Three failed attempts, two rejected passwords, or 30 s
  without an IP mark the attempt failed and restore the previous network.
- **Limits:** WPA2/WPA3-Personal and open networks only. Enterprise networks (eduroam, most
  campus Wi-Fi) are listed but disabled. Upstream networks with their own captive login page
  (hotels) aren't handled yet. The portal isn't password-protected beyond the AP password.

## Next milestones

1. **Flash blocklist**: host script that merges StevenBlack/OISD lists into a sorted `.bin` of
   64-bit hashes, flashed to the `blocklist` partition and mmapped via `esp_partition_mmap`;
   Bloom filter in RAM in front of it.
2. **Bypass protection**: NAPT hook or netif filter that rewrites client UDP/53 to other
   resolvers, plus blocking of known DoH/DoT endpoints.
3. **TinyML** classifier on lexical / n-gram domain features (TFLite Micro).
4. **Dashboard**: per-device stats, allow-list, pause, status LED; OTA and cloud sync.
5. **Upstream login pages and enterprise Wi-Fi**: pass-through for hotel captive portals,
   WPA2-Enterprise (PEAP/MSCHAPv2) credentials in the portal.
