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
| DNS ad & tracker blocking (UDP 53 proxy, suffix match) | ✅ milestone 1 |
| Zero-config captive setup portal | ✅ milestone 2 |
| 100k+ domain blocklist in flash + Bloom filter | ✅ milestone 3: ~150k domains, 64 KB Bloom filter |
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
    blocklist_store.c         mmap + verify the flash list (seed-list fallback), size the Bloom filter
    portal.c / portal.html    HTTP setup page + JSON API, 302 for captive-network checks
    Kconfig.projbuild         PocketHole settings (SSIDs, AP IP, upstream DNS)
  components/pocketcore/      pure C, no IDF deps (host-testable)
    hashset.c                 sorted 64-bit FNV-1a hashes, binary search, parent-domain match
    blfile.c                  blocklist image format: header, CRC-32, sort-order check
    bloom.c                   Bloom filter (double hashing over the same 64-bit hash)
    dns_msg.c                 DNS query parsing + sinkhole/captive/SERVFAIL responses
    webutil.c                 form-urlencoded parsing, JSON string escaping
    default_blocklist.c       seed list of ~45 ad/tracker domains
  partitions.csv              4 MB: nvs, 2x 1.25 MB OTA, 1.31 MB blocklist, 64 KB model
  blocklist/                  generated image (git-ignored)
tools/
  build_blocklist.py          merge public lists -> firmware/blocklist/blocklist.bin
  allowlist.txt               domains never to block
tests/host/                   unit tests for pocketcore + a Python->C image round trip
```

## Build & flash

One-time: install [ESP-IDF v5.5](https://docs.espressif.com/projects/esp-idf/en/v5.5/esp32/get-started/).

```bash
python3 tools/build_blocklist.py          # download + merge lists (~1 min)
. ~/esp/esp-idf-v5.5.6/export.sh
cd firmware
idf.py build
idf.py -p /dev/cu.usbserial-XXXX flash monitor   # app + blocklist
```

To refresh only the list later: rerun `tools/build_blocklist.py`, then
`idf.py -p /dev/cu.usbserial-XXXX blocklist-flash` (about 15 s, settings in NVS are kept).
If no list has been built, the build writes an empty image and the device uses the ~45-domain
built-in seed list.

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
responses, form decoding, JSON escaping, the image format, Bloom filter false-positive rate, and
an image built by the Python tool from `tests/host/fixtures/` (hosts, domains and Adblock formats).

## How the blocklist works

`tools/build_blocklist.py` downloads StevenBlack hosts, OISD small, EasyPrivacy and EasyList
(or any `--source` files/URLs). It understands hosts, plain/wildcard domain, and Adblock `||host^`
syntax. Adblock rules with paths, options or cosmetic selectors are skipped, because DNS can only
block whole host names. It then:

1. drops anything in `tools/allowlist.txt` (OS connectivity checks, known false positives),
2. drops entries whose parent domain is also listed, since the device blocks subdomains anyway
   (about 40k of the 190k unique names),
3. refuses to write an image that would block a canary domain (google.com, apple.com, github.com,
   columbia.edu, ...),
4. writes a sorted array of 64-bit FNV-1a hashes with a 32-byte header (magic, version, count,
   build time, CRC-32, serial).

Today's defaults give ~150k domains, 87% of the 1.31 MB partition (capacity 172k).

At boot the firmware memory-maps the partition, checks magic, size, CRC and sort order, and uses
the hash array straight from flash with no copy into RAM. After Wi-Fi starts it builds a Bloom
filter (`CONFIG_POCKETHOLE_BLOOM_KB`, default 64 KB, shrunk automatically if the heap is tight),
so most lookups for unlisted names skip flash entirely. The boot log prints the verify time,
the Bloom size and the measured miss-lookup time with and without the filter. Each DNS query
checks the name and every parent (`a.b.ads.com` → `b.ads.com` → `ads.com` → `com`).

With 64-bit hashes, the chance a lookup wrongly matches is about 150k × 4 / 2⁶⁴ ≈ 3×10⁻¹⁴ per
query, which is negligible.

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

1. **Bypass protection**: NAPT hook or netif filter that rewrites client UDP/53 to other
   resolvers, plus blocking of known DoH/DoT endpoints.
2. **TinyML** classifier on lexical / n-gram domain features (TFLite Micro).
3. **Dashboard**: per-device stats, allow-list, pause, status LED.
4. **Cloud sync & OTA**: serve the blocklist image (its `serial` field is already there) and
   firmware over HTTPS; the device downloads into the inactive slot/partition and verifies the CRC.
5. **Upstream login pages and enterprise Wi-Fi**: pass-through for hotel captive portals,
   WPA2-Enterprise (PEAP/MSCHAPv2) credentials in the portal.
