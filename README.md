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
| Zero-config captive setup portal | ⏳ upstream creds come from `menuconfig` for now |
| 100k+ domain blocklist in flash + Bloom filter | ⏳ partition reserved (`blocklist`, 832 KB) |
| On-device TinyML classifier | ⏳ partition reserved (`model`, 64 KB) |
| Bypass protection (DNS hijack, DoH/DoT blocking) | ⏳ |
| Cloud sync & OTA | ⏳ dual OTA slots in partition table |
| Dashboard & controls | ⏳ stats logged to serial every 30 s |

## Layout

```
firmware/                     ESP-IDF v5.5 project
  main/
    main.c                    boot: NVS, netif, blocklist, start bridge + DNS
    wifi_bridge.c             SoftAP + STA, NAPT, DHCP advertises ESP32 as DNS
    dns_proxy.c               UDP/53 proxy: block -> sinkhole, else forward w/ random txid
    Kconfig.projbuild         PocketHole settings (SSIDs, AP IP, upstream DNS)
  components/pocketcore/      pure C, no IDF deps (host-testable)
    hashset.c                 sorted 64-bit FNV-1a hashes, binary search, parent-domain match
    dns_msg.c                 DNS query parsing + sinkhole/SERVFAIL response builder
    default_blocklist.c       seed list of ~45 ad/tracker domains
  partitions.csv              4 MB: nvs, 2x 1.5 MB OTA, blocklist, model
tests/host/                   unit tests for pocketcore, run on your laptop
```

## Build & flash

One-time: install [ESP-IDF v5.5](https://docs.espressif.com/projects/esp-idf/en/v5.5/esp32/get-started/).

```bash
. ~/esp/esp-idf-v5.5.6/export.sh
cd firmware
idf.py menuconfig          # PocketHole -> upstream SSID / password
idf.py build
idf.py -p /dev/cu.usbserial-XXXX flash monitor
```

> macOS note: if `export.sh` complains about a missing Python venv or SSL certificates, the
> python.org Python is shadowing Homebrew's. Prefix the shell with
> `export PATH=/opt/homebrew/opt/python@3.12/libexec/bin:$PATH` before sourcing `export.sh`.

`firmware/sdkconfig` is git-ignored because it stores the Wi-Fi password; shared defaults live in
`sdkconfig.defaults`.

## Try it

1. Join the `PocketHole` network (default password `pockethole`).
2. Your device gets `192.168.44.x` with `192.168.44.1` as gateway and DNS.
3. Test:
   ```bash
   dig @192.168.44.1 ads.doubleclick.net    # -> 0.0.0.0
   dig @192.168.44.1 en.wikipedia.org       # -> real address
   ```
4. Watch the serial monitor for `BLOCK ...` lines and the 30 s stats summary.

## Host tests

```bash
make -C tests/host
```

Builds `pocketcore` with ASan/UBSan and checks hashing, suffix matching, DNS parsing and
sinkhole responses.

## Next milestones

1. **Setup portal**: start AP-only when NVS has no creds, serve a captive page that scans
   networks and saves SSID and password, then reboot into bridge mode.
2. **Flash blocklist**: host script that merges StevenBlack/OISD lists into a sorted `.bin` of
   64-bit hashes, flashed to the `blocklist` partition and mmapped via `esp_partition_mmap`;
   Bloom filter in RAM in front of it.
3. **Bypass protection**: NAPT hook or netif filter that rewrites client UDP/53 to other
   resolvers, plus blocking of known DoH/DoT endpoints.
4. **TinyML** classifier on lexical / n-gram domain features (TFLite Micro).
5. **Web dashboard**, allow-list, OTA and cloud sync.
