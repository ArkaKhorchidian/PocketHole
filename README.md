# PocketHole

A plug-and-play ad-blocking Wi-Fi access point on the ESP32-S3.
PocketHole joins an existing Wi-Fi network as a station, rebroadcasts its own SSID, and answers
every DNS lookup from its clients. Ad and tracker domains resolve to `0.0.0.0` / `::`; everything
else goes to the upstream resolver.

EECS E4764 Fall '26 AIoT, Group 15: Andre Mai, Arka Khorchidian, Kristian Dimitrov Nikolov.

## Hardware

[Waveshare ESP32-S3-Touch-AMOLED-1.8](https://www.waveshare.com/wiki/ESP32-S3-Touch-AMOLED-1.8)
(Amazon ASIN X004JBN0S1): ESP32-S3R8 with 8 MB octal PSRAM, 16 MB flash, a 368×448 AMOLED touch
screen, PMU, IMU, RTC and audio codec. PocketHole uses the S3, flash, PSRAM, Wi-Fi, the AMOLED and
touch. The display and touch controllers differ between board revisions (original: SH8601 +
FT3168; V2 from mid-2026: CO5300 + CST816). Waveshare's BSP detects which one it's talking to by
probing the touch controller's I2C address.

The milestone 1 to 3 code was written for an Adafruit Feather HUZZAH32 (classic ESP32, 4 MB) and
ported to this board. Nothing in it is board-specific beyond `sdkconfig.defaults` and
`partitions.csv`.

## Status

| Feature (from proposal) | State |
|---|---|
| Wi-Fi bridge (AP + STA, lwIP NAPT) | ✅ milestone 1 |
| DNS ad & tracker blocking (UDP 53 proxy, suffix match) | ✅ milestone 1 |
| Zero-config captive setup portal | ✅ milestone 2 |
| 100k+ domain blocklist in flash + Bloom filter | ✅ milestone 3: ~278k domains, 512 KB Bloom filter in PSRAM |
| On-device TinyML classifier | ✅ milestone 6: TFLite Micro, blocks/flags new ad domains |
| Bypass protection (DNS hijack, DoH/DoT blocking) | ✅ milestone 5 |
| Cloud sync & OTA | ✅ milestone 8: signed daily updates via GitHub Actions; A/B blocklist, model, firmware with rollback |
| Dashboard & controls | ✅ milestone 7: per-device stats, top blocked, editable allow-list, pause (web + screen) |
| Dashboard PIN | ✅ milestone 12: optional PIN, rate-limited sign-in, reset from the screen |
| Keyboard Wi-Fi setup | ✅ milestone 13: optional M5Stack CardKB, pick a network and type its password on the device |

## Layout

```
firmware/                     ESP-IDF v5.5 project
  main/
    main.c                    boot: NVS, netif, blocklist, start bridge + DNS + portal
    wifi_bridge.c             SoftAP + STA, NAPT, DHCP DNS, trial-then-save switching, 802.1X
    dns_proxy.c               DNS on UDP + TCP :53: captive, block -> sinkhole, AI, forward
    creds_store.c             upstream SSID/password in NVS
    blocklist_store.c         mmap + verify the flash list (seed-list fallback), size the Bloom filter
    display.c                 Waveshare BSP bring-up, 1 Hz UI refresh, idle dimming
    bypass_guard.c            lwIP glue for bypass protection (input hook + AP output wrapper)
    classifier.cc             TensorFlow Lite Micro inference, popular-site guard, verdict cache
    controls.c                allow-list (NVS, live swap), pause timer, device nicknames
    auth.c                    dashboard PIN (salted hash) and sessions in NVS
    cardkb.c                  M5Stack CardKB keyboard on the shared I2C bus, hot-plug
    updater.c                 signed manifest check; blocklist A/B swap, model write, HTTPS OTA
    uplink_probe.c            detects upstream sign-in pages (hotel / campus captive portals)
    dot_client.c              DNS-over-TLS to the resolver: pipelined, keepalive, fallback
    update_pubkey.pem         public key that update manifests must be signed with
    lwip_hooks/               header injected into lwIP's build (LWIP_HOOK_IP4_INPUT)
    idf_component.yml         managed deps: Waveshare BSP (pulls LVGL 9, panel + touch drivers)
    portal.c / portal.html    setup + dashboard web app and its JSON API; 302 for captive checks
    Kconfig.projbuild         PocketHole settings (SSIDs, AP IP, upstream DNS)
  components/pocketui/        LVGL UI (home / recent / join pages), no IDF deps (host-renderable)
  components/pocketcore/      pure C, no IDF deps (host-testable)
    hashset.c                 sorted 64-bit FNV-1a hashes, binary search, parent-domain match
    blfile.c                  blocklist image format: header, CRC-32, sort-order check
    bloom.c                   Bloom filter (double hashing over the same 64-bit hash)
    bypass.c                  packet rules: DNS redirect + reply rewrite, DoT/DoH reject, checksums
    bypass_domains.c          DoH resolver hostnames + opt-out canary domains
    mlfeat.c                  domain -> feature vector (mirrors tools/ml/features.py)
    mlfile.c                  model image format: header, thresholds, CRC, guard table
    devstats.c                per-device counters + Space-Saving top-k of blocked domains
    manifest.c / sigverify.c  update manifest parsing, ECDSA P-256 signature check (mbedTLS)
    dotframe.c                length-prefixed DNS stream reassembly (DoT)
    dns_msg.c                 DNS query parsing + sinkhole/captive/SERVFAIL responses
    webutil.c                 form-urlencoded parsing, JSON string escaping
    default_blocklist.c       seed list of ~45 ad/tracker domains
  partitions.csv              16 MB: 2x 3 MB OTA, 4 MB blocklist (+4 MB spare slot), 1 MB model, storage
  blocklist/                  generated image (git-ignored)
  model/                      trained classifier image + metrics.json (checked in)
tools/
  build_blocklist.py          merge public lists -> firmware/blocklist/blocklist.bin
  allowlist.txt               domains never to block
  ml/                         train.py, features.py, requirements.txt
  publish/                    keygen.py, make_manifest.py (signing), requirements.txt
.github/workflows/updates.yml daily publishing of signed updates
tests/host/                   unit tests for pocketcore + a Python->C image round trip
tests/ui/                     renders the UI to PNGs on your laptop
tests/proxy/                  runs the real dns_proxy.c on your laptop against a fake resolver
docs/ui/                      rendered screenshots
```

## Build & flash

One-time: install [ESP-IDF v5.5](https://docs.espressif.com/projects/esp-idf/en/v5.5/esp32/get-started/).

```bash
python3 tools/build_blocklist.py          # download + merge lists (~1 min)
. ~/esp/esp-idf-v5.5.6/export.sh
cd firmware
idf.py build
idf.py -p /dev/cu.usbmodem* flash monitor        # app + blocklist
```

To refresh only the list later: rerun `tools/build_blocklist.py`, then
`idf.py -p /dev/cu.usbmodem* blocklist-flash` (settings in NVS are kept).
If no list has been built, the build writes an empty image and the device uses the ~45-domain
built-in seed list.

The board's USB-C connects straight to the S3's USB Serial/JTAG, so it shows up as
`/dev/cu.usbmodem…` with no driver. If flashing can't connect, hold **BOOT**, tap **RESET**, release
BOOT, then retry. The first build after cloning needs `idf.py set-target esp32s3` (or just
`idf.py build`, which picks the target up from `sdkconfig.defaults`).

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
responses, form decoding, JSON escaping, bypass packet rewriting (checksums stay valid), the image format, Bloom filter false-positive rate, and
an image built by the Python tool from `tests/host/fixtures/` (hosts, domains and Adblock formats),
C-vs-Python feature vectors, the checked-in model image, and a manifest signed by
`tools/publish/make_manifest.py` verified with the firmware's mbedTLS (built for the host from
ESP-IDF, so the host tests need `IDF_PATH` or ESP-IDF at `~/esp/esp-idf-v5.5.6`).

## Dashboard

Open `http://192.168.44.1` on any device connected to PocketHole. Once a network is set up, the
page has four tabs:

- **Overview:** lookups, blocked count and share, list, bypass and AI stats; **Pause** for
  15 min or 1 h; the most-blocked and recently-blocked domains, each with a one-tap **Allow**
  (with undo).
- **Devices:** every client with its lookups, blocked count, share, signal and last activity,
  plus its own most-blocked domains. **Rename** gives a device a nickname, saved in NVS by MAC
  address.
- **Allow-list:** add a domain (a pasted link works too) or remove one. Allowed domains and
  their subdomains are never blocked by the lists or the AI. Up to 200 entries, saved in NVS and
  applied on the next lookup, with no reboot.
- **Settings:** switch or forget the upstream network; set, change or remove the dashboard PIN.

Pausing lets everything through, though the opt-out signals for Firefox DoH and iCloud Private
Relay still apply. The screen's Controls page offers the same pause. Per-device stats live in
RAM and reset on reboot; the top-k lists use the Space-Saving algorithm, so they take fixed
memory.

API (all JSON; POST bodies are form-encoded): `GET /api/status`, `/api/devices`, `/api/top`,
`/api/allow`, `/api/auth`; `POST /api/allow` (`action=add|remove&domain=`), `/api/pause`
(`minutes=`, `0` resumes), `/api/device` (`mac=&name=`), `/api/connect`, `/api/forget`,
`/api/login` (`pin=`), `/api/logout` (`all=1` signs out every device), `/api/pin`
(`action=set&pin=` or `action=remove`). POSTs must carry an `X-PocketHole` header.

### Dashboard PIN

With no PIN, anyone on the PocketHole Wi-Fi can use the dashboard. On a shared network, set a
PIN (4 to 8 digits) under **Settings**. Each new phone or browser then asks for it once and stays
signed in (a year-long `HttpOnly`, `SameSite=Strict` cookie). Changing the PIN signs out every
other device; **Sign out everywhere** does the same without changing it.

- The PIN is stored as PBKDF2-HMAC-SHA256 with a random salt (2000 rounds), sessions as SHA-256
  hashes of 128-bit random tokens (newest 8 kept), all in NVS, so reboots and updates don't
  sign anyone out.
- Wrong PINs are rate-limited per client: four are free, then each one locks that client out
  for 30 s, 1 min, 5 min, then 15 min.
- Forgot it? The screen's **Controls** page shows **Reset dashboard PIN** while one is set. Tap
  it twice within 5 s; holding the device counts as owning it.
- Every API request must be addressed to `192.168.44.1` (so a website can't reach the API by
  pointing its own name at that address, "DNS rebinding"), and POSTs need the `X-PocketHole`
  header, which a cross-site form can't add.

The setup portal before the first network is saved stays open: there's no PIN to ask for yet.

## Status screen

| Home | Recent | Controls | Setup |
|---|---|---|---|
| ![home](docs/ui/home.png) | ![recent](docs/ui/recent.png) | ![controls](docs/ui/controls.png) | ![setup](docs/ui/setup.png) |

Swipe between four pages:

- **Home:** blocked count, a ring showing the share of lookups blocked, uplink and signal,
  connected devices, list size.
- **Recent:** the last 8 distinct blocked names, live. Long names are shortened from the
  front so the domain stays readable.
- **Controls:** pause blocking for 15 min or 1 hour, or resume. While paused, Home turns amber
  and counts down. While a dashboard PIN is set, **Reset dashboard PIN** (two taps) removes it.
- **Join:** a Wi-Fi QR code for the PocketHole network plus the portal address. With no saved
  network the screen opens here and stays at full brightness; once the uplink comes up it
  slides back to Home.

### Keyboard Wi-Fi setup (M5Stack CardKB, optional)

Plug an M5Stack Unit CardKB into the board's I2C bus and the screen turns into a Wi-Fi picker, so
PocketHole can join a network without a phone:

| Wire | Board |
|---|---|
| SDA | GPIO 15 |
| SCL | GPIO 14 |
| VCC / GND | 3.3 V / GND |

It shares the bus with the touch controller and power chip at address `0x5F`, and can be plugged
in or out at any time: PocketHole checks for it once a second. (The pins alone can't show it:
the bus pull-ups keep them high either way.) Check that the CardKB doesn't pull SDA/SCL up to 5 V
before connecting it: the ESP32-S3's pins aren't 5 V tolerant.

- **List:** ↑/↓ to choose (a letter jumps to the next network starting with it), Enter to select,
  Esc to close. The current network is ticked; "work" marks 802.1X networks. **Other network...**
  is for hidden ones, **Scan again** rescans.
- **Password:** type it; Tab shows or hides it, Backspace deletes, Esc goes back. Work and school
  networks ask for a username first (↑/↓ or Enter moves between the fields).
- **Connecting:** the same trial as the web page: the network is saved only once it works,
  otherwise PocketHole goes back to the one it had and the screen shows why.

Any key reopens the picker after it closes. No PIN is needed: like the PIN reset, holding the
device counts as owning it. Turn it off with `CONFIG_POCKETHOLE_CARDKB`.

The screen refreshes once a second and dims to 8% after `CONFIG_POCKETHOLE_DISPLAY_DIM_S` (30 s)
without a touch, to protect the AMOLED from burn-in. A tap wakes it. If the panel fails to start,
PocketHole carries on headless.

The UI (`components/pocketui`) only reads a plain `ui_model_t` struct, so it builds on a laptop too:

```bash
make -C tests/ui        # needs one `idf.py build` first to fetch LVGL; PNGs land in tests/ui/out/
```

Use it to check layout changes before flashing. The renders above come from it, and it
simulates taps on the Controls page to check that the pause button is wired up and that the
PIN reset needs two taps.

Rendering is tuned for the board, as measured by its built-in benchmark
(`CONFIG_POCKETHOLE_DISPLAY_BENCH`, off by default: the pages flip by themselves and the log shows
frame times). A full-screen redraw went from ~97 ms to ~24 ms, so swipes went from ~10 to ~40 fps:

- Two 32-line draw buffers in internal DMA RAM, so LVGL draws one strip while DMA sends the other.
  The panel's SPI driver can't send from PSRAM (with the buffer there the screen stayed blank,
  "Failed to allocate priv TX buffer"), and short strips are slow: each one re-walks every widget.
- LVGL's heap is in PSRAM (`main/lv_mem_psram.c`) instead of a 64 KB block of internal RAM, which
  makes room for those buffers. Internal RAM free after boot went up, not down.
- `-O2` instead of `-Og`, a 32 KB instruction cache (LVGL runs from flash), and a 15 ms
  refresh and touch-read period.

## How the blocklist works

`tools/build_blocklist.py` downloads StevenBlack hosts, OISD big, EasyPrivacy and EasyList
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

Today's defaults give ~278k domains (2.2 MB), 53% of the 4 MB partition (capacity 524k).

At boot the firmware memory-maps the partition, checks magic, size, CRC and sort order, and uses
the hash array straight from flash with no copy into RAM. After Wi-Fi starts it builds a Bloom
filter in PSRAM (`CONFIG_POCKETHOLE_BLOOM_KB`, default 512 KB ≈ 15 bits/domain, ~0.1% false
positives; falls back to internal RAM and shrinks if needed),
so most lookups for unlisted names skip flash entirely. The boot log prints the verify time,
the Bloom size and the measured miss-lookup time with and without the filter. Each DNS query
checks the name and every parent (`a.b.ads.com` → `b.ads.com` → `ads.com` → `com`).

With 64-bit hashes, the chance a lookup wrongly matches is about 280k × 4 / 2⁶⁴ ≈ 6×10⁻¹⁴ per
query, which is negligible.

## How the AI classifier works

Blocklists only know domains someone has already reported. PocketHole also runs a small neural
network on the ESP32-S3 (TensorFlow Lite Micro, int8) that scores every name that is on no list.
It needs no connection to anything.

- **Features** (`mlfeat.c`, identical to `tools/ml/features.py`): character 3-, 4- and 5-grams,
  label tokens and the leftmost label, hashed into 4,096 slots, plus 8 numeric features (length,
  digits, hyphens, entropy, vowel ratio, ...). Host tests check that C and Python agree.
- **Model:** dense 4,104 → 64 (ReLU) → 1 logit, 260 KB int8, run with ESP-NN kernels.
- **Training data:** ~319k blocklisted names as positives. 1M clean names from the Cisco
  Umbrella top 1M (real DNS lookups, subdomains included) and Tranco top 1M as negatives, after
  removing anything a list covers.
- **Honest evaluation:** the split is by site (registrable domain), so the test set only has names
  from sites the model never saw. That's the closest offline stand-in for "a new ad domain that's
  on no list yet".
- **Popular-site guard:** names under the top ~48k Tranco sites are never scored. Without the
  guard, the model flagged `steamcommunity.com` and `discordapp.com`; with it, none of the top
  10k sites are flagged. The guard ships inside the model image (377 KB of hashes).
- **Skipped names:** reverse lookups (`*.arpa`), `.local` / `.lan` names and allow-listed names are
  never scored. Verdicts are cached, since A and AAAA lookups come in pairs.

Results on unseen sites, excluding guarded names (`firmware/model/metrics.json`):

| Threshold | Catches | False positives | Precision | Default action |
|---|---|---|---|---|
| Block (p ≥ 0.9998) | 9.3% of new ad domains | 0.02% | 99.5% | blocked |
| Flag (p ≥ 0.997) | 19.1% | 0.11% | 98.7% | resolved, but counted and shown |

The int8 model on the device matches the float model: AUC 0.864 vs 0.861, recall 18.8% vs 19.1%.
Lexical features alone can't catch everything, so the lists stay the main defence and the model
adds a cautious extra layer. `idf.py menuconfig` → PocketHole → AI classifier switches between
*auto* (above), *flag only*, *aggressive* (block at the flag threshold) and *off*. The screen's
Recent page marks AI catches in violet (blocked) and amber (flagged). The portal shows the
counts and the inference time.

Retraining (about 1 minute on a laptop):

```bash
/opt/homebrew/opt/python@3.12/bin/python3.12 -m venv tools/ml/.venv
tools/ml/.venv/bin/pip install -r tools/ml/requirements.txt
tools/ml/.venv/bin/python tools/ml/train.py        # writes firmware/model/model.bin + metrics.json
cd firmware && idf.py -p /dev/cu.usbmodem* model-flash
```

## How bypass protection works

Some devices try to skip the DHCP-provided DNS server. PocketHole catches the common ways, for
traffic from its own Wi-Fi clients only:

| Bypass | What PocketHole does |
|---|---|
| Hard-coded DNS (smart TVs, Chromecast → `8.8.8.8:53`) | Rewrites the destination to itself, filters the query, then rewrites the reply's source back to `8.8.8.8` so the device accepts it |
| DNS over TCP 53 to another resolver | Refused (ICMP port unreachable); clients retry over UDP, which is redirected |
| DNS-over-TLS / -QUIC (port 853) | Refused |
| DNS-over-HTTPS to a resolver IP (`1.1.1.1:443`, Quad9, AdGuard, NextDNS, ...) | Refused (TCP and UDP/QUIC) |
| DNS-over-HTTPS by hostname (`dns.google`, `cloudflare-dns.com`, ...) | Sinkholed like any blocked domain |
| Firefox automatic DoH | `use-application-dns.net` answers NXDOMAIN, Firefox's documented "this network filters" signal |
| iCloud Private Relay | `mask.icloud.com` / `mask-h2.icloud.com` answer NXDOMAIN, Apple's documented opt-out |

Refusals use ICMP port-unreachable, so clients fail over to plain DNS immediately instead of
waiting for a timeout (capped at 10 ICMP messages per 100 ms). The rules run in an lwIP IPv4
input hook, before routing and NAPT. The reply rewrite wraps the AP interface's output function,
using a 32-entry table of redirected queries (10 s timeout). Each rule can be switched off under
`idf.py menuconfig` → PocketHole → Bypass protection. The portal shows how many attempts were
caught.

**Limits:**
- Android "Private DNS" set to a *specific* provider stops resolving on PocketHole; "Automatic"
  falls back fine.
- DoH to a resolver not on the built-in list, VPNs, and anything tunnelled can't be seen.
- PocketHole doesn't route IPv6 to clients, so there's no IPv6 path to bypass through.

## Cloud updates

Devices keep themselves current with no server to run and nothing sent back.

**Publishing** (`.github/workflows/updates.yml`, daily at 05:17 UTC or by hand):
1. rebuilds the blocklist from the public sources,
2. retrains the AI model on Sundays (or when asked),
3. builds the firmware when `PROJECT_VER` in `firmware/CMakeLists.txt` changes,
4. writes `manifest.txt`, which lists each file's serial or version, size and SHA-256 and ends
   with an ECDSA P-256 signature line,
5. uploads the versioned files, then the manifest, to the rolling
   [`updates` release](https://github.com/ArkaKhorchidian/PocketHole/releases/tag/updates), and
   prunes files that neither the new nor the previous manifest references.

**On the device** (`updater.c`), 90 s after the uplink comes up and then every 24 h (±10%), or
from the dashboard's **Check now**:
- The signature is verified against `update_pubkey.pem`, built into the firmware. A manifest with
  a lower sequence number than one already seen is refused, so old files can't be replayed.
- **Firmware** newer than the running version is installed with ESP-IDF HTTPS OTA into the
  other app slot. Its SHA-256 is checked against the manifest before switching. Bootloader
  rollback is on: if the new firmware doesn't run for 60 s, the previous one comes back.
- **Blocklist:** a newer serial is downloaded into the inactive slot (`blocklist` /
  `blocklist_b`), checked (SHA-256, header, CRC, sort order), given its Bloom filter and
  swapped in live, with no reboot. At boot the newer of the two slots wins, so a USB-flashed list
  and a cloud update never conflict.
- **Model:** a newer serial is staged in PSRAM and checked (SHA-256, format, CRC) before the
  model partition is rewritten; then the device restarts. If power fails mid-write, the CRC
  check keeps the AI off until the next update. The lists keep working.

The dashboard's Software card shows the running versions, what's available, and the last
check's result. Settings live in `idf.py menuconfig` → PocketHole → Cloud updates (URL,
interval, firmware updates on/off, plain-HTTP for local testing).

**Signing key setup (once):**

```bash
tools/ml/.venv/bin/pip install -r tools/publish/requirements.txt
tools/ml/.venv/bin/python tools/publish/keygen.py      # writes tools/keys/ (git-ignored) + firmware/main/update_pubkey.pem
gh secret set PH_SIGNING_KEY < tools/keys/update_signing_key.pem
```

Keep a backup of `tools/keys/update_signing_key.pem`. Devices only accept manifests signed by
it, so losing it means re-flashing every device over USB to change keys. To release firmware,
bump `PROJECT_VER`, push, and run the workflow (or wait for the next daily run).

## How the setup portal works

- **Captive mode** is on when no network is configured, or the uplink has been down for more than
  20 s. The DNS proxy then answers every `A` query with `192.168.44.1` (TTL 0, `AAAA` gets no
  data), and the HTTP server 302-redirects every unknown path to `/`. That is what makes iOS,
  Android, macOS and Windows open their captive-network sheet.
- **Credentials** are tried live: `POST /api/connect` swaps the station config, and on
  `GOT_IP` they are written to NVS. Three failed attempts, two rejected passwords, or 30 s
  without an IP mark the attempt failed and restore the previous network.
- **Network types:** open, WPA2/WPA3-Personal, and WPA2/WPA3-Enterprise (eduroam and most campus
  Wi-Fi). Enterprise networks take a username and password (PEAP or TTLS with MSCHAPv2), plus
  optional anonymous identity and server domain. The RADIUS server's certificate is checked
  against the public CA bundle and, if given, the domain, so a fake access point can't harvest
  the password. Certificate dates aren't checked, since there's no clock before the device is
  online. If your school uses a private CA, the Advanced option "Don't check the server
  certificate" connects anyway, less safely.
- The portal isn't password-protected beyond the AP password.

## Upstream sign-in pages and DNS fallback

Hotel, airport and some campus networks show a login page before letting anyone online.
`uplink_probe.c` fetches `http://connectivitycheck.gstatic.com/generate_204` over the uplink,
the same check Android uses: right after connecting, every 30 s while a sign-in is pending, and
every 10 min otherwise.

- **Empty 204:** online, normal filtering.
- **A redirect or a page instead:** *sign-in needed.* PocketHole steps aside: nothing is
  blocked, and DNS goes to the network's own server, since login pages often only work with it.
  Your phone's normal "sign in to network" sheet then shows the hotel's page, or use the
  dashboard's **Open the sign-in page**. The network sees all traffic coming from PocketHole's
  MAC, so signing in once gets every device online. The next check sees the 204 and blocking
  resumes; **I've signed in** checks right away. The screen shows "Sign in" in amber meanwhile.
- **Nothing at all:** "connected, but no internet", re-checked every minute.

Separately, if 1.1.1.1 stops answering (4 timeouts in a row) while the network has its own DNS
server, as on some office and school networks, PocketHole uses the network's DNS for 10 minutes
before trying 1.1.1.1 again. Filtering continues either way, because the blocking happens in
PocketHole, not the resolver. The dashboard notes when this is in effect.

## Encrypted upstream DNS

Lookups from PocketHole to its resolver go over **DNS-over-TLS** (RFC 7858, TCP 853) to
Cloudflare. The certificate is checked as `cloudflare-dns.com`, chaining to SSL.com's root in
ESP-IDF's full CA bundle. The network PocketHole joins (a hotel, a campus) can no longer see or
change which sites anyone looks up. Filtering is unchanged, since it happens on the device
before anything is sent.

- One persistent TLS connection with pipelined queries. Answers come back out of order and are
  matched by DNS ID; checked live against `1.1.1.1:853`: six pipelined queries answered in
  78 ms.
- Cloudflare drops idle connections after ~10 s, so while lookups are happening a tiny
  keepalive query (`. NS`, ID 0) goes out every 8 s and saves a TLS handshake on the next
  lookup. After 2 quiet minutes the connection closes.
- Answers bigger than a UDP reply can carry (some TXT records exceed 5 KB) come back to the
  client as proper "truncated" replies, capped at 1,232 bytes. The plain-DNS path does the same,
  where it used to pass on cut-off answers.
- The client connects to `1.1.1.1` by address, so no plain lookup is needed first. TLS buffers
  live in PSRAM.

`idf.py menuconfig` → PocketHole → *Encrypt lookups*:
- **Auto** (default): DNS-over-TLS. Where port 853 is blocked (common on hotel and office Wi-Fi),
  PocketHole falls back to plain DNS and retries after 5 min, 30 min, then every 2 h.
- **Strict:** DNS-over-TLS only; lookups fail rather than go out in plain text.
- **Off:** plain DNS.

While an upstream sign-in page is pending, lookups go to that network's own DNS in plain text,
because the login page won't work otherwise. The dashboard shows which mode is in effect
("🔒 Lookups encrypted to cloudflare-dns.com", or why not).

### DNS over TCP

PocketHole answers on TCP port 53 too (RFC 7766), for the few answers too big for UDP. Replies
to UDP clients are capped at 1,232 bytes: anything bigger comes back with the TC ("truncated")
flag, and the client asks again over TCP, where it gets the full answer. Up to 4 TCP clients
are served at once, each with pipelined queries; when a fifth arrives, the quietest
connection is dropped. Idle connections close after 10 s. Filtering is identical to UDP.

Full-size TCP answers come from the DNS-over-TLS path. Its answers travel to the DNS task
through a 48 KB PSRAM message buffer, up to 16 KB each, with a 1-byte loopback datagram as the
doorbell. Over plain DNS (port 853 blocked), upstream answers are UDP too, and anything over
1,500 bytes is passed on as truncated rather than cut off.

`tests/proxy` compiles the real `dns_proxy.c` on the host with FreeRTOS, ESP-IDF and lwIP
stand-ins, and drives it over real sockets against a fake resolver that serves a 5 KB TXT
answer:

```bash
make -C tests/proxy      # needs a non-loopback IPv4 address (Wi-Fi up)
```

It checks UDP and TCP forwarding, blocking, pipelining, truncation, a client that hangs up
early, slot eviction, and the full 5,293-byte answer over TCP via the (emulated) DoT path,
under AddressSanitizer and UBSan.

## Next milestones

1. **Persist stats** (devices, top blocked, counters) across reboots.
