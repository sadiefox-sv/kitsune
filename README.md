# Kitsune

A portable rogue-AP/wireless-auditing platform built from a rooted
Netgear R8000 (Nighthawk X6 AC3200) router. Runs a custom web dashboard
written entirely in Python's standard library -- no Flask, no pip, no
external Python packages -- because this OpenWrt target has none of
those available. One box, one web page, no laptop required to run a
demo or an engagement.

This is a from-scratch build, not a reflash or clone of any existing
commercial product. It reuses existing, well-known tools (aircrack-ng suite,
hostapd-mana, reaver, opennds, tcpdump) under one dashboard, and adds a
few small dependency-free tools of its own where the OpenWrt package
feed for this hardware doesn't have what's needed (see
[Custom tools](#custom-tools-and-why-they-exist) below).


## Contents

- [What this does](#what-this-does)
- [How it works](#how-it-works)
- [Hardware this works on](#hardware-this-works-on)
- [Custom tools, and why they exist](#custom-tools-and-why-they-exist)
- [Full build process](#full-build-process)
- [Deploying the dashboard](#deploying-the-dashboard)
- [Using it](#using-it)
- [Known gotchas](#known-gotchas)
- [What doesn't work](#what-doesnt-work)
- [Responsible use](#responsible-use)
- [Repo layout](#repo-layout)


## What this does

The dashboard is a tabbed single-page web app served straight off the
router at `http://<router-ip>:8080/`, covering:

- **Status** -- connected clients, running jobs, interfaces, storage,
  uptime, session export, a presenter/kiosk view for a second screen.
- **Uplink** -- Ethernet or WiFi-client uplink for internet access
  (mutually exclusive), plus independent AP/STA role toggles per radio.
- **Portal** -- a captive-portal switcher with four themes: a branded
  splash, a neutral "guest WiFi" look, an openly educational security-
  awareness demo, and a fake-login demo that stores and sends nothing.
- **Recon** -- passive WiFi scanning (airodump-ng).
- **Capture** -- packet capture with a configurable duration.
- **Mana** -- rogue AP / Karma attack (hostapd-mana).
- **Deauth** -- targeted deauth/disassociation against a chosen client.
- **KTO** -- a flood tool (deauth/disassoc, beacon, or auth flood).
- **DNS** -- DNS query visibility for clients behind the dashboard.
- **Traffic** -- capture-and-analyze workflow.
- **WIDS** -- passive wireless intrusion detection: rogue-AP/evil-twin
  detection against a known-networks baseline, deauth/beacon/auth
  flood detection, PMF (802.11w) posture per AP and client, MAC-
  randomization flagging.
- **CSA** -- Channel Switch Announcement detection (simple and
  corroborated modes) and sending, so you can watch the attack happen
  live.
- **PMF** -- client PMF posture table, plus a live send/detect test.
- **WPS** -- WPS PIN attack surface (reaver).
- **Logs** -- raw log viewer for every job above.

Every tool is a managed subprocess ("job") with Start/Stop and a live
log, not a reimplementation of what that tool already does well.


## How it works

**Backend:** a small Python 3 package in `dashboard/`, built on
`http.server.ThreadingHTTPServer`. `server.py` is now just the ~30-line
entrypoint (creates the server, starts the LED-sync and monitor-interface
setup, calls `serve_forever()`); everything else is split by what it
does -- `handler.py` (the HTTP routing layer, one function per
`/api/*` endpoint), `jobs.py` (the background-process job manager every
long-running tool like airodump-ng/tcpdump/reaver/hostapd-mana is
tracked through), `radios.py`, `mana.py`, `recon.py`, `wids.py`,
`traffic.py`, `clients.py`, `portals.py`, `stats.py`, `auth.py`,
`logs.py`, `leds.py`, `config.py`, and `utils.py`. All of it still runs
directly off `python3 /root/kitsune-dashboard/server.py` -- these are
plain sibling files Python finds on its own (same as `qr.py` and
`oui_vendors.py` already did), not an installed package, so deployment
doesn't change: copy the whole `dashboard/` folder over, same as
before. There's no database and no background daemon beyond the
dashboard process itself.

**Frontend:** plain HTML/CSS/JS (`www/index.html`, `app.js`,
`style.css`), no build step, no framework. It polls the backend's JSON
endpoints on a timer per tab and renders tables/logs directly.

**Attack/monitor radio:** the router's three onboard BCM43602 radios
are 2.4 GHz-only under OpenWrt (see [What doesn't
work](#what-doesnt-work)), and don't support monitor mode at all. All
5 GHz coverage, monitor mode, and packet injection come from a single
USB adapter -- an Alfa AWUS036ACH (RTL8812AU chipset) -- which the
dashboard finds automatically by driver name
(`find_alfa_phy()`/`ensure_monitor_iface()` in `radios.py`), not by a
hardcoded interface name, because USB wiphy/interface numbering is not
stable across reboots or replugs.

**Storage split:** the dashboard's own code lives on the router's
internal NAND (`/root/kitsune-dashboard`) -- small and stable.
Anything that grows (captures, logs, exports) lives on a separate USB
mSATA drive mounted at `/mnt/data`, as a plain secondary mount, **not**
as extroot. This is deliberate: keeping root on NAND means a USB-bus
problem (the Alfa, the mSATA, a bad cable) can only take out WiFi or
storage, never the whole system. `config.py` refuses to start if
`/mnt/data` isn't actually mounted, rather than silently writing data
into the wrong place.

**Captive portal:** openNDS, with the splash page content supplied by
ThemeSpec shell scripts (`portals/theme_*.sh`) that openNDS sources and
calls back into. Switching portals in the dashboard just points
openNDS's `themespec_path` UCI option at a different script and
restarts the service.


## Hardware this works on

This has only been built and tested on:

| Part | Model | Notes |
|---|---|---|
| Router | Netgear R8000 (Nighthawk X6 AC3200) | BCM4709A0 SoC, dual-core ARMv7 @ 1 GHz, **no hardware floating point** -- rules out most Go-compiled tooling unless cross-compiled with `GOARM=5` |
| Attack/monitor radio | Alfa AWUS036ACH (RTL8812AU) | USB. Required -- the onboard radios cannot do monitor mode at all |
| Storage | Any USB mSATA drive + USB-to-mSATA adapter | Used for captures/logs, not boot storage |
| Optional | Powered USB hub | See [Known gotchas](#known-gotchas) -- the router's two USB ports share one power-enable GPIO |

Other R8000-family or BCM53xx-target hardware may work with adjustment,
but hasn't been tried here. A case design isn't included in this repo;
build your own enclosure to taste.


## Custom tools, and why they exist

The OpenWrt `apk` feed for this target (`bcm53xx`, ARMv7, no VFP) is
missing a few tools a build like this would normally reach
for. Rather than cross-compile them for a no-FPU ARM target, this
project wrote small, dependency-free stdlib replacements:

- **`qr.py`** -- a from-scratch QR code encoder (Reed-Solomon over
  GF(256), byte mode, error-correction level M, versions 1-10, auto
  mask selection) so the dashboard can draw a "scan to join this WiFi"
  code without `qrencode` or Pillow, neither of which are packaged
  here.
- **`flood_tool.py`** -- `mdk4` is not packaged for this target. This
  crafts 802.11 management frames (beacon, auth, CSA) directly and
  injects them over an `AF_PACKET` raw socket bound to the monitor
  interface -- the same raw-frame approach `wids_monitor.py` uses to
  *parse* frames, just in the other direction.
- **`wids_monitor.py`** -- a standalone passive 802.11 frame parser
  and detector (PMF posture, CSA, deauth/beacon/auth flood detection,
  rogue-AP baseline matching), run as its own process so a crash or
  hang in detection logic can't take the main dashboard down with it.
- **Traffic analysis is tcpdump-based, not tshark-based** -- `tshark`
  and `wireshark` aren't packaged for this target either, and
  cross-compiling them would have pulled in a dependency chain (glib2,
  libgcrypt, libpcap, ...) that doesn't comfortably fit this board's
  overlay space. `tcpdump -w` captures a `.pcap`; pull it off the
  router and open it in full Wireshark elsewhere.

`oui_vendors.py` is a small, hand-picked, offline MAC-to-vendor lookup
(not the full multi-megabyte IEEE OUI registry) shared by `recon.py`
and `wids_monitor.py` so the two don't duplicate or drift out of sync.


## Full build process

### 1. Root the router

The stock firmware's UART console (115200 baud, 8N1) accepts
`admin`/`password` as a login, and that login is already UID 0 --
no exploit needed. ("nobody" in `id`'s output is cosmetic; this
firmware's `/etc/passwd` just doesn't map UID 0 to a friendly name.)

### 2. Flash OpenWrt

1. Get the current factory image from
   [firmware-selector.openwrt.org](https://firmware-selector.openwrt.org) --
   search "Netgear R8000" (**not** R8000P, different hardware). Grab
   the Factory image, filename pattern
   `openwrt-<version>-bcm53xx-generic-netgear_r8000-squashfs.chk`.
2. Connect a laptop to the router's **LAN** port (not WAN).
3. Log into the stock Netgear admin page -> Firmware Update -> upload
   the `.chk` file -> wait for flash + reboot.
4. OpenWrt's LuCI comes up at `http://192.168.1.1`.
5. Keep [`nmrpflash`](https://github.com/jclehner/nmrpflash) handy
   before you start -- it's a purpose-built Netgear NMRP recovery tool
   confirmed working for this router family, in case the web upload
   ever fails partway.

This build landed on OpenWrt 25.12.6. Note that this release's package
manager is `apk` (Alpine-style), not the older `opkg` -- use `apk
update` / `apk add <pkg>`.

### 3. Install base packages

```
apk add aircrack-ng tcpdump reaver macchanger wireless-regdb
apk add opennds dnsmasq-full
apk del dnsmasq        # the MINIMAL dnsmasq -- opennds needs the -full build
```

`dnsmasq-full` matters: without it, opennds's walled-garden setup fails
silently (`nftset`/`ipset` not compiled in), and the failure mode looks
exactly like an unrelated DHCP problem -- a client associates fine but
never gets a lease. See [Known gotchas](#known-gotchas).

`hostapd-mana` is **not** packaged for this target and has to be
cross-compiled from source if you want the Mana tab to work; this is
the one piece of the stack that takes real extra effort beyond `apk
add`.

### 4. Install and bind the Alfa AWUS036ACH

```
apk add kmod-rtw88-8812au
```

**Use `kmod-rtw88-8812au` (the mainline, in-tree `rtw88` driver), not
`kmod-rtl8812au-ct`** (the out-of-tree community fork). The latter
reliably hangs the kernel on interface-management operations
(`iw dev wlanX set type monitor`, `iw dev wlanX del`) on this kernel --
not a config issue, a genuine driver bug. See [Known
gotchas](#known-gotchas) for the full story.

Confirm the radio registered -- **use `iw phy`, not `iw dev`:**
`iw dev` only lists interfaces, and nothing auto-creates one for a USB
adapter with no matching `/etc/config/wireless` section. A phy with
zero interfaces simply won't appear in `iw dev` at all, even when the
driver and hardware are completely fine.

```
iw phy                       # confirm the Alfa's phy is listed, dual-band, monitor mode supported
iw phy <phyname> interface add mon0 type monitor
ip link set mon0 up
timeout 8 airodump-ng mon0   # should populate with real nearby APs
```

In production the dashboard does this automatically
(`find_alfa_phy()` / `ensure_monitor_iface()` in `radios.py`), scanning
`/sys/class/ieee80211/*/device/driver` for a match on
`rtw88_8812au` rather than trusting a specific phy/interface name,
since that numbering isn't stable across reboots or replugs.

### 5. Set up the mSATA drive

```
apk add kmod-usb-storage kmod-usb-storage-uas kmod-fs-ext4 e2fsprogs block-mount
```

Most mSATA-over-USB bridge chips (ASMedia ASM1153E and similar) default
to UAS (USB Attached SCSI), not classic bulk-only transport --
`kmod-usb-storage` alone enumerates the device but nothing binds it to
`/dev/sda`. You need `kmod-usb-storage-uas` too. Format the drive
ext4 and mount it at `/mnt/data` as a **plain secondary mount, not
extroot** -- see [Known gotchas](#known-gotchas) for why.

### 6. Set up the captive portal (opennds)

```
cp /etc/config/opennds.apk-new /etc/config/opennds
```

Start from the package's own shipped default config and patch only
what you need -- a hand-written `/etc/config/opennds` from scratch is
easy to get subtly wrong (missing the `config opennds 'opennds'`
section header, etc.) and the parse error only surfaces later, during
the next opennds restart.

Put the rogue-AP SSID on its own isolated network (adjust interface
names to match your radio layout), then give that network a firewall
zone -- **this step is easy to skip and the failure mode is
misleading** (see [Known gotchas](#known-gotchas)):

```
uci set firewall.guest=zone
uci set firewall.guest.name='guest'
uci set firewall.guest.network='guest'
uci set firewall.guest.input='ACCEPT'
uci set firewall.guest.output='ACCEPT'
uci set firewall.guest.forward='REJECT'
uci commit firewall

uci set firewall.guest_wan=forwarding
uci set firewall.guest_wan.src='guest'
uci set firewall.guest_wan.dest='wan'
uci commit firewall

/etc/init.d/firewall restart
/etc/init.d/dnsmasq restart
/etc/init.d/opennds restart
```

Confirm end to end: a phone connects to the rogue SSID, gets a DHCP
lease, gets redirected to the splash page, accepts, gets real internet
access.


## Deploying the dashboard

```
scp -r dashboard/* root@<router-ip>:/root/kitsune-dashboard/
scp portals/*.sh    root@<router-ip>:/usr/lib/opennds/
sh setup/uplink-setup.sh            # run once, over SSH, on the router -- idempotent, safe to re-run
```

Create the data directory on the mSATA (adjust the mount point to
match your setup):

```
mkdir -p /mnt/data/kitsune-dashboard
```

Install the init script so the dashboard survives a reboot and
restarts itself if it ever crashes:

```
scp setup/kitsune-dashboard.init root@<router-ip>:/etc/init.d/kitsune-dashboard
ssh root@<router-ip> '
  chmod +x /etc/init.d/kitsune-dashboard
  /etc/init.d/kitsune-dashboard enable
  /etc/init.d/kitsune-dashboard start
'
```

First run only, check the console/log once (`logread` or the init
script's stdout) -- it prints a generated admin password **once**.
Write it down; after that only its salted PBKDF2 hash is ever stored,
in `/mnt/data/kitsune-dashboard/auth.json`, never the password
itself.


## Using it

Browse to `http://<router-ip>:8080/`. Your browser will prompt for
HTTP Basic Auth -- username `admin` unless you change it, password as
above. From there, each tab's Start/Stop buttons manage their own job;
see [What this does](#what-this-does) for the tab list.

Every job's live log is a plain text file at
`/mnt/data/kitsune-dashboard/logs/<job>.log` if you'd rather
`tail -f` it over SSH than watch the browser. The Status tab's job
table is just `job_status()` for every known job name -- the shell
equivalent is:

```
ps | grep -E "airodump-ng|tcpdump|reaver|hostapd-mana|dnsmasq"
```


## Known gotchas

These cost real time to track down during the build and will bite
anyone reproducing it the same way:

- **`kmod-rtl8812au-ct` genuinely hangs the kernel** on
  `iw dev <iface> set type monitor` and on `iw dev <iface> del` --
  not every time identically, but reliably enough to be unusable.
  `dmesg` shows the driver reaching `rtw_ndev_init(wlan0)` and then
  nothing -- no crash, no further log line, ever, consistent with a
  hang inside a kernel workqueue under `rtnl_lock` (which is also why
  it takes every other `iw`/`ip` command down with it, while SSH and
  general shell commands keep working fine). Use `kmod-rtw88-8812au`
  instead.
- **`iw dev` showing nothing does not mean the driver failed.** It
  only lists interfaces, not phys. Check `iw phy` first.
- **opennds needs `dnsmasq-full`, not plain `dnsmasq`.** Without it,
  opennds's walled-garden setup fails to compile its `nftset`/`ipset`
  rules, which cascades into dnsmasq reload failures that *look* like
  an ordinary DHCP problem (client associates, never gets a lease).
- **A custom network for the rogue AP needs its own firewall zone.**
  Without one, the router's input policy silently blocks clients from
  reaching openNDS's own splash-page web server -- same
  "associates-but-never-gets-online" symptom as the dnsmasq issue
  above, different root cause.
- **The router's two USB ports share a single power-enable GPIO**
  (confirmed via the device tree). Running the mSATA adapter and the
  Alfa directly off the router's own two ports at once can brown out
  under combined draw -- `dmesg` shows a disconnect/reconnect loop
  every few seconds on both devices. A powered USB hub (its own wall
  power, not bus-powered) fixes this; either device alone, direct into
  a router port, is stable.
- **Don't use extroot for `/overlay`.** Root and the Alfa sharing the
  same USB bus means a USB-level driver fault can wedge I/O to the
  drive backing root itself -- taking down the entire system, not just
  WiFi (this happened once during the build: total UART
  unresponsiveness, required a hard power cycle). Keep root on
  internal NAND; mount the mSATA as a plain secondary mount instead.
- **`os.path.ismount()` only returns true for the exact mount point,
  not a subdirectory inside it.** If you check whether the mSATA is
  mounted, check the mount root itself, not `.../kitsune-dashboard`
  one level inside it -- checking the subdirectory always reports "not
  mounted" even when everything is fine.


## What doesn't work

**The onboard radios' 5 GHz side does not come up under OpenWrt on
this board**, and the onboard radios don't support monitor mode at all
regardless of band. This is a known, long-standing upstream driver
limitation (the modern `brcmfmac` driver wants calibration data in a
format this board's firmware doesn't provide), not something this
project's setup can fix. All 5 GHz coverage and all monitor-mode/
injection capability come from the Alfa. See
`docs/5ghz-investigation/` for the deeper dig into this, if you want to
pick it up.

`hostapd-mana` and `mdk4` are not packaged for this OpenWrt target.
Mana requires a manual cross-compile; `mdk4`'s flood functionality is
replaced here by `flood_tool.py` instead.


## Responsible use

This builds real attack capability: deauthentication, rogue APs,
captive-portal phishing demos, WPS attacks, frame injection. Use it
only on networks and devices you own or are explicitly authorized to
test. The fake-login portal theme stores and transmits nothing by
design, but it still presents a convincing fake login page -- treat it
with the same care as any other social-engineering tool. Flood tools
and deauth can disrupt other people's networks beyond your intended
target; don't run them anywhere you wouldn't accept the blast radius.


## Repo layout

```
dashboard/              the actual web dashboard -- deploy to /root/kitsune-dashboard on the router
  server.py             entrypoint: starts ThreadingHTTPServer, wires everything below together
  handler.py            HTTP routing layer -- one function per /api/* endpoint
  jobs.py               background-process job manager (start/stop/status) + short-command helpers
  config.py             CONFIG dict, on-disk paths, the /mnt/data mount-check
  radios.py             Alfa monitor-iface management, radio-role + AP config/QR
  mana.py               hostapd-mana: mana0 iface, SSID Pool + MAC Filters, probe-log parsing
  recon.py               airodump-ng CSV parsing, known-networks baseline, "seen before" history
  wids.py                CSA mode/send/parse, wids_monitor.py's alert log, Locate tab's RSSI meter
  traffic.py             DNS query logging, channel survey, tcpdump capture/analysis
  clients.py             uplink scanning, connected-clients table, PMF deauth test
  portals.py             captive-portal splash switching, evil-twin detection
  stats.py               Status tab snapshot, daily stats/mood, session-export report builder
  auth.py                dashboard login: password hashing, credential check
  logs.py                Logs tab: clearing captures/logs/exports, session stats
  leds.py                front-panel LED control
  utils.py               tiny helpers shared by more than one module above
  wids_monitor.py       standalone passive WIDS process (runs separately from server.py)
  flood_tool.py         standalone 802.11 frame injector (beacon/auth/CSA flood)
  qr.py                 standalone QR code encoder
  oui_vendors.py         shared MAC-to-vendor lookup, imported by recon.py and the scripts above
  www/                  static frontend: index.html, app.js, style.css, presenter.html

portals/                 openNDS ThemeSpec scripts -- deploy to /usr/lib/opennds on the router
  theme_kitsune.sh       branded splash, click-to-continue flow
  theme_welcome.sh       neutral "guest WiFi" look
  theme_securitydemo.sh  openly educational, captures nothing
  theme_fakelogin.sh     fake-login demo, stores and sends nothing

setup/
  uplink-setup.sh             one-time WiFi-uplink/radio-role setup, run once over SSH
  kitsune-dashboard.init    procd init script, installs as /etc/init.d/kitsune-dashboard

docs/5ghz-investigation/    notes from one attempt at onboard 5GHz -- not required, unresolved
```
