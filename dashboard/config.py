"""
Static configuration: the CONFIG dict, on-disk paths, and the
handful of module-level constants every other module reads from.
Importing this module also does the one-time startup check that
/mnt/data is actually mounted, and creates the captures/logs/exports
directories if they don't exist yet -- exactly like the top of the
original single-file server.py used to.
"""
import os
import re
import time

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

EXPORTS_DIR = os.path.join(CONFIG["DATA_DIR"], "exports")

AUTH_FILE = os.path.join(CONFIG["DATA_DIR"], "auth.json")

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

DASHBOARD_START = time.time()

MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")

MANA_SSID_POOL_FILE = os.path.join(CONFIG["DATA_DIR"], "mana", "ssid_pool.txt")

MANA_ACCEPT_FILE = os.path.join(CONFIG["DATA_DIR"], "mana", "accept_macs.txt")

MANA_DENY_FILE = os.path.join(CONFIG["DATA_DIR"], "mana", "deny_macs.txt")

MANA_FILTERS_FILE = os.path.join(CONFIG["DATA_DIR"], "mana", "filters.json")

WIDS_MONITOR_SCRIPT = os.path.join(CONFIG["BASE_DIR"], "wids_monitor.py")

FLOOD_TOOL_SCRIPT = os.path.join(CONFIG["BASE_DIR"], "flood_tool.py")

KNOWN_NETWORKS_FILE = os.path.join(CONFIG["DATA_DIR"], "wids", "known_networks.json")

CSA_LOG = os.path.join(LOGS_DIR, "csa.log")

CSA_MODE_FILE = os.path.join(CONFIG["DATA_DIR"], "wids", "csa_mode")

RECON_HISTORY_FILE = os.path.join(CONFIG["DATA_DIR"], "recon_history.json")

ALFA_DISABLED_FLAG = os.path.join(CONFIG["DATA_DIR"], "alfa_disabled.flag")

ALFA_DEPENDENT_JOBS = ("recon", "capture", "deauth", "kto", "wps", "mana", "wids", "locate")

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
