"""
hostapd-mana support: the dedicated mana0 AP interface, the SSID
Pool + MAC Filters feature (who gets impersonated / who gets a probe
response), and parsing hostapd-mana's own probe-tracking log.
"""
import json
import os
from config import MANA_ACCEPT_FILE, MANA_DENY_FILE, MANA_FILTERS_FILE, MANA_SSID_POOL_FILE
from jobs import run_quiet
from radios import find_alfa_phy, is_alfa_disabled
from utils import tail_lines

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
