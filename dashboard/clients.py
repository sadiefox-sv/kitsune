"""
Everything about who's connected and what the WiFi-uplink
side is doing: scanning for uplink networks, the connected-clients
table, the PMF deauth test, and interface/uplink status checks.
"""
import re
import subprocess
import time
import urllib.request
from oui_vendors import lookup_vendor
from config import ALFA_DEPENDENT_JOBS, CONFIG
from jobs import job_status, run_quiet
from radios import ensure_monitor_iface, get_ifname_for_section, get_radio_role, ubus_json
from traffic import _iface_is_up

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
