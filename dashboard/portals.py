"""
Captive-portal (opennds) splash switching -- which theme_*.sh
is active -- plus evil-twin detection (an unrecognized BSSID claiming
a known SSID from recon history).
"""
import os
from config import OPENNDS_THEME_DIR, PORTALS
from jobs import run_checked, run_quiet
from recon import find_latest_recon_csv, parse_recon_aps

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
