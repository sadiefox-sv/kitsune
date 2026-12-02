"""
Everything about the physical radios: finding/creating the
Alfa's monitor-mode interface, the Alfa on/off switch, and the
radio-role (AP vs WiFi-uplink) + per-radio AP config / QR code logic
that uplink-setup.sh's uci sections drive.
"""
import json
import os
import re
import subprocess
import threading
import time
import qr
from config import ALFA_DEPENDENT_JOBS, ALFA_DISABLED_FLAG, CONFIG
from jobs import job_status, run_checked, run_quiet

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
