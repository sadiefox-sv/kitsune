"""
Recon: parsing airodump-ng's CSV output into AP/client lists,
the known-networks baseline WIDS compares against, and the "seen
before" history that flags a network reappearing over the course of
a day even when it isn't in the current scan.
"""
import csv
import io
import json
import os
import time
from oui_vendors import lookup_vendor
from config import CAPTURES_DIR, KNOWN_NETWORKS_FILE, RECON_HISTORY_FILE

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


def reset_recon_history():
    """
    Hard-reset the recon "seen before" history. Used by the Logs tab's
    bulk clear actions (recon_history / everything) -- kept distinct
    from clear_recon_history() above, which stamps
    _RECON_HISTORY_LAST_WRITE to "now" so a scan that's still running
    doesn't instantly rewrite the file again. This one resets it to 0.0
    instead, so the very next recon update writes straight through --
    what you want when the Logs tab is being used to wipe everything
    clean, e.g. before a fresh demo.
    """
    global _RECON_HISTORY_CACHE, _RECON_HISTORY_LAST_WRITE
    try:
        with open(RECON_HISTORY_FILE, "w") as f:
            f.write("{}")
    except OSError:
        pass
    _RECON_HISTORY_CACHE = {}
    _RECON_HISTORY_LAST_WRITE = 0.0
